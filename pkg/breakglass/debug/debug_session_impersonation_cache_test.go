// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
	"go.uber.org/zap/zaptest/observer"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/client-go/transport"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/impersonation"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
)

func TestDebugImpersonationRequiresCurrentProbe(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "spoke", Namespace: "hub", UID: "current", Generation: 2},
	}
	hub := fake.NewClientBuilder().WithScheme(Scheme).WithObjects(cc).Build()
	log := zaptest.NewLogger(t).Sugar()
	c := NewDebugSessionController(log, hub, cluster.NewClientProvider(hub, log))
	for _, name := range []string{"spoke", "hub/spoke"} {
		t.Cleanup(func() { breakglass.ForgetProbeCapability(name) })
		entry := impersonation.Capability{Support: impersonation.SupportNo, ClusterConfigUID: cc.UID, ClusterConfigGeneration: 1}
		breakglass.ProbeCapabilityCache().Set(name, entry)
		require.Equal(t, impersonation.SupportUnknown, c.impersonationCapability(t.Context(), nil, name, cc).Support)
		entry.ClusterConfigGeneration = cc.Generation
		breakglass.ProbeCapabilityCache().Set(name, entry)
		require.Equal(t, impersonation.SupportNo, c.impersonationCapability(t.Context(), nil, name, cc).Support)
	}
}

func TestDebugDeploymentDetectsImpersonationWithoutSARs(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	for _, tc := range []struct {
		name            string
		support         breakglassv1alpha1.ConstrainedImpersonationSupport
		mode, probeMode breakglassv1alpha1.ImpersonationMode
		status          int
		invalidate      bool
		wantProbes      int32
		wantDowngrades  float64
		wantMode        string
	}{
		{name: "legacy only", status: http.StatusForbidden, wantProbes: 1, wantDowngrades: 2},
		{name: "supported", status: http.StatusOK, wantProbes: 1, wantMode: "serviceaccount"},
		{name: "inconclusive", status: http.StatusInternalServerError, wantProbes: 2, wantMode: "unknown"},
		{name: "superseded", status: http.StatusOK, invalidate: true, wantProbes: 2, wantMode: "unknown"},
		{name: "disabled", support: breakglassv1alpha1.ConstrainedImpersonationDisabled, wantDowngrades: 2},
		{name: "enabled", support: breakglassv1alpha1.ConstrainedImpersonationEnabled, wantMode: "serviceaccount"},
		{name: "legacy requested", mode: breakglassv1alpha1.ImpersonationModeLegacy, wantMode: "legacy"},
		{name: "legacy probes", probeMode: breakglassv1alpha1.ImpersonationModeLegacy, wantMode: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			spoke := httptest.NewServer(mux)
			defer spoke.Close()
			raw, err := clientcmd.Write(clientcmdapi.Config{
				Clusters:       map[string]*clientcmdapi.Cluster{"c": {Server: spoke.URL}},
				AuthInfos:      map[string]*clientcmdapi.AuthInfo{"u": {}},
				Contexts:       map[string]*clientcmdapi.Context{"ctx": {Cluster: "c", AuthInfo: "u"}},
				CurrentContext: "ctx",
			})
			require.NoError(t, err)
			cc := &breakglassv1alpha1.ClusterConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "debug-auto", Namespace: "hub", UID: "current", Generation: 2},
				Spec: breakglassv1alpha1.ClusterConfigSpec{
					KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "credentials", Namespace: "hub"},
					ConstrainedImpersonation: &breakglassv1alpha1.ConstrainedImpersonationConfig{
						Support: tc.support, ProbeMode: tc.probeMode,
					},
				},
			}
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "credentials", Namespace: "hub"}, Data: map[string][]byte{"value": raw}}
			hub := fake.NewClientBuilder().WithScheme(Scheme).WithObjects(cc, secret).Build()
			core, logs := observer.New(zap.DebugLevel)
			log := zap.New(core).Sugar()
			provider := cluster.NewClientProvider(hub, log).WithLiveReader(hub)
			controller := NewDebugSessionController(log, hub, provider)
			var versions, probes, deployments atomic.Int32
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				user := r.Header.Get(transport.ImpersonateUserHeader)
				uid := r.Header.Get(transport.ImpersonateUIDHeader)
				switch r.URL.Path {
				case "/api":
					fmt.Fprint(w, `{"kind":"APIVersions","versions":["v1"]}`)
				case "/apis":
					fmt.Fprint(w, `{"kind":"APIGroupList","groups":[]}`)
				case "/api/v1":
					fmt.Fprint(w, `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"serviceaccounts","namespaced":true,"kind":"ServiceAccount"},{"name":"namespaces","kind":"Namespace"}]}`)
				case "/api/v1/namespaces/debug/serviceaccounts/agent":
					assert.Empty(t, user)
					fmt.Fprint(w, `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"agent","namespace":"debug"}}`)
				case "/version":
					versions.Add(1)
					assert.Empty(t, user)
					fmt.Fprint(w, `{"major":"1","minor":"36","gitVersion":"v1.36.0"}`)
				case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
					probes.Add(1)
					assert.Equal(t, breakglass.AuthCheckerUsername, user)
					assert.Equal(t, breakglass.AuthCheckerProbeUID, uid)
					if tc.invalidate {
						provider.Invalidate(cc.Namespace, cc.Name)
					}
					switch tc.status {
					case http.StatusOK:
						fmt.Fprint(w, `{"kind":"SelfSubjectAccessReview","apiVersion":"authorization.k8s.io/v1","status":{"allowed":false}}`)
					case http.StatusForbidden:
						w.WriteHeader(tc.status)
						fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
					default:
						w.WriteHeader(http.StatusInternalServerError)
					}
				case "/api/v1/namespaces/missing":
					deployments.Add(1)
					assert.Equal(t, "system:serviceaccount:debug:agent", user)
					assert.Empty(t, uid)
					assert.Empty(t, r.Header.Values(transport.ImpersonateGroupHeader))
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
				default:
					t.Errorf("unexpected spoke request: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			})

			name := cc.Namespace + "/" + cc.Name
			t.Cleanup(func() { breakglass.ForgetProbeCapability(name) })
			counter := metrics.ImpersonationDowngrades.WithLabelValues(name, "serviceaccount")
			before := testutil.ToFloat64(counter)
			imp := saImpersonation("debug", "agent")
			imp.Mode = tc.mode
			template := &breakglassv1alpha1.DebugSessionTemplate{Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				Impersonation: imp, TargetNamespace: "missing", FailMode: "open",
			}}
			for range 2 {
				ds := newTestDebugSession("test", "template", name, "requester")
				ds.Status.ResolvedBindingSnapshotCaptured = true
				require.NoError(t, controller.deployDebugResources(t.Context(), ds, template))
			}
			require.Equal(t, int32(2), deployments.Load())
			require.Equal(t, tc.wantProbes, versions.Load())
			require.Equal(t, tc.wantProbes, probes.Load())
			require.Equal(t, tc.wantDowngrades, testutil.ToFloat64(counter)-before)
			shared, err := provider.GetRESTConfig(t.Context(), name)
			require.NoError(t, err)
			require.Empty(t, shared.Impersonate)
			entries := logs.FilterMessage("Impersonating identity for debug session deployment").All()
			if tc.wantMode == "" {
				require.Empty(t, entries)
			} else {
				require.Len(t, entries, 2)
				for _, entry := range entries {
					require.Equal(t, tc.wantMode, entry.ContextMap()["mode"])
					if tc.wantMode == "unknown" {
						require.Empty(t, entry.ContextMap()["impersonationConstraint"])
					}
				}
			}
		})
	}
}

func TestImpersonatedRESTConfigCopiesValidatedBase(t *testing.T) {
	base := &rest.Config{Host: "https://spoke.example.com"}

	c := &DebugSessionController{log: zaptest.NewLogger(t).Sugar()}

	copied, err := c.impersonatedRESTConfig(t.Context(), base, "spoke", nil,
		&breakglassv1alpha1.ImpersonationConfig{
			ServiceAccountRef: &breakglassv1alpha1.ServiceAccountReference{
				Name: "debugger", Namespace: "kube-system",
			},
		})
	require.NoError(t, err)

	assert.Equal(t, "system:serviceaccount:kube-system:debugger", copied.Impersonate.UserName)
	assert.Equal(t, base.Host, copied.Host)
	assert.Empty(t, base.Impersonate.UserName,
		"the original config must be untouched")
}

func TestCreateImpersonatedClientFromRESTConfigUsesValidatedBase(t *testing.T) {
	controller := &DebugSessionController{log: zaptest.NewLogger(t).Sugar()}
	base := &rest.Config{Host: "https://spoke.example.com"}

	client, err := controller.createImpersonatedClient(
		context.Background(), base, "spoke", nil, &breakglassv1alpha1.ImpersonationConfig{
			ServiceAccountRef: &breakglassv1alpha1.ServiceAccountReference{Namespace: "kube-system", Name: "debugger"},
		})
	require.NoError(t, err)
	require.NotNil(t, client)
	assert.Empty(t, base.Impersonate.UserName, "validated base config must not be mutated")
}
