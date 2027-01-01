// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
)

// bindingBlindReader is the live reader of a replica that cannot find the binding.
type bindingBlindReader struct{ client.Reader }

func (r bindingBlindReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*breakglassv1alpha1.DebugSessionClusterBinding); ok {
		return apierrors.NewNotFound(schema.GroupResource{Group: breakglassv1alpha1.GroupVersion.Group, Resource: "debugsessionclusterbindings"}, key.Name)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// Two replicas retry the same pending sessions. Each replica that cannot find the
// binding sends one event per session, and no replica writes the session, also when
// only one of them can read the binding.
func TestSSAEnvtestBindingUnresolvedEventLimitWithTwoManagers(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS required")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, env.Stop()) })
	scheme := unresolvedBindingScheme(t)
	hub, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	// The pod template does not exist, so a session stays Pending although its
	// binding resolves.
	template := noApproverTemplate("two-managers")
	template.Spec.Mode = breakglassv1alpha1.DebugSessionModeWorkload
	template.Spec.PodTemplateRef = &breakglassv1alpha1.DebugPodTemplateReference{Name: "missing"}
	require.NoError(t, hub.Create(t.Context(), template))
	require.NoError(t, hub.Create(t.Context(), &breakglassv1alpha1.DebugSessionClusterBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "binding", Namespace: "default"},
		Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
			TemplateRef: &breakglassv1alpha1.TemplateReference{Name: template.Name}, Clusters: []string{"two-managers"},
		},
	}))

	for name, blind := range map[string]int{"both-blind": 2, "one-blind": 1} {
		t.Run(name, func(t *testing.T) {
			const sessions = 10
			versions := map[client.ObjectKey]string{}
			for i := range sessions {
				ds := sessionWithBindingRef(fmt.Sprintf("%s-%02d", name, i), template.Name, fmt.Sprintf("%s-%02d", name, i), "binding")
				ds.Namespace, ds.Spec.BindingRef.Namespace = "default", "default"
				require.NoError(t, hub.Create(t.Context(), ds))
				versions[client.ObjectKeyFromObject(ds)] = ds.ResourceVersion
				t.Cleanup(func() { require.NoError(t, hub.Delete(context.Background(), ds)) })
			}

			sink := &cleanupAuditCaptureSink{}
			for replica := range 2 {
				mgr, err := ctrl.NewManager(cfg, ctrl.Options{
					Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
					Controller: config.Controller{SkipNameValidation: ptr.To(true)},
				})
				require.NoError(t, err)
				reader := mgr.GetAPIReader()
				if replica < blind {
					reader = bindingBlindReader{reader}
				}
				auditManager := audit.NewManager(sink, audit.ManagerConfig{QueueSize: 1000, WorkerCount: 1}, zap.NewNop())
				require.NoError(t, NewDebugSessionController(zap.NewNop().Sugar(), mgr.GetClient(), nil).
					WithLiveReader(reader).WithAuditManager(auditManager).SetupWithManager(mgr))
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- mgr.Start(ctx) }()
				t.Cleanup(func() {
					cancel()
					require.NoError(t, <-done)
					require.NoError(t, auditManager.Close())
				})
				require.True(t, mgr.GetCache().WaitForCacheSync(ctx))
			}

			// The backoff starts at 5ms and doubles, so this covers about eight
			// failed lookups of each blind replica.
			require.Eventually(t, func() bool {
				for key := range versions {
					if testutil.ToFloat64(metrics.DebugSessionBindingUnresolved.WithLabelValues(key.Name, "binding_not_found")) < float64(8*blind) {
						return false
					}
				}
				return true
			}, time.Minute, 20*time.Millisecond)

			events := func() map[string]int {
				got := map[string]int{}
				for _, event := range sink.Events() {
					if event.Type == audit.EventDebugSessionBindingUnresolved {
						got[event.Target.Name]++
					}
				}
				return got
			}
			// The audit queues are asynchronous.
			require.Eventually(t, func() bool {
				for key := range versions {
					if events()[key.Name] < blind {
						return false
					}
				}
				return true
			}, 10*time.Second, 20*time.Millisecond)
			for key, version := range versions {
				var ds breakglassv1alpha1.DebugSession
				require.NoError(t, hub.Get(t.Context(), key, &ds))
				require.Equal(t, version, ds.ResourceVersion, "retries must not write the session")
				require.Equal(t, blind, events()[key.Name], "events for %s", key.Name)
			}
		})
	}
}
