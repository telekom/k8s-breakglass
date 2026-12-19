// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/api"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/indexer"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/policy"
	"github.com/telekom/k8s-breakglass/pkg/ratelimit"
	"github.com/telekom/k8s-breakglass/pkg/webhook"
	"go.uber.org/zap"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	crcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Keep bulk Secret generation, serialization and API responses out of the
// manager's RSS, CPU, GC and allocation profiles.
type waveInput struct {
	Host          string
	CA, Cert, Key []byte
	Spoke         []byte
	Start, End    int
}

func TestSeedClusterWave(t *testing.T) {
	if os.Getenv("CLUSTER_SCALE_SEED") != "1" {
		t.Skip("only run as a child of TestClusterWaves")
	}
	var in waveInput
	require.NoError(t, json.NewDecoder(os.Stdin).Decode(&in))
	require.Regexp(t, `^https://(127\.0\.0\.1|localhost):[0-9]+/?$`, in.Host)
	scheme := k8sruntime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	hub, err := client.New(&rest.Config{
		Host: in.Host, QPS: 200, Burst: 400,
		TLSClientConfig: rest.TLSClientConfig{CAData: in.CA, CertData: in.Cert, KeyData: in.Key},
	}, client.Options{Scheme: scheme})
	require.NoError(t, err)
	ctx := t.Context()
	for i := in.Start; i < in.End; i++ {
		name := fmt.Sprintf("spoke-%d", i)
		meta := metav1.ObjectMeta{Namespace: "default", Name: name}
		require.NoError(t, hub.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other-" + name},
			Data:       map[string][]byte{"payload": make([]byte, 256<<10)},
		}))
		require.NoError(t, hub.Create(ctx, &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"value": in.Spoke}}))
		require.NoError(t, hub.Create(ctx, &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: meta,
			Spec: breakglassv1alpha1.ClusterConfigSpec{
				KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Namespace: meta.Namespace, Name: name},
			},
		}))
	}
}

// Observe registration rather than asking for a particular Secret type:
// requesting the wrong type would start a second informer on one revision.
type waveManager struct {
	ctrl.Manager
	watched *waveCache
}

func (m waveManager) GetCache() crcache.Cache { return m.watched }

type waveCache struct {
	crcache.Cache
	secret client.Object
}

func (c *waveCache) GetInformer(ctx context.Context, obj client.Object, opts ...crcache.InformerGetOption) (crcache.Informer, error) {
	switch o := obj.(type) {
	case *corev1.Secret:
		c.secret = o.DeepCopy()
	case *metav1.PartialObjectMetadata:
		if o.GroupVersionKind() == corev1.SchemeGroupVersion.WithKind("Secret") {
			c.secret = o.DeepCopy()
		}
	}
	return c.Cache.GetInformer(ctx, obj, opts...)
}

func TestClusterWaves(t *testing.T) {
	dir := os.Getenv("CLUSTER_SCALE_OUTPUT")
	if dir == "" {
		t.Skip("requires the cluster scale workflow")
	}
	size, err := strconv.Atoi(os.Getenv("CLUSTERS_PER_WAVE"))
	require.NoError(t, err)
	require.GreaterOrEqual(t, size, 1)
	require.LessOrEqual(t, size, 500)
	require.NotEmpty(t, os.Getenv("KUBEBUILDER_ASSETS"))
	environment := &envtest.Environment{
		CRDDirectoryPaths:     []string{"../../config/crd/bases"},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := environment.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, environment.Stop()) })
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	probe, err := environment.AddUser(envtest.User{Name: "scale-rbac"}, nil)
	require.NoError(t, err)
	spoke, err := probe.KubeConfig()
	require.NoError(t, err)
	cfg.QPS, cfg.Burst = 200, 400
	var secretGETs, sessionLists atomic.Int64
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return promhttp.RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/api/v1/namespaces/default/secrets/") {
				secretGETs.Add(1)
			}
			if req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/breakglasssessions") && req.URL.Query().Get("watch") != "true" {
				sessionLists.Add(1)
			}
			return next.RoundTrip(req)
		})
	})
	scheme := k8sruntime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, rbacv1.AddToScheme(scheme))
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	log := zap.NewNop().Sugar()
	mgr, err := NewManager(cfg, scheme, "0", false, "", "", "", "0", false, false, "", "", log)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	require.NoError(t, indexer.RegisterCommonFieldIndexes(ctx, mgr.GetFieldIndexer(), log))
	hub := mgr.GetClient()
	provider := cluster.NewClientProvider(hub, log).WithLiveReader(mgr.GetAPIReader())
	watched := &waveCache{Cache: mgr.GetCache()}
	require.NoError(t, cluster.RegisterInvalidationHandlers(ctx, waveManager{mgr, watched}, provider, log))
	require.NotNil(t, watched.secret, "expected the production Secret informer")
	t.Logf("Waiting for %T after each wave", watched.secret)
	probeSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "metadata-probe",
		Annotations: map[string]string{corev1.LastAppliedConfigAnnotation: `{"data":{"value":"YQ=="}}`},
	}}
	require.NoError(t, hub.Create(ctx, probeSecret))
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() { require.NoError(t, <-done) })
	require.True(t, mgr.GetCache().WaitForCacheSync(ctx))

	// Check the actual informer before profiling, both at initial sync and after a watch update.
	checkMetadata := func(phase string) {
		t.Helper()
		require.NotEmpty(t, probeSecret.Annotations)
		require.NotEmpty(t, probeSecret.ManagedFields)
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			cached, ok := watched.secret.DeepCopyObject().(client.Object)
			require.True(c, ok)
			require.NoError(c, watched.Get(ctx, client.ObjectKeyFromObject(probeSecret), cached))
			require.Equal(c, probeSecret.UID, cached.GetUID())
			require.Equal(c, probeSecret.ResourceVersion, cached.GetResourceVersion())
			if _, metadataOnly := cached.(*metav1.PartialObjectMetadata); metadataOnly {
				require.Empty(c, cached.GetAnnotations())
				require.Empty(c, cached.GetManagedFields())
			}
		}, 10*time.Second, 20*time.Millisecond, phase)
		t.Logf("Verified Secret informer %T at %s", watched.secret, phase)
	}
	checkMetadata("initial sync")
	probeSecret.Annotations[corev1.LastAppliedConfigAnnotation] = `{"data":{"value":"Yg=="}}`
	require.NoError(t, hub.Update(ctx, probeSecret))
	checkMetadata("watch update")
	require.NoError(t, hub.Delete(ctx, probeSecret))

	type sample struct {
		Clusters      int                            `json:"clusters"`
		PeakKiB       int64                          `json:"peakKiB"`
		HeapBytes     uint64                         `json:"heapBytes"`
		Allocated     uint64                         `json:"allocated"`
		CPUUsec       int64                          `json:"cpuUsec"`
		SecretGETs    int64                          `json:"secretGETs"`
		LookupUsec    int64                          `json:"lookupUsec"`
		Authorization map[string]authorizationSample `json:"authorization,omitempty"`
		AfterSARKiB   int64                          `json:"afterSARKiB,omitempty"`
	}
	var samples []sample
	var lookupGETs int64
	var lookupTime time.Duration
	record := func(count int) {
		runtime.GC()
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		var usage syscall.Rusage
		require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
		s := sample{
			Clusters:   count,
			PeakKiB:    usage.Maxrss,
			HeapBytes:  mem.HeapAlloc,
			Allocated:  mem.TotalAlloc,
			CPUUsec:    (usage.Utime.Nano() + usage.Stime.Nano()) / 1000,
			SecretGETs: lookupGETs,
			LookupUsec: lookupTime.Microseconds(),
		}
		samples = append(samples, s)
		t.Logf("%+v", s)
	}
	binary, err := os.Executable()
	require.NoError(t, err)
	cpu, err := os.Create(filepath.Join(dir, "cpu.pprof"))
	require.NoError(t, err)
	stopCPU := sync.OnceFunc(func() {
		pprof.StopCPUProfile()
		require.NoError(t, cpu.Close())
	})
	t.Cleanup(stopCPU)
	require.NoError(t, pprof.StartCPUProfile(cpu))
	record(0)
	for wave := range 3 {
		count := (wave + 1) * size
		input, err := json.Marshal(waveInput{cfg.Host, cfg.CAData, cfg.CertData, cfg.KeyData, spoke, wave * size, count})
		require.NoError(t, err)
		seed := exec.CommandContext(ctx, binary, "-test.run=^TestSeedClusterWave$")
		seed.Env = append(os.Environ(), "CLUSTER_SCALE_SEED=1")
		seed.Stdin = bytes.NewReader(input)
		seed.Stdout, seed.Stderr = os.Stdout, os.Stderr
		require.NoError(t, seed.Run())
		last := client.ObjectKey{Namespace: "default", Name: fmt.Sprintf("spoke-%d", count-1)}
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			require.NoError(c, watched.Get(ctx, last, &breakglassv1alpha1.ClusterConfig{}))
			secret, ok := watched.secret.DeepCopyObject().(client.Object)
			require.True(c, ok)
			require.NoError(c, watched.Get(ctx, last, secret))
			require.Equal(c, last, client.ObjectKeyFromObject(secret))
		}, 10*time.Second, 20*time.Millisecond)
		// Exclude the readiness poll above and the seed process from lookup costs.
		before := secretGETs.Load()
		start := time.Now()
		for i := range count {
			name := fmt.Sprintf("spoke-%d", i)
			target, err := provider.GetRESTConfig(ctx, name)
			require.NoError(t, err)
			require.Equal(t, strings.TrimSuffix(cfg.Host, "/"), strings.TrimSuffix(target.Host, "/"))
		}
		lookupTime += time.Since(start)
		lookupGETs += secretGETs.Load() - before
		record(count)
	}
	stopCPU()
	heap, err := os.Create(filepath.Join(dir, "heap.pprof"))
	require.NoError(t, err)
	require.NoError(t, pprof.WriteHeapProfile(heap))
	require.NoError(t, heap.Close())
	runtime.KeepAlive(provider)
	var memberships atomic.Int64
	groups := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			fmt.Fprint(w, `{"access_token":"synthetic","expires_in":300,"token_type":"Bearer"}`)
		case strings.HasSuffix(r.URL.Path, "/groups/security/members"):
			memberships.Add(1)
			fmt.Fprint(w, `[{"id":"reviewer","username":"reviewer","email":"reviewer@example.org"}]`)
		case strings.HasSuffix(r.URL.Path, "/groups/security"):
			fmt.Fprint(w, `{"id":"security","name":"security","subGroups":[]}`)
		case strings.HasSuffix(r.URL.Path, "/groups"):
			fmt.Fprint(w, `[{"id":"security","name":"security"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer groups.Close()
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "scale-approver"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC:              breakglassv1alpha1.OIDCConfig{Authority: "https://issuer.invalid", ClientID: "test", ExpectedAudience: "test"},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL: groups.URL, Realm: "test", ClientID: "sync", CacheTTL: "10m",
				CertificateAuthority: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: groups.Certificate().Raw})),
				ClientSecretRef:      breakglassv1alpha1.SecretKeyReference{Namespace: "default", Name: "scale-approver", Key: "value"},
			},
		},
	}
	require.NoError(t, hub.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "scale-approver"},
		Data:       map[string][]byte{"value": []byte("synthetic")},
	}))
	require.NoError(t, hub.Create(ctx, idp))
	loader := config.NewIdentityProviderLoader(hub).WithLogger(log)
	require.Eventually(t, func() bool {
		_, err := loader.LoadIdentityProviderByName(ctx, idp.Name)
		return err == nil
	}, 10*time.Second, 20*time.Millisecond)
	before := secretGETs.Load()
	start := time.Now()
	for range 100 {
		loaded, err := loader.LoadIdentityProviderByName(ctx, idp.Name)
		require.NoError(t, err)
		require.NotNil(t, loaded.Keycloak)
		require.Equal(t, "synthetic", loaded.Keycloak.ClientSecret)
	}
	t.Logf("Keycloak approver config: 100 warm loads, %d Secret GETs, %s elapsed", secretGETs.Load()-before, time.Since(start))

	samples[3].Authorization = measureAuthorization(t, ctx, mgr, provider, &secretGETs, &sessionLists, size*3, dir)
	var usage syscall.Rusage
	require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
	samples[3].AfterSARKiB = usage.Maxrss
	require.EqualValues(t, 1, memberships.Load(), "the real approver resolver must load and reuse group membership")
	data, err := json.Marshal(samples)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "samples.json"), data, 0o600))
}

type authorizationSample struct {
	Requests     int    `json:"requests"`
	Workers      int    `json:"workers"`
	P50Usec      int64  `json:"p50Usec"`
	P95Usec      int64  `json:"p95Usec"`
	WallUsec     int64  `json:"wallUsec"`
	First256Usec int64  `json:"first256Usec"`
	First256P50  int64  `json:"first256P50Usec"`
	First256P95  int64  `json:"first256P95Usec"`
	Allocated    uint64 `json:"allocated"`
	CPUUsec      int64  `json:"cpuUsec"`
	SecretGETs   int64  `json:"secretGETs"`
	SessionLists int64  `json:"sessionLists"`
}

// Use the disposable API server as the spoke too, so the production RBAC
// probes and final live reads run without a second cluster or external traffic.
func measureAuthorization(t *testing.T, ctx context.Context, mgr ctrl.Manager, provider *cluster.ClientProvider, gets, lists *atomic.Int64, fleet int, dir string) map[string]authorizationSample {
	t.Helper()
	hub := mgr.GetClient()
	const target = "spoke-0"
	const grant = "scale-readers"
	for _, role := range []struct {
		name, kind string
		rules      []rbacv1.PolicyRule
	}{
		{"scale-rbac", rbacv1.UserKind, []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"users"}, ResourceNames: []string{breakglass.AuthCheckerUsername}, Verbs: []string{"impersonate"}},
			{APIGroups: []string{""}, Resources: []string{"groups"}, ResourceNames: []string{grant}, Verbs: []string{"impersonate"}},
			{APIGroups: []string{authorizationv1.GroupName}, Resources: []string{"subjectaccessreviews"}, Verbs: []string{"create"}},
			{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"default"}, Verbs: []string{"get"}},
		}},
		{grant, rbacv1.GroupKind, []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"namespaces"}, ResourceNames: []string{"default"}, Verbs: []string{"get"}},
		}},
	} {
		require.NoError(t, hub.Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: role.name}, Rules: role.rules,
		}))
		require.NoError(t, hub.Create(ctx, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: role.name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: role.kind, Name: role.name}},
		}))
	}
	meta := metav1.ObjectMeta{Namespace: "default", Name: target}
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: meta, Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed:        breakglassv1alpha1.BreakglassEscalationAllowed{Clusters: []string{target}, Groups: []string{"requesters"}},
			Approvers:      breakglassv1alpha1.BreakglassEscalationApprovers{Groups: []string{"security"}},
			EscalatedGroup: grant,
			PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
				Enabled: true, RequireApproval: true, Approvers: &breakglassv1alpha1.PodSecurityApprovers{Groups: []string{"security"}},
			},
		},
	}
	require.NoError(t, hub.Create(ctx, esc))
	seedSession := func(name, clusterName, user string) {
		t.Helper()
		session := &breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Namespace: meta.Namespace, Name: name},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: clusterName, User: user + "@example.org", GrantedGroup: grant},
		}
		if name == "keycloak" {
			session.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(esc, breakglassv1alpha1.GroupVersion.WithKind("BreakglassEscalation"))}
		}
		require.NoError(t, hub.Create(ctx, session))
		session.Status = breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ApprovedAt: metav1.Now(), ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
			Approvers: []string{"reviewer@example.org"}, ApproverIdentityProviders: []string{"scale-approver"},
		}
		require.NoError(t, hub.Status().Update(ctx, session))
	}
	seedSession("keycloak", target, "keycloak")
	for i := range fleet {
		name := fmt.Sprintf("spoke-%d", i)
		seedSession(name, name, "session")
	}

	log := zap.NewNop().Sugar()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("{}\n"), 0o600))
	sessions := breakglass.NewSessionManagerWithClientAndReader(hub, mgr.GetAPIReader(), breakglass.WithSessionLogger(log))
	escalations := escalation.NewEscalationManagerWithClient(hub, nil, escalation.WithLogger(log), escalation.WithConfigLoader(config.NewCachedLoader(configPath, time.Minute)))
	cfg := config.Config{}
	cfg.Frontend.BaseURL = "https://breakglass.invalid"
	controller := webhook.NewWebhookController(log, cfg, sessions, escalations, provider, policy.NewEvaluator(hub, log))
	router := gin.New()
	base := "/api/" + controller.BasePath()
	require.NoError(t, controller.Register(router.Group(base, controller.Handlers()...)))
	server := api.NewServer(log.Desugar(), cfg, false, nil)
	defer server.Close()
	require.NoError(t, server.RegisterAll([]api.APIController{controller}))
	active := min(fleet, 400)
	results := make(map[string]authorizationSample)
	for _, scenario := range []struct {
		name, user        string
		workers, count    int
		deny, acrossFleet bool
	}{
		{"allow", "session", 1, 100, false, false},
		{"deny", "none", 1, 100, true, false},
		{"cold", "session", 1, 100, false, false},
		{"keycloak", "keycloak", 1, 100, false, false},
		{"parallel", "keycloak", 4, 100, false, false},
		{"fleet", "session", min(16, fleet), fleet, false, true},
		{"repeat", "session", min(16, fleet), fleet, false, true},
		{"burst", "none", 16, 1800, true, false},
		{"absent", "none", min(16, fleet), fleet, true, true},
		{"rbac", "session", min(16, fleet), fleet, true, true},
		// Require labels first so both revisions warm the same namespace clients.
		{"selector", "none", min(16, fleet), fleet, true, true},
		{"policy", "none", min(16, fleet), fleet, true, true},
		{"mixed", "operator-0", 32, active * 11, false, true},
	} {
		attrs := &authorizationv1.ResourceAttributes{Verb: "get", Resource: "namespaces", Name: "default"}
		switch scenario.name {
		case "mixed":
			for i := range active {
				name := fmt.Sprintf("operator-%d", i)
				seedSession(name, fmt.Sprintf("spoke-%d", i), name)
			}
		case "rbac":
			attrs.Name = "kube-system"
		case "policy", "selector":
			attrs.Resource, attrs.Namespace, attrs.Name = "configmaps", "default", "example"
			filter := &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"default"}}
			if scenario.name == "selector" {
				attrs.Resource = "services"
				filter = &breakglassv1alpha1.NamespaceFilter{SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{
					MatchLabels: map[string]string{corev1.LabelMetadataName: "default"},
				}}}
			}
			require.NoError(t, hub.Create(ctx, &breakglassv1alpha1.DenyPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "scale-" + scenario.name},
				Spec: breakglassv1alpha1.DenyPolicySpec{Rules: []breakglassv1alpha1.DenyRule{{
					Verbs: []string{"get"}, APIGroups: []string{""}, Resources: []string{attrs.Resource}, Namespaces: filter,
				}}},
			}))
		}
		sar := authorizationv1.SubjectAccessReview{
			TypeMeta: metav1.TypeMeta{APIVersion: authorizationv1.SchemeGroupVersion.String(), Kind: "SubjectAccessReview"},
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: scenario.user + "@example.org", Groups: []string{"requesters"},
				ResourceAttributes: attrs,
			},
		}
		payload, err := json.Marshal(sar)
		require.NoError(t, err)
		request := func(clusterName string, i int) (int64, error) {
			body, deny := payload, scenario.deny
			var handler http.Handler = router
			if scenario.name == "mixed" {
				handler = server.Handler()
				review := sar
				clusterID := i % active
				// Interleave five humans, five service accounts and a grant from a different cluster.
				slot := (i/active + clusterID) % 11
				deny = slot != 0
				switch {
				case slot < 5:
					review.Spec.User = fmt.Sprintf("operator-%d@example.org", slot*active+clusterID)
				case slot < 10:
					ns := fmt.Sprintf("team-%d", clusterID)
					review.Spec.User = serviceaccount.MakeUsername(ns, fmt.Sprintf("worker-%d", slot-5))
					review.Spec.Groups = append(serviceaccount.MakeGroupNames(ns), "system:authenticated")
				default:
					review.Spec.User = fmt.Sprintf("operator-%d@example.org", (clusterID+1)%active)
				}
				var marshalErr error
				body, marshalErr = json.Marshal(review)
				if marshalErr != nil {
					return 0, fmt.Errorf("marshal mixed SAR: %w", marshalErr)
				}
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, base+"/authorize/"+clusterName, bytes.NewReader(body))
			if scenario.name == "mixed" {
				req.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:443", i%active+1)
			}
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			start := time.Now()
			handler.ServeHTTP(w, req)
			elapsed := time.Since(start).Microseconds()
			var response webhook.SubjectAccessReviewResponse
			wantReason := "Allowed by RBAC"
			if deny {
				wantReason = "Access denied."
			}
			if scenario.name == "policy" || scenario.name == "selector" {
				wantReason = "Denied by policy scale-" + scenario.name + ";"
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
				response.Kind != "SubjectAccessReview" || response.Status.Allowed == deny ||
				!strings.HasPrefix(response.Status.Reason, wantReason) ||
				!strings.Contains(response.Status.Reason, "?search="+clusterName) ||
				strings.Contains(response.Status.Reason, "checks were skipped") {
				return 0, fmt.Errorf("%s on %s: unexpected SAR response: HTTP %d, %s", scenario.name, clusterName, w.Code, w.Body.String())
			}
			return elapsed, nil
		}
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			_, err := request(target, 0)
			require.NoError(c, err)
		}, 10*time.Second, 50*time.Millisecond)
		// Refill the hub client's 400-token burst at 200 QPS between batches.
		time.Sleep(2 * time.Second)
		count := scenario.count
		timings := make([]int64, count)
		errs := make([]error, count)
		if scenario.name == "rbac" {
			metrics.WebhookSessionSARsDenied.Reset()
			metrics.WebhookSessionSARErrors.Reset()
		}
		var cpu *os.File
		if scenario.name == "burst" || scenario.acrossFleet {
			cpu, err = os.Create(filepath.Join(dir, "sar-"+scenario.name+".pprof"))
			require.NoError(t, err)
			require.NoError(t, pprof.StartCPUProfile(cpu))
		}
		var mem runtime.MemStats
		var usage syscall.Rusage
		runtime.ReadMemStats(&mem)
		allocated := mem.TotalAlloc
		require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
		cpuStart := usage.Utime.Nano() + usage.Stime.Nano()
		before, beforeLists := gets.Load(), lists.Load()
		var wg sync.WaitGroup
		var completed atomic.Int64
		var first256 time.Duration
		var initial [256]int64
		start := time.Now()
		for worker := range scenario.workers {
			wg.Go(func() {
				for i := worker; i < count; i += scenario.workers {
					name := target
					if scenario.name == "cold" {
						provider.Invalidate(meta.Namespace, target)
					} else if scenario.name == "mixed" {
						name = fmt.Sprintf("spoke-%d", i%active)
					} else if scenario.acrossFleet {
						name = fmt.Sprintf("spoke-%d", i)
					}
					timings[i], errs[i] = request(name, i)
					// Record the initial fleet burst before exhausting the hub's 400 tokens.
					if scenario.acrossFleet && count >= 256 {
						if n := completed.Add(1); n <= 256 {
							initial[n-1] = timings[i]
							if n == 256 {
								first256 = time.Since(start)
							}
						}
					}
				}
			})
		}
		wg.Wait()
		wall := time.Since(start)
		secretGETs, sessionLists := gets.Load()-before, lists.Load()-beforeLists
		require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
		runtime.ReadMemStats(&mem)
		if cpu != nil {
			pprof.StopCPUProfile()
			require.NoError(t, cpu.Close())
		}
		for i, err := range errs {
			require.NoError(t, err)
			if scenario.name == "rbac" {
				clusterName := fmt.Sprintf("spoke-%d", i)
				require.Equal(t, 1.0, testutil.ToFloat64(metrics.WebhookSessionSARsDenied.WithLabelValues(clusterName)), clusterName)
				require.Zero(t, testutil.ToFloat64(metrics.WebhookSessionSARErrors.WithLabelValues(clusterName)), clusterName)
			}
		}
		slices.Sort(timings)
		sample := authorizationSample{
			Requests: count, Workers: scenario.workers, WallUsec: wall.Microseconds(), SecretGETs: secretGETs, SessionLists: sessionLists,
			Allocated: mem.TotalAlloc - allocated, CPUUsec: (usage.Utime.Nano() + usage.Stime.Nano() - cpuStart) / 1000,
			P50Usec: timings[(count*50-1)/100], P95Usec: timings[(count*95-1)/100],
		}
		if first256 > 0 {
			slices.Sort(initial[:])
			sample.First256Usec = first256.Microseconds()
			sample.First256P50 = initial[(256*50-1)/100]
			sample.First256P95 = initial[(256*95-1)/100]
		}
		results[scenario.name] = sample
		t.Logf("SAR %s: %+v", scenario.name, sample)
	}
	checkScaleOverload(t, ctx, server.Handler(), router, base+"/authorize/"+target)
	return results
}

func checkScaleOverload(t *testing.T, ctx context.Context, main, sar http.Handler, path string) {
	t.Helper()
	control, err := json.Marshal(authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: authorizationv1.SchemeGroupVersion.String(), Kind: "SubjectAccessReview"},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: "session@example.org", Groups: []string{"requesters"},
			ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "get", Resource: "namespaces", Name: "default"},
		},
	})
	require.NoError(t, err)
	for _, tc := range []struct {
		name, method, path, body string
		handler                  http.Handler
		count, admitted          int
		limit                    ratelimit.Config
	}{
		{"public", http.MethodGet, "/api/config", "", main, 1024, http.StatusOK, ratelimit.DefaultAuthenticatedAPIConfig().Unauthenticated},
		{"main SAR", http.MethodPost, path, string(control), main, 256, http.StatusOK, ratelimit.DefaultAPIConfig()},
		{"webhook", http.MethodPost, path, `{"spec":`, sar, 8000, http.StatusUnprocessableEntity, ratelimit.DefaultSARConfig()},
	} {
		send := func(addr string, valid bool) int {
			body := tc.body
			if valid && tc.method == http.MethodPost {
				body = string(control)
			}
			req := httptest.NewRequestWithContext(ctx, tc.method, tc.path, strings.NewReader(body))
			req.RemoteAddr = addr
			rec := httptest.NewRecorder()
			tc.handler.ServeHTTP(rec, req)
			if (valid || tc.admitted == http.StatusOK) && tc.method == http.MethodPost && rec.Code == http.StatusOK {
				var response webhook.SubjectAccessReviewResponse
				if json.Unmarshal(rec.Body.Bytes(), &response) != nil || response.Kind != "SubjectAccessReview" || !response.Status.Allowed {
					return 0
				}
			}
			return rec.Code
		}
		source := "192.0.2.15:443"
		if tc.name == "main SAR" {
			source = "192.0.2.17:443"
		}
		codes := make([]int, tc.count)
		var wg sync.WaitGroup
		var probe sync.Once
		var independent int
		start := time.Now()
		for worker := range 32 {
			wg.Go(func() {
				for i := worker; i < tc.count; i += 32 {
					codes[i] = send(source, false)
					if codes[i] == http.StatusTooManyRequests {
						probe.Do(func() { independent = send("192.0.2.16:443", true) })
					}
				}
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		limited := 0
		for _, code := range codes {
			if code == http.StatusTooManyRequests {
				limited++
			} else {
				require.Equal(t, tc.admitted, code, tc.name)
			}
		}
		require.Positive(t, limited, tc.name)
		require.GreaterOrEqual(t, tc.count-limited, tc.limit.Burst, tc.name)
		require.LessOrEqual(t, tc.count-limited, tc.limit.Burst+int(elapsed.Seconds()*tc.limit.Rate), tc.name)
		require.Equal(t, http.StatusOK, independent, "unrelated client must still be served")
		require.Eventually(t, func() bool { return send(source, true) == http.StatusOK }, 2*time.Second, 10*time.Millisecond)
		t.Logf("Overload %s: %d requests in %s, %d HTTP %d, %d HTTP 429, isolated and recovered", tc.name, tc.count, elapsed, tc.count-limited, tc.admitted, limited)
	}
}
