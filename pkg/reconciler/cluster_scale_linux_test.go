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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/indexer"
	"github.com/telekom/k8s-breakglass/pkg/policy"
	"github.com/telekom/k8s-breakglass/pkg/webhook"
	"go.uber.org/zap"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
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
		raw := fmt.Sprintf(`{"apiVersion":"v1","kind":"Config","current-context":"test",
"contexts":[{"name":"test","context":{"cluster":"test","user":"test"}}],
"clusters":[{"name":"test","cluster":{"server":"https://%s.invalid"}}],
"users":[{"name":"test","user":{}}]}`, name)
		require.NoError(t, hub.Create(ctx, &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"value": []byte(raw)}}))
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
	cfg.QPS, cfg.Burst = 200, 400
	var secretGETs atomic.Int64
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return promhttp.RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/api/v1/namespaces/default/secrets/") {
				secretGETs.Add(1)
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
	done := make(chan error, 1)
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() { require.NoError(t, <-done) })
	require.True(t, mgr.GetCache().WaitForCacheSync(ctx))

	type sample struct {
		Clusters      int                            `json:"clusters"`
		PeakKiB       int64                          `json:"peakKiB"`
		HeapBytes     uint64                         `json:"heapBytes"`
		Allocated     uint64                         `json:"allocated"`
		CPUUsec       int64                          `json:"cpuUsec"`
		SecretGETs    int64                          `json:"secretGETs"`
		LookupUsec    int64                          `json:"lookupUsec"`
		Authorization map[string]authorizationSample `json:"authorization,omitempty"`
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
		input, err := json.Marshal(waveInput{cfg.Host, cfg.CAData, cfg.CertData, cfg.KeyData, wave * size, count})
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
			require.Equal(t, "https://"+name+".invalid", target.Host)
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

	samples[3].Authorization = measureAuthorization(t, ctx, environment, mgr, provider, &secretGETs)
	require.EqualValues(t, 1, memberships.Load(), "the real approver resolver must load and reuse group membership")
	data, err := json.Marshal(samples)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "samples.json"), data, 0o600))
}

type authorizationSample struct {
	Requests   int   `json:"requests"`
	Workers    int   `json:"workers"`
	P50Usec    int64 `json:"p50Usec"`
	P95Usec    int64 `json:"p95Usec"`
	SecretGETs int64 `json:"secretGETs"`
}

// Use the disposable API server as the spoke too, so the production RBAC
// probes and final live reads run without a second cluster or external traffic.
func measureAuthorization(t *testing.T, ctx context.Context, env *envtest.Environment, mgr ctrl.Manager, provider *cluster.ClientProvider, gets *atomic.Int64) map[string]authorizationSample {
	t.Helper()
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	hub := mgr.GetClient()
	const target = "scale-rbac"
	const grant = "scale-readers"
	probe, err := env.AddUser(envtest.User{Name: target}, nil)
	require.NoError(t, err)
	raw, err := probe.KubeConfig()
	require.NoError(t, err)
	for _, role := range []struct {
		name, kind string
		rules      []rbacv1.PolicyRule
	}{
		{target, rbacv1.UserKind, []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"users"}, ResourceNames: []string{breakglass.AuthCheckerUsername}, Verbs: []string{"impersonate"}},
			{APIGroups: []string{""}, Resources: []string{"groups"}, ResourceNames: []string{grant}, Verbs: []string{"impersonate"}},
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
	require.NoError(t, hub.Create(ctx, &corev1.Secret{ObjectMeta: meta, Data: map[string][]byte{"value": raw}}))
	require.NoError(t, hub.Create(ctx, &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: meta, Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Namespace: meta.Namespace, Name: target},
		},
	}))
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: meta, Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed:        breakglassv1alpha1.BreakglassEscalationAllowed{Clusters: []string{target}, Groups: []string{"requesters"}},
			EscalatedGroup: grant,
			PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
				Enabled: true, RequireApproval: true, Approvers: &breakglassv1alpha1.PodSecurityApprovers{Groups: []string{"security"}},
			},
		},
	}
	require.NoError(t, hub.Create(ctx, esc))
	for _, name := range []string{"session", "keycloak"} {
		session := &breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Namespace: meta.Namespace, Name: name},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: target, User: name + "@example.org", GrantedGroup: grant},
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

	log := zap.NewNop().Sugar()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("{}\n"), 0o600))
	sessions := breakglass.NewSessionManagerWithClientAndReader(hub, mgr.GetAPIReader(), breakglass.WithSessionLogger(log))
	escalations := escalation.NewEscalationManagerWithClient(hub, nil, escalation.WithLogger(log), escalation.WithConfigLoader(config.NewCachedLoader(configPath, time.Minute)))
	controller := webhook.NewWebhookController(log, config.Config{}, sessions, escalations, provider, policy.NewEvaluator(hub, log))
	router := gin.New()
	base := "/api/" + controller.BasePath()
	require.NoError(t, controller.Register(router.Group(base, controller.Handlers()...)))
	results := make(map[string]authorizationSample)
	for _, scenario := range []struct {
		name, user string
		workers    int
	}{
		{"allow", "session", 1}, {"deny", "none", 1}, {"cold", "session", 1},
		{"keycloak", "keycloak", 1}, {"parallel", "keycloak", 4},
	} {
		payload, err := json.Marshal(authorizationv1.SubjectAccessReview{
			TypeMeta: metav1.TypeMeta{APIVersion: authorizationv1.SchemeGroupVersion.String(), Kind: "SubjectAccessReview"},
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: scenario.user + "@example.org", Groups: []string{"requesters"},
				ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "get", Resource: "namespaces", Name: "default"},
			},
		})
		require.NoError(t, err)
		request := func() (int64, error) {
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, base+"/authorize/"+target, bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			start := time.Now()
			router.ServeHTTP(w, req)
			elapsed := time.Since(start).Microseconds()
			var response webhook.SubjectAccessReviewResponse
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
				response.Kind != "SubjectAccessReview" || response.Status.Allowed != (scenario.name != "deny") ||
				(!response.Status.Allowed && !strings.Contains(response.Status.Reason, "?search="+target)) ||
				(response.Status.Allowed && !strings.Contains(response.Status.Reason, "Allowed by RBAC")) {
				return 0, fmt.Errorf("%s: unexpected SAR response: HTTP %d, %s", scenario.name, w.Code, w.Body.String())
			}
			return elapsed, nil
		}
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			_, err := request()
			require.NoError(c, err)
		}, 10*time.Second, 50*time.Millisecond)
		// Refill the hub client's 400-token burst at 200 QPS between batches.
		time.Sleep(2 * time.Second)
		const count = 100
		var timings [count]int64
		var errs [count]error
		before := gets.Load()
		var wg sync.WaitGroup
		for worker := range scenario.workers {
			wg.Go(func() {
				for i := worker; i < count; i += scenario.workers {
					if scenario.name == "cold" {
						provider.Invalidate(meta.Namespace, target)
					}
					timings[i], errs[i] = request()
				}
			})
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}
		slices.Sort(timings[:])
		results[scenario.name] = authorizationSample{count, scenario.workers, timings[49], timings[94], gets.Load() - before}
		t.Logf("SAR %s: %+v", scenario.name, results[scenario.name])
	}
	return results
}
