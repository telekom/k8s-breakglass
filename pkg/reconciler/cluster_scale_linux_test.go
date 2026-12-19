// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/cert"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/indexer"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/policy"
	"github.com/telekom/k8s-breakglass/pkg/ratelimit"
	"github.com/telekom/k8s-breakglass/pkg/webhook"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/client-go/rest"
	clientmetrics "k8s.io/client-go/tools/metrics"
	"k8s.io/utils/ptr"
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

// Spoke clients come from kubeconfigs, not the hub's wrapped transport.
type waveRequestMetrics struct{ clientmetrics.LatencyMetric }
type waveNamespaceCounterKey struct{}

func (m waveRequestMetrics) Observe(ctx context.Context, verb string, u url.URL, latency time.Duration) {
	if verb == http.MethodGet && u.Path == "/api/v1/namespaces/{name}" {
		if counter, ok := ctx.Value(waveNamespaceCounterKey{}).(*atomic.Int64); ok {
			counter.Add(1)
		}
	}
	m.LatencyMetric.Observe(ctx, verb, u, latency)
}

// The rotator owns another cache, independent of the reconciler's Secret informer.
func startWaveRotator(t *testing.T, ctx context.Context, mgr ctrl.Manager, log *zap.SugaredLogger) func() {
	t.Helper()
	key := client.ObjectKey{Namespace: "default", Name: "scale-webhook"}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}
	require.NoError(t, mgr.GetClient().Create(ctx, secret))
	webhookConfig := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name: "scale.example.org", AdmissionReviewVersions: []string{"v1"},
			SideEffects: ptr.To(admissionv1.SideEffectClassNone),
			ClientConfig: admissionv1.WebhookClientConfig{Service: &admissionv1.ServiceReference{
				Name: key.Name, Namespace: key.Namespace,
			}},
		}},
	}
	require.NoError(t, mgr.GetClient().Create(ctx, webhookConfig))
	dir := t.TempDir()
	ready := make(chan struct{})
	rotator := cert.NewManager(mgr.GetConfig(), key.Name, key.Namespace, dir, webhookConfig.Name, ready, nil, log)
	done := make(chan error, 1)
	go func() { done <- rotator.Start(ctx, mgr.GetScheme()) }()
	t.Cleanup(func() {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Error("certificate manager did not stop")
		}
	})

	// envtest has no kubelet to project the generated Secret onto disk.
	project := func() {
		t.Helper()
		require.Eventually(t, func() bool {
			return mgr.GetAPIReader().Get(ctx, key, secret) == nil &&
				len(secret.Data[cert.DefaultTLSCertFile]) > 0 && len(secret.Data[cert.DefaultTLSKeyFile]) > 0
		}, 20*time.Second, 50*time.Millisecond)
		for _, name := range []string{cert.DefaultTLSCertFile, cert.DefaultTLSKeyFile} {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), secret.Data[name], 0o600))
		}
	}
	project()
	select {
	case <-ready:
	case <-time.After(20 * time.Second):
		t.Fatal("certificate manager did not become ready")
	}
	require.NoError(t, mgr.GetAPIReader().Get(ctx, client.ObjectKeyFromObject(webhookConfig), webhookConfig))
	require.NotEmpty(t, secret.Data["ca.crt"])
	require.Equal(t, secret.Data["ca.crt"], webhookConfig.Webhooks[0].ClientConfig.CABundle)

	// Force one renewal after seeding so the rotator watch has caught up before the final sample.
	return func() {
		t.Helper()
		require.NoError(t, mgr.GetAPIReader().Get(ctx, key, secret))
		leaf := secret.Data[cert.DefaultTLSCertFile]
		delete(secret.Data, cert.DefaultTLSCertFile)
		delete(secret.Data, cert.DefaultTLSKeyFile)
		require.NoError(t, mgr.GetClient().Update(ctx, secret))
		project()
		require.NotEqual(t, leaf, secret.Data[cert.DefaultTLSCertFile])
		t.Log("Verified certificate bootstrap, CA injection and leaf renewal after the final wave")
	}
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
	// One fresh process per trial; install before starting any clients.
	latency := clientmetrics.RequestLatency
	clientmetrics.RequestLatency = waveRequestMetrics{latency}
	t.Cleanup(func() { clientmetrics.RequestLatency = latency })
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
			if req.Method == http.MethodGet && req.URL.Path == "/api/v1/namespaces/default/secrets" && req.URL.Query().Get("watch") == "true" {
				t.Logf("Certificate Secret watch: fieldSelector=%q", req.URL.Query().Get("fieldSelector"))
			}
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
	require.NoError(t, admissionv1.AddToScheme(scheme))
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
		Clusters          int                            `json:"clusters"`
		PeakKiB           int64                          `json:"peakKiB"`
		HeapBytes         uint64                         `json:"heapBytes"`
		Allocated         uint64                         `json:"allocated"`
		CPUUsec           int64                          `json:"cpuUsec"`
		SecretGETs        int64                          `json:"secretGETs"`
		LookupUsec        int64                          `json:"lookupUsec"`
		Authorization     map[string]authorizationSample `json:"authorization,omitempty"`
		AfterSARKiB       int64                          `json:"afterSARKiB,omitempty"`
		AfterSARHeapBytes uint64                         `json:"afterSARHeapBytes,omitempty"`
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
	renewCertificate := startWaveRotator(t, ctx, mgr, log)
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
		if wave == 2 {
			renewCertificate()
		}
		record(count)
	}
	stopCPU()
	writeHeap := func(name string) {
		t.Helper()
		heap, err := os.Create(filepath.Join(dir, name))
		require.NoError(t, err)
		require.NoError(t, pprof.WriteHeapProfile(heap))
		require.NoError(t, heap.Close())
	}
	writeHeap("heap.pprof")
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
	runtime.GC()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	samples[3].AfterSARHeapBytes = mem.HeapAlloc
	writeHeap("heap-after-sar.pprof")
	runtime.KeepAlive(provider)
	require.EqualValues(t, 1, memberships.Load(), "the real approver resolver must load and reuse group membership")
	data, err := json.Marshal(samples)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "samples.json"), data, 0o600))
}

type authorizationSample struct {
	Requests      int    `json:"requests"`
	Workers       int    `json:"workers"`
	P50Usec       int64  `json:"p50Usec"`
	P95Usec       int64  `json:"p95Usec"`
	WallUsec      int64  `json:"wallUsec"`
	First256Usec  int64  `json:"first256Usec"`
	First256P50   int64  `json:"first256P50Usec"`
	First256P95   int64  `json:"first256P95Usec"`
	Allocated     uint64 `json:"allocated"`
	CPUUsec       int64  `json:"cpuUsec"`
	SecretGETs    int64  `json:"secretGETs"`
	SessionLists  int64  `json:"sessionLists"`
	NamespaceGETs int64  `json:"namespaceGETs"`
	AuditEvents   int64  `json:"auditEvents"`
}

func newWaveAuditService(t *testing.T, mgr ctrl.Manager, frontendURL string) (*audit.Service, *atomic.Int64) {
	t.Helper()
	hub, err := client.New(mgr.GetConfig(), client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper(), HTTPClient: mgr.GetHTTPClient()})
	require.NoError(t, err)
	// Count actual log writes after filtering without retaining the events.
	var written atomic.Int64
	core := zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(io.Discard), zap.InfoLevel)
	logger := zap.New(core, zap.Hooks(func(entry zapcore.Entry) error {
		if entry.Message == "audit_event" {
			written.Add(1)
		}
		return nil
	}))
	svc := audit.NewService(hub, mgr.GetEventRecorder("breakglass-audit"), logger, "default").WithFrontendBaseURL(frontendURL)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	return svc, &written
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
	escalations := escalation.NewEscalationManagerWithClient(hub, nil, escalation.WithLogger(log), escalation.WithConfigLoader(config.NewCachedLoader(configPath, time.Minute)))
	cfg := config.Config{}
	cfg.Frontend.BaseURL = "https://breakglass.invalid"
	auditService, written := newWaveAuditService(t, mgr, cfg.Frontend.BaseURL)
	selector := &breakglassv1alpha1.NamespaceFilter{SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{
		MatchLabels: map[string]string{corev1.LabelMetadataName: "default"},
	}}}
	policyAudit := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "scale-audit"},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks:   []breakglassv1alpha1.AuditSinkConfig{{Name: "local", Type: breakglassv1alpha1.AuditSinkTypeLog}},
			Filtering: &breakglassv1alpha1.AuditFilterConfig{
				IncludeEventTypes: []string{string(audit.EventAccessDeniedPolicy)}, IncludeNamespaces: selector,
			},
		},
	}
	const base = "/api/breakglass/webhook"
	handlers := func(reader client.Reader) (http.Handler, http.Handler) {
		sessions := breakglass.NewSessionManagerWithClientAndReader(hub, reader, breakglass.WithSessionLogger(log))
		controller := webhook.NewWebhookController(log, cfg, sessions, escalations, provider.WithLiveReader(reader), policy.NewEvaluator(hub, log)).
			WithAuditService(auditService)
		router := gin.New()
		require.NoError(t, controller.Register(router.Group(base, controller.Handlers()...)))
		server := api.NewServer(log.Desugar(), cfg, false, nil)
		t.Cleanup(server.Close)
		require.NoError(t, server.RegisterAll([]api.APIController{controller}))
		return server.Handler(), router
	}
	main, router := handlers(mgr.GetAPIReader())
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
		{"selectorAudit", "none", min(16, fleet), fleet, true, true},
		{"policyAudit", "none", min(16, fleet), fleet, true, true},
		{"mixed", "operator-0", 32, active * 11, false, true},
		{"mixedDefault", "operator-0", 32, active * 11, false, true},
	} {
		kind, withAudit := strings.CutSuffix(scenario.name, "Audit")
		var configs []*breakglassv1alpha1.AuditConfig
		if withAudit {
			configs = []*breakglassv1alpha1.AuditConfig{policyAudit}
		}
		require.NoError(t, auditService.ReloadMultiple(ctx, configs))
		require.Equal(t, withAudit, auditService.IsEnabled())
		mixed := kind == "mixed" || kind == "mixedDefault"
		attrs := &authorizationv1.ResourceAttributes{Verb: "get", Resource: "namespaces", Name: "default"}
		switch kind {
		case "mixedDefault":
			// All prior workers have stopped. Keep warm spokes, but use a fresh
			// session manager and ctrl.GetConfig's default for live hub reads.
			rc := rest.CopyConfig(mgr.GetConfig())
			rc.QPS, rc.Burst, rc.RateLimiter = -1, 0, nil
			reader, err := client.New(rc, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper(), HTTPClient: mgr.GetHTTPClient()})
			require.NoError(t, err)
			main, router = handlers(reader)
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
			if kind == "selector" {
				attrs.Resource = "services"
				filter = selector.DeepCopy()
			}
			if withAudit {
				break // Replay the same policies with a live audit sink.
			}
			require.NoError(t, hub.Create(ctx, &breakglassv1alpha1.DenyPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "scale-" + kind},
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
		var namespaces atomic.Int64
		requestCtx := context.WithValue(ctx, waveNamespaceCounterKey{}, &namespaces)
		request := func(clusterName string, i int) (int64, error) {
			body, deny := payload, scenario.deny
			handler := router
			if mixed {
				handler = main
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
			req := httptest.NewRequestWithContext(requestCtx, http.MethodPost, base+"/authorize/"+clusterName, bytes.NewReader(body))
			if mixed {
				req.RemoteAddr = fmt.Sprintf("[2001:db8::%x]:443", i%active+1)
			}
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			start := time.Now()
			handler.ServeHTTP(w, req)
			elapsed := time.Since(start).Microseconds()
			var response authorizationv1.SubjectAccessReview
			wantReason := "Allowed by RBAC"
			if deny {
				wantReason = "Access denied."
			}
			if kind == "policy" || kind == "selector" {
				wantReason = "Denied by policy scale-" + kind + ";"
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
				response.Kind != "SubjectAccessReview" || response.Status.Allowed == deny || response.Status.EvaluationError != "" ||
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
		if withAudit {
			queued := auditService.GetStats().QueuedEvents
			require.Positive(t, queued)
			require.Eventually(t, func() bool { return written.Load() == queued }, 5*time.Second, 10*time.Millisecond, "audit warmup")
		}
		beforeAudit := written.Load()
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
		namespaces.Store(0)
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
					} else if mixed {
						name = fmt.Sprintf("spoke-%d", i%active)
					} else if scenario.acrossFleet {
						name = fmt.Sprintf("spoke-%d", i)
					}
					timings[i], errs[i] = request(name, i)
					// Capture the same initial window with and without hub throttling.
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
		namespaceGETs := namespaces.Load()
		if mixed || scenario.name == "repeat" || scenario.name == "burst" {
			require.Zero(t, secretGETs, "warm %s must reuse spoke credentials", scenario.name)
		}
		if mixed {
			require.GreaterOrEqual(t, sessionLists, int64(count), "distinct user/cluster pairs must exercise the instrumented live reader")
		}
		if scenario.name == "burst" {
			require.Positive(t, sessionLists)
			require.Less(t, sessionLists, int64(count), "same-key misses should coalesce")
		}
		require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
		runtime.ReadMemStats(&mem)
		if cpu != nil {
			pprof.StopCPUProfile()
			require.NoError(t, cpu.Close())
		}
		if kind == "selector" || withAudit {
			require.GreaterOrEqual(t, namespaceGETs, int64(count), scenario.name)
		} else if kind == "policy" && os.Getenv("CLUSTER_SCALE_REVISION") != "base" {
			require.Zero(t, namespaceGETs, "pattern denials with disabled audit need no namespace reads")
		}
		if withAudit {
			stats := auditService.GetStats()
			require.Zero(t, stats.DroppedEvents)
			require.Equal(t, int64(count), stats.QueuedEvents-beforeAudit)
			require.Eventually(t, func() bool { return written.Load() == stats.QueuedEvents }, 5*time.Second, 10*time.Millisecond, "audit delivery")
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
			NamespaceGETs: namespaceGETs, AuditEvents: written.Load() - beforeAudit,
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
	checkScaleOverload(t, ctx, main, router, base+"/authorize/"+target)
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
	allow := string(control)
	deny := strings.Replace(allow, "session@example.org", "busy-miss@example.org", 1)
	apiBudget, sarBudget := ratelimit.DefaultAPIConfig(), ratelimit.DefaultSARConfig()
	mainBudget := sarBudget
	send := func(handler http.Handler, method, route, body, addr string) int {
		req := httptest.NewRequestWithContext(ctx, method, route, strings.NewReader(body))
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if method == http.MethodPost && rec.Code == http.StatusOK {
			var response authorizationv1.SubjectAccessReview
			want := "Allowed by RBAC"
			if body == deny {
				want = "Access denied."
			}
			if (body != allow && body != deny) || json.Unmarshal(rec.Body.Bytes(), &response) != nil ||
				response.Kind != "SubjectAccessReview" || response.Status.EvaluationError != "" ||
				response.Status.Allowed != (body == allow) || !strings.HasPrefix(response.Status.Reason, want) ||
				strings.Contains(response.Status.Reason, "checks were skipped") {
				return 0
			}
		}
		return rec.Code
	}

	// One API server, both main-listener aliases, 256 real allows and 768 denials.
	const busyIP = "192.0.2.18:443"
	var busy [1024]int
	var wg sync.WaitGroup
	start := time.Now()
	for worker := range 32 {
		wg.Go(func() {
			for i := worker * 32; i < (worker+1)*32; i++ {
				route, body := path, deny
				if i%2 != 0 {
					route = strings.TrimPrefix(path, "/api")
				}
				if i%8 < 2 {
					body = allow
				}
				busy[i] = send(main, http.MethodPost, route, body, busyIP)
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	decisions := 0
	for _, code := range busy {
		if code == http.StatusOK {
			decisions++
		} else {
			require.Equal(t, http.StatusTooManyRequests, code)
		}
	}
	oldCapacity := apiBudget.Burst + int(elapsed.Seconds()*apiBudget.Rate)
	require.Less(t, oldCapacity, len(busy), "busy traffic must exceed the old API budget")
	if decisions != len(busy) {
		// Only a transplanted pre-isolation base may still enforce the lower limit.
		require.Equal(t, "base", os.Getenv("CLUSTER_SCALE_REVISION"), "head throttled valid SARs")
		require.GreaterOrEqual(t, decisions, apiBudget.Burst)
		require.LessOrEqual(t, decisions, oldCapacity)
		mainBudget = apiBudget
	} else {
		require.Equal(t, http.StatusOK, send(main, http.MethodGet, "/api/config", "", busyIP))
	}
	t.Logf("Busy API server: %d decisions, %d HTTP 429 in %s (%.2f decisions/s)", decisions, len(busy)-decisions, elapsed, float64(decisions)/elapsed.Seconds())

	for _, tc := range []struct {
		name, method, path, body string
		handler                  http.Handler
		count, admitted          int
		limit                    ratelimit.Config
	}{
		{"public", http.MethodGet, "/api/config", "", main, 1024, http.StatusOK, ratelimit.DefaultAuthenticatedAPIConfig().Unauthenticated},
		{"main SAR", http.MethodPost, path, `{"spec":`, main, 8192, http.StatusUnprocessableEntity, mainBudget},
		{"webhook", http.MethodPost, path, `{"spec":`, sar, 8000, http.StatusUnprocessableEntity, sarBudget},
	} {
		probe := func(addr string) int {
			body := tc.body
			if tc.method == http.MethodPost {
				body = allow
			}
			return send(tc.handler, tc.method, tc.path, body, addr)
		}
		source := "192.0.2.15:443"
		if tc.name == "main SAR" {
			source = "192.0.2.17:443"
		}
		codes := make([]int, tc.count)
		var first429 sync.Once
		var independent int
		start := time.Now()
		for worker := range 32 {
			wg.Go(func() {
				for i := worker * tc.count / 32; i < (worker+1)*tc.count/32; i++ {
					body := tc.body
					if tc.name == "main SAR" && i%32 == 0 {
						body = allow
					}
					codes[i] = send(tc.handler, tc.method, tc.path, body, source)
					if codes[i] == http.StatusTooManyRequests {
						first429.Do(func() { independent = probe("192.0.2.16:443") })
					}
				}
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		limited, approved := 0, 0
		for i, code := range codes {
			if code == http.StatusTooManyRequests {
				limited++
			} else if tc.name == "main SAR" && i%32 == 0 {
				require.Equal(t, http.StatusOK, code, tc.name)
				approved++
			} else {
				require.Equal(t, tc.admitted, code, tc.name)
			}
		}
		if tc.name == "main SAR" {
			require.Positive(t, approved)
			require.Less(t, approved, 256, "overload must also throttle valid requests")
		}
		require.Positive(t, limited, tc.name)
		require.GreaterOrEqual(t, tc.count-limited, tc.limit.Burst, tc.name)
		require.LessOrEqual(t, tc.count-limited, tc.limit.Burst+int(elapsed.Seconds()*tc.limit.Rate), tc.name)
		require.Equal(t, http.StatusOK, independent, "unrelated client must still be served")
		require.Eventually(t, func() bool { return probe(source) == http.StatusOK }, 2*time.Second, 10*time.Millisecond)
		t.Logf("Overload %s: %d requests in %s, %d approvals, %d HTTP %d, %d HTTP 429, isolated and recovered", tc.name, tc.count, elapsed, approved, tc.count-limited-approved, tc.admitted, limited)
	}
}
