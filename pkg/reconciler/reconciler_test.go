package reconciler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
)

// fakeCacheSyncer implements CacheSyncer for testing.
type fakeCacheSyncer struct {
	synced bool
}

func (f *fakeCacheSyncer) WaitForCacheSync(_ context.Context) bool {
	return f.synced
}

func TestTrimSecretMetadataPreservesRotationIdentity(t *testing.T) {
	meta := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "hub", Name: "credentials", UID: "original", ResourceVersion: "42",
			Annotations:   map[string]string{corev1.LastAppliedConfigAnnotation: `{"data":{"value":"YQ=="}}`},
			ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
		},
	}
	want := meta.DeepCopy()
	want.Annotations, want.ManagedFields = nil, nil
	got, err := trimSecretMetadata(meta)
	require.NoError(t, err)
	require.Equal(t, want, got)
	meta.Kind = "ConfigMap"
	meta.Annotations = map[string]string{"owner": "team"}
	_, err = trimSecretMetadata(meta)
	require.NoError(t, err)
	require.Equal(t, "team", meta.Annotations["owner"])
}

func TestNewManager(t *testing.T) {
	// Create a minimal scheme
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	// Create a test logger
	log := zap.NewNop().Sugar()

	tests := []struct {
		name          string
		restCfg       *rest.Config
		metricsAddr   string
		metricsSecure bool
		probeAddr     string
		enableHTTP2   bool
		expectError   bool
	}{
		{
			name:          "valid config with metrics disabled",
			restCfg:       &rest.Config{Host: "https://localhost:6443"},
			metricsAddr:   "0", // disabled
			metricsSecure: false,
			probeAddr:     "0", // disabled
			enableHTTP2:   false,
			expectError:   false,
		},
		{
			name:          "valid config with secure metrics",
			restCfg:       &rest.Config{Host: "https://localhost:6443"},
			metricsAddr:   ":8443",
			metricsSecure: true,
			probeAddr:     ":8081",
			enableHTTP2:   true,
			expectError:   false,
		},
		{
			name:          "nil rest config",
			restCfg:       nil,
			metricsAddr:   "0",
			metricsSecure: false,
			probeAddr:     "0",
			enableHTTP2:   false,
			expectError:   true, // controller-runtime requires a rest config
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr, err := NewManager(
				tt.restCfg,
				scheme,
				tt.metricsAddr,
				tt.metricsSecure,
				"", // metricsCertPath
				"", // metricsCertName
				"", // metricsCertKey
				tt.probeAddr,
				tt.enableHTTP2,
				false, "", "",
				log,
			)

			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, mgr)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, mgr)
			}
		})
	}
}

func TestNewManager_WithMetricsCertificates(t *testing.T) {
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	log := zap.NewNop().Sugar()

	// Test with certificate path specified
	mgr, err := NewManager(
		&rest.Config{Host: "https://localhost:6443"},
		scheme,
		"0", // metricsAddr disabled to avoid port conflicts
		true,
		"/tmp/certs", // metricsCertPath
		"tls.crt",    // metricsCertName
		"tls.key",    // metricsCertKey
		"0",          // probeAddr disabled to avoid port conflicts
		false,
		false, "", "",
		log,
	)

	// Manager creation should succeed (cert watcher will fail at runtime if certs don't exist)
	assert.NoError(t, err)
	assert.NotNil(t, mgr)
}

func TestNewManager_HTTP2Disabled(t *testing.T) {
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	log := zap.NewNop().Sugar()

	// Test with HTTP/2 disabled (for CVE mitigations)
	mgr, err := NewManager(
		&rest.Config{Host: "https://localhost:6443"},
		scheme,
		"0", // metricsAddr disabled to avoid port conflicts
		false,
		"", "", "",
		"0",   // probeAddr disabled to avoid port conflicts
		false, // HTTP/2 disabled
		false, "", "",
		log,
	)

	assert.NoError(t, err)
	assert.NotNil(t, mgr)
}

func TestControllerSetupPlan(t *testing.T) {
	tests := []struct {
		name              string
		enableControllers bool
		want              controllerSetupPlan
	}{
		{
			name:              "controllers enabled",
			enableControllers: true,
			want: controllerSetupPlan{
				registerReconcilers:     true,
				attachCachedReconcilers: true,
			},
		},
		{
			name:              "controllers disabled",
			enableControllers: false,
			want: controllerSetupPlan{
				registerReconcilers:     false,
				attachCachedReconcilers: false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, newControllerSetupPlan(tt.enableControllers))
		})
	}
}

type emptyUnindexedListClient struct {
	client.Client
	indexed bool
}

// emptyUnindexedListClient models the cache behavior observed in the
// authorization deployment: an unregistered field selector produces an empty
// list instead of a list error.
func (c *emptyUnindexedListClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if !c.indexed {
		var listOptions client.ListOptions
		for _, opt := range opts {
			opt.ApplyToList(&listOptions)
		}
		if listOptions.FieldSelector != nil && listOptions.FieldSelector.String() != "" {
			return nil
		}
	}
	return c.Client.List(ctx, list, opts...)
}

func assertAuthorizationSelectionUsesSharedIndexes(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))

	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "approved-session"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			User:    "platform-requester@example.com",
			Cluster: "tind-workload-01.tst.local-dev",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved,
		},
	}
	builder := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session)
	builder = builder.
		WithIndex(&breakglassv1alpha1.BreakglassSession{}, "spec.cluster", func(obj client.Object) []string {
			return []string{obj.(*breakglassv1alpha1.BreakglassSession).Spec.Cluster}
		}).
		WithIndex(&breakglassv1alpha1.BreakglassSession{}, "spec.user", func(obj client.Object) []string {
			return []string{obj.(*breakglassv1alpha1.BreakglassSession).Spec.User}
		})
	cachedClient := builder.Build()

	manager := breakglass.NewSessionManagerWithClient(&emptyUnindexedListClient{
		Client:  cachedClient,
		indexed: true,
	})
	sessions, err := manager.GetClusterUserBreakglassSessions(
		context.Background(),
		"tind-workload-01.tst.local-dev",
		"platform-requester@example.com",
	)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	assert.Equal(t, "approved-session", sessions[0].Name)
}

func TestAuthorizationSelectionUsesSharedIndexes(t *testing.T) {
	assertAuthorizationSelectionUsesSharedIndexes(t)
}

func TestNewManager_MetricsServerOptions(t *testing.T) {
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	log := zap.NewNop().Sugar()

	tests := []struct {
		name          string
		metricsAddr   string
		metricsSecure bool
		certPath      string
		certName      string
		certKey       string
	}{
		{
			name:          "metrics disabled",
			metricsAddr:   "0",
			metricsSecure: false,
		},
		{
			name:          "metrics on custom port",
			metricsAddr:   ":9090",
			metricsSecure: false,
		},
		{
			name:          "secure metrics without certs",
			metricsAddr:   ":8443",
			metricsSecure: true,
		},
		{
			name:          "secure metrics with cert directory",
			metricsAddr:   ":8443",
			metricsSecure: true,
			certPath:      "/etc/certs",
			certName:      "server.crt",
			certKey:       "server.key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr, err := NewManager(
				&rest.Config{Host: "https://localhost:6443"},
				scheme,
				tt.metricsAddr,
				tt.metricsSecure,
				tt.certPath,
				tt.certName,
				tt.certKey,
				"0", // probeAddr disabled
				true,
				false, "", "",
				log,
			)

			assert.NoError(t, err)
			assert.NotNil(t, mgr)
		})
	}
}

func TestNewManager_LeaderElectionValidation(t *testing.T) {
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	log := zap.NewNop().Sugar()

	tests := []struct {
		name        string
		enabled     bool
		id          string
		namespace   string
		expectError bool
		errContains string
	}{
		{
			name:        "leader election disabled with empty ID is valid",
			enabled:     false,
			id:          "",
			namespace:   "",
			expectError: false,
		},
		{
			name:        "leader election enabled with valid ID",
			enabled:     true,
			id:          "my-lease",
			namespace:   "default",
			expectError: false,
		},
		{
			name:        "leader election enabled with empty ID returns error",
			enabled:     true,
			id:          "",
			namespace:   "default",
			expectError: true,
			errContains: "leaderElectionID must not be empty",
		},
		{
			name:        "leader election enabled with whitespace-only ID returns error",
			enabled:     true,
			id:          "   ",
			namespace:   "default",
			expectError: true,
			errContains: "leaderElectionID must not be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr, mgrErr := NewManager(
				&rest.Config{Host: "https://localhost:6443"},
				scheme,
				"0",        // metricsAddr
				false,      // metricsSecure
				"", "", "", // cert path/name/key
				"0",   // probeAddr
				false, // enableHTTP2
				tt.enabled, tt.id, tt.namespace,
				log,
			)

			if tt.expectError {
				assert.Error(t, mgrErr)
				assert.Nil(t, mgr)
				if tt.errContains != "" {
					assert.Contains(t, mgrErr.Error(), tt.errContains)
				}
			} else {
				assert.NoError(t, mgrErr)
				assert.NotNil(t, mgr)
			}
		})
	}
}

func TestNewManager_ProbeAddressConfigurations(t *testing.T) {
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	log := zap.NewNop().Sugar()

	// Note: We only test with disabled addresses to avoid port conflicts in CI
	// The probe address configuration is validated at manager creation time
	tests := []struct {
		name      string
		probeAddr string
	}{
		{
			name:      "probes disabled with 0",
			probeAddr: "0",
		},
		{
			name:      "probes disabled with empty string",
			probeAddr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr, err := NewManager(
				&rest.Config{Host: "https://localhost:6443"},
				scheme,
				"0", // metricsAddr disabled
				false,
				"", "", "",
				tt.probeAddr,
				false,
				false, "", "",
				log,
			)

			assert.NoError(t, err)
			assert.NotNil(t, mgr)
		})
	}
}

func TestNewManager_SchemeVariations(t *testing.T) {
	log := zap.NewNop().Sugar()

	t.Run("core scheme without breakglass types", func(t *testing.T) {
		coreScheme := runtime.NewScheme()
		require.NoError(t, corev1.AddToScheme(coreScheme))

		mgr, err := NewManager(
			&rest.Config{Host: "https://localhost:6443"},
			coreScheme,
			"0",
			false,
			"", "", "",
			"0",
			false,
			false, "", "",
			log,
		)

		// The manager needs core Secret types but not the Breakglass CRDs.
		assert.NoError(t, err)
		assert.NotNil(t, mgr)
	})

	t.Run("scheme with breakglass types", func(t *testing.T) {
		scheme := runtime.NewScheme()
		err := breakglassv1alpha1.AddToScheme(scheme)
		require.NoError(t, err)
		require.NoError(t, corev1.AddToScheme(scheme))

		mgr, err := NewManager(
			&rest.Config{Host: "https://localhost:6443"},
			scheme,
			"0",
			false,
			"", "", "",
			"0",
			false,
			false, "", "",
			log,
		)

		assert.NoError(t, err)
		assert.NotNil(t, mgr)
	})
}

func TestNewManager_RestConfigVariations(t *testing.T) {
	scheme := runtime.NewScheme()
	err := breakglassv1alpha1.AddToScheme(scheme)
	require.NoError(t, err)
	require.NoError(t, corev1.AddToScheme(scheme))

	log := zap.NewNop().Sugar()

	tests := []struct {
		name        string
		restCfg     *rest.Config
		expectError bool
	}{
		{
			name:        "nil config",
			restCfg:     nil,
			expectError: true,
		},
		{
			name: "config with host only",
			restCfg: &rest.Config{
				Host: "https://localhost:6443",
			},
			expectError: false,
		},
		{
			name: "config with bearer token",
			restCfg: &rest.Config{
				Host:        "https://localhost:6443",
				BearerToken: "test-token",
			},
			expectError: false,
		},
		{
			name: "config with timeout",
			restCfg: &rest.Config{
				Host:    "https://localhost:6443",
				Timeout: 30,
			},
			expectError: false,
		},
		{
			name: "config with QPS settings",
			restCfg: &rest.Config{
				Host:  "https://localhost:6443",
				QPS:   100,
				Burst: 200,
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr, err := NewManager(
				tt.restCfg,
				scheme,
				"0",
				false,
				"", "", "",
				"0",
				false,
				false, "", "",
				log,
			)

			if tt.expectError {
				assert.Error(t, err)
				assert.Nil(t, mgr)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, mgr)
			}
		})
	}
}

func TestAPIReplicaAuditReadiness(t *testing.T) {
	ctx := t.Context()
	svc := audit.NewService(nil, nil, zap.NewNop(), "hub")
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	check := auditConfigCheck(svc)
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	require.Error(t, check(req), "not ready before initial sync")
	configs := []*breakglassv1alpha1.AuditConfig{{
		ObjectMeta: metav1.ObjectMeta{Name: "local"},
		Spec: breakglassv1alpha1.AuditConfigSpec{Enabled: true, Sinks: []breakglassv1alpha1.AuditSinkConfig{{
			Name: "log", Type: breakglassv1alpha1.AuditSinkTypeLog,
		}}},
	}}
	require.NoError(t, svc.ReloadMultiple(ctx, configs))
	require.NoError(t, check(req))
	require.ErrorIs(t, svc.ReloadMultipleWithAvailability(ctx, configs, true), audit.ErrKeptPreviousPipeline)
	require.NoError(t, check(req), "unchanged pipeline still serving")
	require.Error(t, svc.ReloadMultipleWithAvailability(ctx, nil, true))
	require.Error(t, check(req), "no valid pipeline left")
	rejected := configs[0].DeepCopy()
	rejected.Name = "unsupported"
	rejected.Spec.Filtering = &breakglassv1alpha1.AuditFilterConfig{ExcludeNamespaces: &breakglassv1alpha1.NamespaceFilter{
		SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"private": "true"}}},
	}}
	require.NoError(t, svc.ReloadMultiple(ctx, configs))
	require.ErrorIs(t, svc.ReloadMultiple(ctx, []*breakglassv1alpha1.AuditConfig{rejected, configs[0]}), audit.ErrKeptPreviousPipeline)
	require.NoError(t, check(req), "an invalid addition leaves the unchanged sink active")
	require.Error(t, svc.ReloadMultiple(ctx, []*breakglassv1alpha1.AuditConfig{rejected}))
	require.Error(t, check(req), "deleting the running config must retire the sink")
	require.NoError(t, svc.ReloadMultiple(ctx, configs))
	require.NoError(t, check(req), "valid configuration restored")
	rejected.Name = configs[0].Name
	require.Error(t, svc.ReloadMultiple(ctx, []*breakglassv1alpha1.AuditConfig{rejected}))
	require.Error(t, check(req), "an invalid edit must not preserve the previous spec")
	require.NoError(t, svc.ReloadMultiple(ctx, nil))
	require.NoError(t, check(req), "intentionally disabled")
}

func TestInformerSyncReadyzCheck(t *testing.T) {
	tests := []struct {
		name        string
		cacheSynced bool
		expectError bool
	}{
		{
			name:        "returns nil when cache is synced",
			cacheSynced: true,
			expectError: false,
		},
		{
			name:        "returns error when cache is not synced",
			cacheSynced: false,
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := &fakeCacheSyncer{synced: tt.cacheSynced}
			checkFn := InformerSyncCheck(cache)

			req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
			err := checkFn(req)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "informer cache not synced")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
