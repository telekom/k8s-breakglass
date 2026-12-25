package cluster

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/flowcontrol"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestColdClusterLookupOnlyLoadsMatchingNames(t *testing.T) {
	var loaded []string
	hub := fake.NewClientBuilder().WithScheme(newTestClientProviderScheme()).
		WithObjects(clusterConfig("a", "target"), clusterConfig("b", "other"), clusterConfig("c", "target")).
		WithIndex(&breakglassv1alpha1.ClusterConfig{}, "metadata.name", func(obj client.Object) []string {
			return []string{obj.GetName()}
		}).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if err := c.List(ctx, list, opts...); err != nil {
					return err
				}
				for _, item := range list.(*breakglassv1alpha1.ClusterConfigList).Items {
					loaded = append(loaded, item.Name)
				}
				return nil
			},
		}).Build()
	provider := NewClientProvider(hub, zap.NewNop().Sugar())
	_, err := provider.GetAcrossAllNamespaces(t.Context(), "target")
	require.ErrorContains(t, err, "multiple ClusterConfigs")
	require.Equal(t, []string{"target", "target"}, loaded)
	loaded = nil
	// An explicit lookup proves existence, not uniqueness across namespaces.
	_, err = provider.GetInNamespace(t.Context(), "a", "target")
	require.NoError(t, err)
	_, err = provider.GetAcrossAllNamespaces(t.Context(), "target")
	require.ErrorContains(t, err, "multiple ClusterConfigs")
	require.Equal(t, []string{"target", "target"}, loaded)
	loaded = nil
	_, err = provider.GetRESTConfig(t.Context(), "target")
	require.ErrorContains(t, err, "multiple ClusterConfigs")
	require.Equal(t, []string{"target", "target"}, loaded)
}

// ============================================================================
// getRESTConfigFromOIDC Tests
// ============================================================================

func TestGetRESTConfigFromOIDC_Success(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create mock OIDC server
	tokenResp := tokenResponse{
		AccessToken: "test-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		discovery := oidcDiscovery{
			Issuer:        "http://" + r.Host,
			TokenEndpoint: "http://" + r.Host + "/token",
		}
		_ = json.NewEncoder(w).Encode(discovery)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(tokenResp)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	// Create client secret
	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "oidc-secret", Namespace: "default"},
		Data:       map[string][]byte{"client-secret": []byte("test-secret")},
	}

	// Create ClusterConfig with OIDC auth
	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "oidc-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.oidc-cluster.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name: "oidc-secret", Namespace: "default", Key: "client-secret",
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, clientSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	cfg, err := provider.GetRESTConfig(ctx, "default/oidc-cluster")
	require.NoError(t, err)
	assert.NotNil(t, cfg)
	assert.Equal(t, "https://api.oidc-cluster.example.com:6443", cfg.Host)
	assert.NotNil(t, cfg.WrapTransport, "WrapTransport should be set for OIDC auth")
}

func TestGetRESTConfigFromOIDC_NilOIDCProvider(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: "https://auth.example.com",
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
			},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cc).Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	// Set oidcProvider to nil to test error handling
	provider.oidcProvider = nil

	ctx := context.Background()
	_, err := provider.getRESTConfigFromOIDC(ctx, cc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OIDC provider not initialized")
}

func TestGetRESTConfig_OIDCWithCaching(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create mock OIDC server
	tokenCallCount := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		discovery := oidcDiscovery{
			Issuer:        "http://" + r.Host,
			TokenEndpoint: "http://" + r.Host + "/token",
		}
		_ = json.NewEncoder(w).Encode(discovery)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tokenCallCount++
		tokenResp := tokenResponse{AccessToken: "token", ExpiresIn: 3600}
		_ = json.NewEncoder(w).Encode(tokenResp)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "oidc-secret", Namespace: "default"},
		Data:       map[string][]byte{"client-secret": []byte("secret")},
	}

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cached-oidc-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name: "oidc-secret", Namespace: "default", Key: "client-secret",
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, clientSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()

	// First call - should cache the config
	cfg1, err := provider.GetRESTConfig(ctx, "default/cached-oidc-cluster")
	require.NoError(t, err)

	// Second call - should return cached config
	cfg2, err := provider.GetRESTConfig(ctx, "default/cached-oidc-cluster")
	require.NoError(t, err)

	// Should be the same pointer (cached)
	assert.Same(t, cfg1, cfg2)
}

func TestGetRESTConfig_InferOIDCAuthType(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		discovery := oidcDiscovery{
			Issuer:        "http://" + r.Host,
			TokenEndpoint: "http://" + r.Host + "/token",
		}
		_ = json.NewEncoder(w).Encode(discovery)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tokenResp := tokenResponse{AccessToken: "token", ExpiresIn: 3600}
		_ = json.NewEncoder(w).Encode(tokenResp)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "oidc-secret", Namespace: "default"},
		Data:       map[string][]byte{"client-secret": []byte("secret")},
	}

	// ClusterConfig without explicit authType but with OIDCAuth - should infer OIDC
	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "inferred-oidc-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			// No AuthType specified - should be inferred from OIDCAuth
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name: "oidc-secret", Namespace: "default", Key: "client-secret",
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, clientSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	cfg, err := provider.GetRESTConfig(ctx, "default/inferred-oidc-cluster")
	require.NoError(t, err)
	assert.NotNil(t, cfg)
	assert.NotNil(t, cfg.WrapTransport, "Should use OIDC auth (inferred)")
}

func TestGetRESTConfig_InferKubeconfigAuthType(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	// ClusterConfig without explicit authType but with KubeconfigSecretRef - should infer Kubeconfig
	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "inferred-kube-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			// No AuthType specified - should be inferred from KubeconfigSecretRef
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	cfg, err := provider.GetRESTConfig(ctx, "default/inferred-kube-cluster")
	require.NoError(t, err)
	assert.NotNil(t, cfg)
	assert.Nil(t, cfg.WrapTransport, "Should use Kubeconfig auth (no WrapTransport)")
}

func TestGetRESTConfig_NoAuthMethodConfigured(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// ClusterConfig without any auth configuration
	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "no-auth-cluster", Namespace: "default"},
		Spec:       breakglassv1alpha1.ClusterConfigSpec{
			// No AuthType, no OIDCAuth, no KubeconfigSecretRef
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetRESTConfig(ctx, "default/no-auth-cluster")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no authentication method configured")
}

func TestGetRESTConfig_UnsupportedAuthType(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// ClusterConfig with unsupported auth type
	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "unsupported-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: "UnsupportedType",
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetRESTConfig(ctx, "default/unsupported-cluster")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported auth type")
}

func TestGetRESTConfig_OIDCWithQPSAndBurst(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		discovery := oidcDiscovery{
			Issuer:        "http://" + r.Host,
			TokenEndpoint: "http://" + r.Host + "/token",
		}
		_ = json.NewEncoder(w).Encode(discovery)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		tokenResp := tokenResponse{AccessToken: "token", ExpiresIn: 3600}
		_ = json.NewEncoder(w).Encode(tokenResp)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "oidc-secret", Namespace: "default"},
		Data:       map[string][]byte{"client-secret": []byte("secret")},
	}

	qps := int32(100)
	burst := int32(200)

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "oidc-qps-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			QPS:      &qps,
			Burst:    &burst,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name: "oidc-secret", Namespace: "default", Key: "client-secret",
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, clientSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	cfg, err := provider.GetRESTConfig(ctx, "default/oidc-qps-cluster")
	require.NoError(t, err)
	assert.Equal(t, float32(100), cfg.QPS)
	assert.Equal(t, 200, cfg.Burst)
}

// ============================================================================
// Invalidation and Cache Eviction Tests
// ============================================================================

func TestEvictClusterLocked_RemovesAllRelatedData(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "evict-test", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()

	// Load the config to populate caches
	_, err := provider.GetRESTConfig(ctx, "default/evict-test")
	require.NoError(t, err)
	_, err = provider.GetInNamespace(ctx, "default", "evict-test")
	require.NoError(t, err)

	// Verify caches are populated
	provider.mu.RLock()
	assert.NotEmpty(t, provider.data)
	assert.NotEmpty(t, provider.rest)
	assert.True(t, provider.IsSecretTracked("default", "kube-secret"))
	provider.mu.RUnlock()

	// Evict the cluster
	provider.Invalidate("default", "evict-test")

	// Verify caches are cleared
	provider.mu.RLock()
	defer provider.mu.RUnlock()

	// The data map should be empty for this cluster
	for k := range provider.data {
		assert.NotContains(t, k, "evict-test")
	}
	_, hasRest := provider.rest["evict-test"]
	assert.False(t, hasRest)
}

func TestInvalidateSecret_RemovesMultipleClusters(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	// Two clusters using the same secret
	cc1 := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-1", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "shared-secret", Namespace: "default",
			},
		},
	}
	cc2 := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-2", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "shared-secret", Namespace: "default",
			},
		},
	}

	sharedSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc1, &cc2, &sharedSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()

	// Load both configs
	first, err := provider.GetRESTConfig(ctx, "cluster-1")
	require.NoError(t, err)
	second, err := provider.GetRESTConfig(ctx, "cluster-2")
	require.NoError(t, err)

	// Both should be tracked
	assert.True(t, provider.IsSecretTracked("default", "shared-secret"))
	assert.False(t, provider.IsSecretTracked("other", "shared-secret"))
	provider.InvalidateSecret("other", "shared-secret")
	unchanged, err := provider.GetRESTConfig(ctx, "cluster-1")
	require.NoError(t, err)
	require.Same(t, first, unchanged)
	provider.Invalidate("default", "cluster-2")
	require.True(t, provider.IsSecretTracked("default", "shared-secret"))
	reloaded, err := provider.GetRESTConfig(ctx, "cluster-2")
	require.NoError(t, err)
	require.NotSame(t, second, reloaded)

	// Invalidate the shared secret
	provider.InvalidateSecret("default", "shared-secret")

	assert.False(t, provider.IsSecretTracked("default", "shared-secret"))
	for name, previous := range map[string]*rest.Config{"cluster-1": first, "cluster-2": reloaded} {
		fresh, err := provider.GetRESTConfig(ctx, name)
		require.NoError(t, err)
		require.NotSame(t, previous, fresh)
		explicit, err := provider.GetRESTConfig(ctx, "default/"+name)
		require.NoError(t, err)
		require.Same(t, fresh, explicit)
	}
}

// ============================================================================
// getRESTConfigFromKubeconfig Edge Cases
// ============================================================================

func TestGetRESTConfigFromKubeconfig_CustomSecretKey(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "custom-key-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "kube-secret",
				Namespace: "default",
				Key:       "custom-kubeconfig-key",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"custom-kubeconfig-key": kubeYAML},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	cfg, err := provider.GetRESTConfig(ctx, "default/custom-key-cluster")
	require.NoError(t, err)
	assert.Equal(t, "https://api.example.com:6443", cfg.Host)
}

func TestGetRESTConfigFromKubeconfig_WithQPSAndBurst(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	qps := int32(50)
	burst := int32(100)

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "qps-burst-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			QPS:   &qps,
			Burst: &burst,
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	cfg, err := provider.GetRESTConfig(ctx, "default/qps-burst-cluster")
	require.NoError(t, err)
	assert.Equal(t, float32(50), cfg.QPS)
	assert.Equal(t, 100, cfg.Burst)
}

func TestGetRESTConfigFromKubeconfig_InvalidKubeconfig(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "invalid-kube-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": []byte("invalid-kubeconfig-yaml")},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetRESTConfig(ctx, "default/invalid-kube-cluster")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse kubeconfig")
}

func TestGetRESTConfigFromKubeconfig_SecretNotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "missing-secret-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "non-existent-secret", Namespace: "default",
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetRESTConfig(ctx, "default/missing-secret-cluster")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fetch kubeconfig secret")
	require.False(t, provider.IsSecretTracked("default", "non-existent-secret"))
}

func TestGetRESTConfigFromKubeconfig_MissingKubeconfigSecretRef(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "no-ref-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeKubeconfig,
			// KubeconfigSecretRef is nil
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(cc).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetRESTConfig(ctx, "default/no-ref-cluster")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "kubeconfigSecretRef is required")
}

// ============================================================================
// GetAcrossAllNamespaces Tests
// ============================================================================

func TestGetAcrossAllNamespaces_CachesResult(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "any-ns-cluster", Namespace: "some-namespace"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "secret", Namespace: "some-namespace",
			},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()

	// First call - should fetch from API
	result1, err := provider.GetAcrossAllNamespaces(ctx, "any-ns-cluster")
	require.NoError(t, err)
	assert.Equal(t, "any-ns-cluster", result1.Name)
	assert.Equal(t, "some-namespace", result1.Namespace)

	// Second call - should return cached
	result2, err := provider.GetAcrossAllNamespaces(ctx, "any-ns-cluster")
	require.NoError(t, err)

	// Note: With legacy behavior (empty namespace key), pointers may differ
	// but the data should be the same
	assert.Equal(t, result1.Name, result2.Name)
	assert.Equal(t, result1.Namespace, result2.Namespace)
}

func TestGetAcrossAllNamespaces_NotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetAcrossAllNamespaces(ctx, "non-existent")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrClusterConfigNotFound)
}

// ============================================================================
// Cache TTL Tests
// ============================================================================

func TestRESTConfigCacheTTL_Expiry(t *testing.T) {
	// Test that cache entries have proper expiry times set
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "ttl-test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		Build()
	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())

	ctx := context.Background()
	_, err := provider.GetRESTConfig(ctx, "default/ttl-test-cluster")
	require.NoError(t, err)

	// Check that the cache entry has an expiry time
	provider.mu.RLock()
	cached, ok := provider.rest["default/ttl-test-cluster"]
	provider.mu.RUnlock()

	require.True(t, ok)
	assert.False(t, cached.expiresAt.IsZero())
	assert.True(t, cached.expiresAt.After(time.Now()))
}

// ============================================================================
// Race Condition Prevention Tests
// ============================================================================

func TestWebhookClientsShareOneBudgetUntilConfigExpiry(t *testing.T) {
	ctx := t.Context()
	p, _ := registryTestProvider(t, mustBuildKubeconfigYAML("https://target.example"))
	cfg, err := p.GetRESTConfig(ctx, "target")
	require.NoError(t, err)
	invalid := rest.CopyConfig(cfg)
	invalid.QPS, invalid.Burst = 10, 0
	p.rest["target"].config = invalid
	_, err = p.GetWebhookClients(ctx, "target")
	require.ErrorIs(t, err, ErrWebhookClientBuild)
	require.ErrorContains(t, err, "burst is required")

	explicit := rest.CopyConfig(cfg)
	explicit.QPS, explicit.Burst = 1, 1
	p.rest["target"].config = explicit
	clients, err := p.GetWebhookClients(ctx, "target")
	require.NoError(t, err)
	require.Equal(t, "target.example", clients.Core.RESTClient().Get().URL().Host)
	full, err := p.GetClientset(ctx, "registry/target")
	require.NoError(t, err)
	require.Equal(t, "target.example", full.AuthorizationV1().RESTClient().Get().URL().Host)
	reused, err := p.GetWebhookClients(ctx, "registry/target")
	require.NoError(t, err)
	require.Same(t, clients.Config.RateLimiter, reused.Config.RateLimiter)
	bareAgain, err := p.GetWebhookClients(ctx, "target")
	require.NoError(t, err)
	require.Same(t, clients, bareAgain)
	require.True(t, clients.Authorization.RESTClient().GetRateLimiter().TryAccept())
	require.False(t, reused.Core.RESTClient().GetRateLimiter().TryAccept(), "a core read cannot spend a second burst")
	require.True(t, full.CoreV1().RESTClient().GetRateLimiter().TryAccept(), "non-webhook clients are independent")

	p.rest["target"].expiresAt = time.Now().Add(-time.Second)
	require.ErrorIs(t, clients.WhileCurrent("target", nil, func() {
		t.Fatal("an expired client published a capability")
	}), remoteclient.ErrSuperseded)
	fresh, err := p.GetWebhookClients(ctx, "target")
	require.NoError(t, err)
	require.NotSame(t, clients, fresh)
	shared, err := p.GetRESTConfig(ctx, "target")
	require.NoError(t, err)
	require.Nil(t, shared.RateLimiter, "do not mutate the shared rest.Config")
	// A fresh default budget covers 2,500 decisions needing both a probe and a core read.
	for range 2500 {
		require.True(t, fresh.Authorization.RESTClient().GetRateLimiter().TryAccept())
		require.True(t, fresh.Core.RESTClient().GetRateLimiter().TryAccept())
	}
}

func TestConcurrentWebhookAndFullClientPublication(t *testing.T) {
	p, _ := registryTestProvider(t, mustBuildKubeconfigYAML("https://target.example"))
	ctx := t.Context()
	var wg sync.WaitGroup
	var first atomic.Pointer[WebhookClients]
	for i := range 32 {
		wg.Go(func() {
			if i%2 == 0 {
				_, err := p.GetClientset(ctx, "registry/target")
				assert.NoError(t, err)
			}
			name := "target"
			if i%4 < 2 {
				name = "registry/target"
			}
			clients, err := p.GetWebhookClients(ctx, name)
			if assert.NoError(t, err) {
				first.CompareAndSwap(nil, clients)
				assert.Same(t, first.Load().Config.RateLimiter, clients.Config.RateLimiter, "concurrent builds must not split the spoke's budget")
			}
		})
	}
	wg.Wait()
}

func TestWarmWebhookClientsRespectOpenCircuit(t *testing.T) {
	hub, _ := registryTestProvider(t, mustBuildKubeconfigYAML("https://target.example"))
	cb := DefaultClusterCircuitBreakerConfig()
	cb.Enabled, cb.FailureThreshold = true, 1
	p := NewClientProviderWithCircuitBreaker(hub.k8s, zap.NewNop().Sugar(), cb)
	_, err := p.GetWebhookClients(t.Context(), "target")
	require.NoError(t, err)
	p.RecordFailure("registry/target", &TransientServerError{StatusCode: http.StatusServiceUnavailable})
	_, err = p.GetWebhookClients(t.Context(), "target")
	require.ErrorIs(t, err, ErrCircuitOpen)
}

type rotatingLimiter struct {
	flowcontrol.RateLimiter
	rotate func()
}

func (l rotatingLimiter) Wait(ctx context.Context) error {
	l.rotate()
	return l.RateLimiter.Wait(ctx)
}

func TestWebhookDuplicateDuringThrottle(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	surfaces := []struct {
		name string
		call func(context.Context, *WebhookClients) error
	}{
		{
			name: "authorization",
			call: func(ctx context.Context, current *WebhookClients) error {
				_, err := current.Authorization.SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{}, metav1.CreateOptions{})
				return err
			},
		},
		{
			name: "self_sar",
			call: func(ctx context.Context, current *WebhookClients) error {
				_, err := current.Authorization.RESTClient().Post().Resource("selfsubjectaccessreviews").Body([]byte("{}")).DoRaw(ctx)
				return err
			},
		},
		{
			name: "core_pod",
			call: func(ctx context.Context, current *WebhookClients) error {
				_, err := current.Core.Pods("default").Get(ctx, "app", metav1.GetOptions{})
				return err
			},
		},
		{
			name: "core_namespace",
			call: func(ctx context.Context, current *WebhookClients) error {
				_, err := current.Core.Namespaces().Get(ctx, "default", metav1.GetOptions{})
				return err
			},
		},
		{
			name: "config_discovery",
			call: func(ctx context.Context, current *WebhookClients) error {
				dc, err := discovery.NewDiscoveryClientForConfig(current.Config)
				if err != nil {
					return err
				}
				_, err = dc.ServerVersionWithContext(ctx)
				return err
			},
		},
		{
			name: "config_impersonation",
			call: func(ctx context.Context, current *WebhookClients) error {
				cfg := rest.CopyConfig(current.Config)
				cfg.Impersonate = rest.ImpersonationConfig{UserName: "system:auth-checker", UID: "probe-uid"}
				auth, err := NewAuthorizationClient(cfg)
				if err != nil {
					return err
				}
				_, err = auth.SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{}, metav1.CreateOptions{})
				return err
			},
		},
	}

	for _, surface := range surfaces {
		t.Run(surface.name, func(t *testing.T) {
			ctx := t.Context()
			var dispatched atomic.Int32
			spoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatched.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/version":
					_, _ = w.Write([]byte(`{"major":"1","minor":"36","gitVersion":"v1.36.0"}`))
				case "/api/v1/namespaces/default":
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}`))
				case "/api/v1/namespaces/default/pods/app":
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"app","namespace":"default"}}`))
				case "/apis/authorization.k8s.io/v1/subjectaccessreviews":
					_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`))
				case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
					_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{"allowed":true}}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer spoke.Close()
			p, _ := registryTestProvider(t, mustBuildKubeconfigYAML(spoke.URL))
			rc, err := p.GetRESTConfig(ctx, "target")
			require.NoError(t, err)
			cfg := rest.CopyConfig(rc)
			cfg.RateLimiter = &rotatingLimiter{flowcontrol.NewFakeAlwaysRateLimiter(), sync.OnceFunc(func() {
				require.NoError(t, p.k8s.Create(ctx, clusterConfig("other", "target")))
				_, lookupErr := p.GetInNamespace(ctx, "other", "target")
				require.NoError(t, lookupErr)
			})}
			p.rest["target"].config = cfg
			bare, err := p.GetWebhookClients(ctx, "target")
			require.NoError(t, err)
			explicit, err := p.GetWebhookClients(ctx, "registry/target")
			require.NoError(t, err)

			_, err = DoWebhookRequest(ctx, "target", bare, func(current *WebhookClients) (struct{}, error) {
				return struct{}{}, surface.call(ctx, current)
			})
			require.ErrorContains(t, err, "multiple ClusterConfigs")
			require.ErrorIs(t, surface.call(ctx, bare), remoteclient.ErrSuperseded)
			require.Zero(t, dispatched.Load(), "the queued bare request must not reach the spoke")
			require.NoError(t, surface.call(ctx, explicit))
			require.Equal(t, int32(1), dispatched.Load())
		})
	}
}

func TestWebhookBareAliasRetryPreservesOriginalTarget(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	ctx := t.Context()
	var dispatched atomic.Int32
	spoke := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dispatched.Add(1) }))
	defer spoke.Close()
	p, _ := registryTestProvider(t, mustBuildKubeconfigYAML(spoke.URL))
	rc, err := p.GetRESTConfig(ctx, "target")
	require.NoError(t, err)
	cfg := rest.CopyConfig(rc)
	cfg.RateLimiter = &rotatingLimiter{flowcontrol.NewFakeAlwaysRateLimiter(), sync.OnceFunc(func() {
		original, lookupErr := p.GetAcrossAllNamespaces(ctx, "target")
		require.NoError(t, lookupErr)
		require.NoError(t, p.k8s.Delete(ctx, original.DeepCopy()))
		p.Invalidate(original.Namespace, original.Name)
		replacement := original.DeepCopy()
		replacement.UID, replacement.ResourceVersion, replacement.Namespace = "new-uid", "", "other"
		require.NoError(t, p.k8s.Create(ctx, replacement))
	})}
	p.rest["target"].config = cfg

	bare, err := p.GetWebhookClients(ctx, "target")
	require.NoError(t, err)
	_, err = DoWebhookRequest(ctx, "target", bare, func(current *WebhookClients) (*corev1.Namespace, error) {
		return current.Core.Namespaces().Get(ctx, "default", metav1.GetOptions{})
	})
	require.ErrorIs(t, err, remoteclient.ErrSuperseded)
	require.Zero(t, dispatched.Load(), "do not retry against another UID even if the spec is identical")
}

func TestWebhookRetryDuringKubeconfigRotation(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	for _, change := range []string{"token only", "server", "base path", "TLS server name", "CA bundle", "TLS verification"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			var dispatched atomic.Int32
			spoke := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatched.Add(1)
				assert.Equal(t, "Bearer refreshed", r.Header.Get("Authorization"))
				assert.Equal(t, "/apis/authorization.k8s.io/v1/subjectaccessreviews", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`))
			}))
			defer spoke.Close()
			kube, err := clientcmd.Load(mustBuildKubeconfigYAML(spoke.URL))
			require.NoError(t, err)
			active := kube.Contexts[kube.CurrentContext]
			server, auth := kube.Clusters[active.Cluster], kube.AuthInfos[active.AuthInfo]
			if change == "TLS verification" {
				server.InsecureSkipTLSVerify = true
			} else {
				server.CertificateAuthorityData = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: spoke.Certificate().Raw})
			}
			auth.Token = "refreshed"
			updated, err := clientcmd.Write(*kube)
			require.NoError(t, err)

			auth.Token = "original"
			switch change {
			case "server":
				old := httptest.NewTLSServer(spoke.Config.Handler)
				defer old.Close()
				server.Server = old.URL
			case "base path":
				server.Server += "/original"
			case "TLS server name":
				server.TLSServerName = "original.example"
			case "CA bundle":
				_, _, server.CertificateAuthorityData = generateTestCACert(t)
			case "TLS verification":
				server.InsecureSkipTLSVerify = false
			}
			initial, err := clientcmd.Write(*kube)
			require.NoError(t, err)
			p, secret := registryTestProvider(t, initial)
			rc, err := p.GetRESTConfig(ctx, "target")
			require.NoError(t, err)
			cfg := rest.CopyConfig(rc)
			cfg.RateLimiter = rotatingLimiter{flowcontrol.NewFakeAlwaysRateLimiter(), sync.OnceFunc(func() {
				secret.Data["value"] = updated
				require.NoError(t, p.k8s.Update(ctx, secret))
				p.InvalidateSecret(secret.Namespace, secret.Name)
			})}
			p.rest["target"].config = cfg
			clients, err := p.GetWebhookClients(ctx, "target")
			require.NoError(t, err)
			review := func(current *WebhookClients) (*authorizationv1.SubjectAccessReview, error) {
				return current.Authorization.SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{}, metav1.CreateOptions{})
			}
			resp, err := DoWebhookRequest(ctx, "target", clients, review)
			if change != "token only" {
				require.ErrorIs(t, err, remoteclient.ErrSuperseded)
				require.Zero(t, dispatched.Load(), "a queued SAR must not follow a changed endpoint or TLS trust")
				fresh, refreshErr := p.GetWebhookClients(ctx, "target")
				require.NoError(t, refreshErr)
				resp, err = review(fresh)
			}
			require.NoError(t, err)
			require.True(t, resp.Status.Allowed)
			require.Equal(t, int32(1), dispatched.Load())
		})
	}
}

func TestWebhookReadRetryBound(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cancel   bool
		attempts int
	}{
		{"both clients superseded", false, 2},
		{"canceled before reacquisition", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p, _ := registryTestProvider(t, mustBuildKubeconfigYAML("https://target.example"))
			clients, err := p.GetWebhookClients(ctx, "target")
			require.NoError(t, err)
			calls := 0
			_, err = DoWebhookRequest(ctx, "target", clients, func(current *WebhookClients) (*corev1.Pod, error) {
				calls++
				if calls > 1 {
					require.NotSame(t, clients, current)
				}
				p.Invalidate("registry", "target")
				pod, err := current.Core.Pods("default").Get(ctx, "test", metav1.GetOptions{})
				if tc.cancel {
					cancel()
				}
				return pod, err
			})
			require.ErrorIs(t, err, remoteclient.ErrSuperseded)
			require.Equal(t, tc.attempts, calls)
		})
	}
}

func TestGetClientsetRetriesSupersededSecretReadOnce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rotations int
	}{
		{"rotated once", 1},
		{"both reads invalidated", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "target-kubeconfig"},
				Data:       map[string][]byte{"value": mustBuildKubeconfigYAML("https://old.example")},
			}
			var provider *ClientProvider
			reads := 0
			hub := fake.NewClientBuilder().WithScheme(newTestClientProviderScheme()).
				WithObjects(clusterConfig("hub", "target"), secret).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						err := c.Get(ctx, key, obj, opts...)
						if err == nil && key.Name == secret.Name {
							reads++
							if reads <= tc.rotations {
								secret.Data["value"] = mustBuildKubeconfigYAML("https://new.example")
								require.NoError(t, c.Update(ctx, secret))
								provider.InvalidateSecret(key.Namespace, key.Name)
							}
						}
						return err
					},
				}).Build()
			provider = NewClientProvider(hub, zap.NewNop().Sugar())
			cs, err := provider.GetClientset(t.Context(), "target")
			require.Equal(t, 2, reads)
			if tc.rotations == 2 {
				require.ErrorIs(t, err, remoteclient.ErrSuperseded)
				require.Nil(t, cs)
				return
			}
			require.NoError(t, err)
			require.Equal(t, "new.example", cs.CoreV1().RESTClient().Get().URL().Host)
		})
	}
}

func TestWebhookClientsShareKubeconfigFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		readErr error
		data    map[string][]byte
		want    string
	}{
		{name: "hub timeout", readErr: context.DeadlineExceeded, want: "fetch kubeconfig secret"},
		{name: "missing key", want: "missing key value"},
		{name: "malformed", data: map[string][]byte{"value": []byte("invalid kubeconfig")}, want: "parse kubeconfig"},
		{name: "canceled leader"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "target-kubeconfig"},
					Data:       map[string][]byte{"value": mustBuildKubeconfigYAML("https://recovered.example")},
				}
				release := make(chan struct{})
				var reads atomic.Int32
				hub := fake.NewClientBuilder().WithScheme(newTestClientProviderScheme()).
					WithObjects(clusterConfig("hub", "target"), secret).
					WithInterceptorFuncs(interceptor.Funcs{
						Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
							s, ok := obj.(*corev1.Secret)
							if !ok || reads.Add(1) != 1 {
								return c.Get(ctx, key, obj, opts...)
							}
							<-release
							if err := ctx.Err(); err != nil {
								return err
							}
							s.Data = tc.data
							return tc.readErr
						},
					}).Build()
				p := NewClientProvider(hub, zap.NewNop().Sugar())
				leader, cancel := context.WithCancel(t.Context())
				defer cancel()
				first := make(chan error, 1)
				go func() {
					_, err := p.GetWebhookClients(leader, "hub/target")
					first <- err
				}()
				synctest.Wait()
				const waiters = 63
				results := make(chan error, waiters)
				for i := range waiters {
					go func() {
						_, err := p.GetWebhookClients(t.Context(), []string{"target", "hub/target"}[i%2])
						results <- err
					}()
				}
				synctest.Wait()
				if tc.want == "" {
					cancel()
				}
				close(release)
				err := <-first
				if tc.want == "" {
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.ErrorContains(t, err, tc.want)
				}
				for range waiters {
					if tc.want == "" {
						require.NoError(t, <-results)
					} else {
						require.EqualError(t, <-results, err.Error())
					}
				}
				if tc.want != "" {
					require.Equal(t, int32(1), reads.Load())
					require.False(t, p.IsSecretTracked(secret.Namespace, secret.Name))
				}
				clients, err := p.GetWebhookClients(t.Context(), "target")
				require.NoError(t, err)
				require.Equal(t, "https://recovered.example", clients.Config.Host)
				require.Equal(t, int32(2), reads.Load())
			})
		})
	}
}

func TestKubeconfigReadFencing(t *testing.T) {
	for _, change := range []string{"rotation", "duplicate name", "cluster deletion", "privileged refresh"} {
		t.Run(change, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			target, warm := clusterConfig("hub", "target"), clusterConfig("hub", "warm")
			target.UID = "target-uid"
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "target-kubeconfig"},
				Data:       map[string][]byte{"value": mustBuildKubeconfigYAML("https://old.example")},
			}
			warmSecret := secret.DeepCopy()
			warmSecret.Name = "warm-kubeconfig"
			entered, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			var paused atomic.Bool
			hub := fake.NewClientBuilder().WithScheme(newTestClientProviderScheme()).
				WithObjects(target, warm, secret, warmSecret).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						err := c.Get(ctx, key, obj, opts...)
						if key.Name == secret.Name && paused.CompareAndSwap(false, true) {
							close(entered)
							<-release
						}
						return err
					},
				}).Build()
			p := NewClientProvider(hub, zap.NewNop().Sugar())
			ready, err := p.GetRESTConfig(ctx, warm.Name)
			require.NoError(t, err)
			result := make(chan error, 1)
			go func() {
				_, err := p.GetRESTConfig(ctx, target.Name)
				result <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("target read did not start")
			}

			hit := make(chan *rest.Config, 1)
			go func() {
				cfg, _ := p.GetRESTConfig(ctx, warm.Name)
				hit <- cfg
			}()
			select {
			case cfg := <-hit:
				require.Same(t, ready, cfg)
			case <-time.After(5 * time.Second):
				t.Fatal("unrelated warm lookup blocked by the Secret GET")
			}
			require.True(t, p.IsSecretTracked("hub", secret.Name))
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			_, err = p.GetRESTConfig(cancelled, "hub/target")
			require.ErrorIs(t, err, context.Canceled)

			switch change {
			case "privileged refresh":
				wait, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
				_, _, err := p.GetRESTConfigForPrivilegedOperation(wait, target.Name)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				resume()
				require.NoError(t, <-result, "a competing refresh must not supersede the first reader")
				_, snapshot, err := p.GetRESTConfigForPrivilegedOperation(ctx, "hub/target")
				require.NoError(t, err)
				defer p.ReleasePrivilegedOperationClusterConfig(snapshot)
				require.NoError(t, p.ValidatePrivilegedOperationClusterConfig(ctx, snapshot))
				return
			case "rotation":
				secret.Data["value"] = mustBuildKubeconfigYAML("https://new.example")
				require.NoError(t, hub.Update(ctx, secret))
				p.InvalidateSecret("hub", secret.Name)
				// The new generation can finish before the stale one returns.
				fresh, err := p.GetRESTConfig(ctx, "hub/target")
				require.NoError(t, err)
				require.Equal(t, "https://new.example", fresh.Host)
			case "cluster deletion":
				require.NoError(t, hub.Delete(ctx, target))
				p.Invalidate("hub", target.Name)
			case "duplicate name":
				require.NoError(t, hub.Create(ctx, clusterConfig("other", target.Name)))
				_, err = p.GetInNamespace(ctx, "other", target.Name)
				require.NoError(t, err)
			}
			resume()
			require.ErrorIs(t, <-result, remoteclient.ErrSuperseded)
			cfg, err := p.GetRESTConfig(ctx, target.Name)
			switch change {
			case "rotation":
				require.NoError(t, err)
				require.Equal(t, "https://new.example", cfg.Host)
			case "cluster deletion":
				require.ErrorIs(t, err, ErrClusterConfigNotFound)
			case "duplicate name":
				require.ErrorContains(t, err, "multiple ClusterConfigs")
			}
		})
	}
}

// TestGetRESTConfig_ConcurrentAccess_SingleFetch verifies the double-checked locking pattern
// prevents redundant REST config creation. When multiple goroutines simultaneously request
// the same (uncached) REST config, only ONE should perform the actual fetch operation.
// This is the key test for PR #296 - verifying the race condition is actually fixed.
func TestGetRESTConfig_ConcurrentAccess_SingleFetch(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "concurrent-test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	// Track how many times the secret is fetched (this is the expensive operation
	// that the double-checked locking should prevent from happening multiple times)
	var secretFetchCount atomic.Int32

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				// Track secret fetches specifically (the expensive operation in kubeconfig flow)
				if _, isSecret := obj.(*corev1.Secret); isSecret {
					secretFetchCount.Add(1)
					// Add a small delay to increase the chance of race conditions manifesting
					time.Sleep(10 * time.Millisecond)
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())
	ctx := context.Background()

	// Launch multiple goroutines all requesting the same REST config simultaneously
	const numGoroutines = 10
	var wg sync.WaitGroup
	var results [numGoroutines]*rest.Config
	var errors [numGoroutines]error
	start := make(chan struct{})

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start // Wait for all goroutines to be ready
			name := cc.Name
			if idx%2 == 0 {
				name = cacheKey(cc.Namespace, name)
			}
			results[idx], errors[idx] = provider.GetRESTConfig(ctx, name)
		}(i)
	}

	// Release all goroutines at once to maximize contention
	close(start)
	wg.Wait()

	// All goroutines should succeed
	for i := 0; i < numGoroutines; i++ {
		require.NoError(t, errors[i], "goroutine %d should not fail", i)
		require.NotNil(t, results[i], "goroutine %d should get a valid config", i)
	}

	// All goroutines should get the same cached result (pointer equality)
	for i := 1; i < numGoroutines; i++ {
		assert.Same(t, results[0], results[i],
			"goroutine %d should get same cached pointer as goroutine 0", i)
	}

	// The key assertion: the secret should only be fetched ONCE despite concurrent access.
	// Without the double-checked locking fix, each goroutine would fetch the secret,
	// resulting in secretFetchCount == numGoroutines (or close to it).
	// With the fix, only the first goroutine to acquire the write lock performs the fetch.
	fetchCount := secretFetchCount.Load()
	assert.Equal(t, int32(1), fetchCount,
		"secret should be fetched exactly once; got %d fetches (race condition not prevented)", fetchCount)

	t.Logf("Success: %d goroutines, only %d secret fetch(es)", numGoroutines, fetchCount)
}

// TestGetRESTConfig_ConcurrentAccess_ExpiredCache verifies that when a cache entry expires
// and multiple goroutines request it simultaneously, only ONE refresh operation occurs.
func TestGetRESTConfig_ConcurrentAccess_ExpiredCache(t *testing.T) {
	// Save original TTL and restore after test
	originalTTL := KubeconfigCacheTTL
	KubeconfigCacheTTL = 50 * time.Millisecond
	defer func() { KubeconfigCacheTTL = originalTTL }()

	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	kubeYAML := mustBuildKubeconfigYAML("https://api.example.com:6443")

	cc := breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "expiry-test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "kube-secret", Namespace: "default",
			},
		},
	}

	kubeSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-secret", Namespace: "default"},
		Data:       map[string][]byte{"value": kubeYAML},
	}

	var secretFetchCount atomic.Int32

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&cc, &kubeSecret).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, isSecret := obj.(*corev1.Secret); isSecret {
					secretFetchCount.Add(1)
					time.Sleep(10 * time.Millisecond)
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	provider := NewClientProvider(fakeClient, zaptest.NewLogger(t).Sugar())
	ctx := context.Background()

	// First call to populate the cache
	_, err := provider.GetRESTConfig(ctx, "default/expiry-test-cluster")
	require.NoError(t, err)
	initialFetches := secretFetchCount.Load()
	require.Equal(t, int32(1), initialFetches, "initial fetch should happen once")

	// Wait for cache to expire
	time.Sleep(100 * time.Millisecond)

	// Reset counter for the next phase
	secretFetchCount.Store(0)

	// Now launch concurrent requests after cache expiry
	const numGoroutines = 5
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = provider.GetRESTConfig(ctx, "default/expiry-test-cluster")
		}()
	}

	close(start)
	wg.Wait()

	refreshFetches := secretFetchCount.Load()
	assert.Equal(t, int32(1), refreshFetches,
		"cache refresh should trigger exactly one fetch; got %d (race condition on expiry)", refreshFetches)
}

func TestCircuitBreakerGateOnCacheHit_BareName(t *testing.T) {
	// 1) Enable circuit breakers
	config := ClusterCircuitBreakerConfig{
		Enabled:             true,
		FailureThreshold:    3,
		OpenDuration:        1 * time.Minute,
		HalfOpenMaxRequests: 1,
	}

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-cluster",
			Namespace: "test-ns",
		},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeKubeconfig,
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "test-secret",
				Namespace: "test-ns",
			},
		},
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-secret",
			Namespace: "test-ns",
		},
		Data: map[string][]byte{
			"value": []byte(`
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://test
  name: test
contexts:
- context:
    cluster: test
    user: test
  name: test
current-context: test
`),
		},
	}

	var reads int
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cc, sec).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*corev1.Secret); ok {
					reads++
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()
	p := NewClientProviderWithCircuitBreaker(hub, zap.NewNop().Sugar(), config)

	// 2) An indexed bare lookup reuses the canonical config without a second GET.
	canonicalKey := cacheKey(cc.Namespace, cc.Name)
	explicit, err := p.GetRESTConfig(t.Context(), canonicalKey)
	require.NoError(t, err)
	cb := p.circuitBreakers.Get(canonicalKey)
	cb.mu.Lock()
	cb.transitionToLocked(CircuitOpen)
	cb.mu.Unlock()
	_, err = p.GetRESTConfig(t.Context(), cc.Name)
	require.ErrorIs(t, err, ErrCircuitOpen, "canonical reuse must not bypass the breaker")
	cb.mu.Lock()
	cb.transitionToLocked(CircuitClosed)
	cb.mu.Unlock()
	cfg, err := p.GetRESTConfig(context.Background(), "test-cluster")
	require.NoError(t, err)
	require.Same(t, explicit, cfg)
	require.Equal(t, 1, reads)

	epoch, err := p.AllowCluster("test-cluster")
	require.NoError(t, err)
	p.RecordFailureAtEpoch("test-cluster", epoch, context.DeadlineExceeded)
	p.RecordSuccessAtEpoch("test-cluster", epoch)
	p.RecordFailure("test-cluster", context.DeadlineExceeded)
	p.RecordSuccess("test-cluster")

	p.circuitBreakers.mu.RLock()
	_, canonicalTracked := p.circuitBreakers.breakers[canonicalKey]
	_, bareTracked := p.circuitBreakers.breakers["test-cluster"]
	p.circuitBreakers.mu.RUnlock()
	assert.True(t, canonicalTracked, "manual circuit breaker helpers should use the canonical key")
	assert.False(t, bareTracked, "manual circuit breaker helpers must not create a duplicate bare-name breaker")

	// 3) Force the canonical breaker to CircuitOpen
	cb.mu.Lock()
	cb.transitionToLocked(CircuitOpen)
	cb.mu.Unlock()

	// 4) Call GetRESTConfig again with the bare name and assert it returns ErrCircuitOpen even on cache hit
	cfg2, err2 := p.GetRESTConfig(context.Background(), "test-cluster")
	assert.ErrorIs(t, err2, ErrCircuitOpen)
	assert.Nil(t, cfg2)
}
