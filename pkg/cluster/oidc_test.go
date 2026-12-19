/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
	"go.uber.org/zap"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestOIDCTokenProvider_NewProvider(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(client, log)

	assert.NotNil(t, provider)
	assert.NotNil(t, provider.k8s)
	assert.NotNil(t, provider.log)
	assert.NotNil(t, provider.tokens)
}

func TestOIDCTokenProvider_GetRESTConfig_MissingOIDCAuth(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(client, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec:       breakglassv1alpha1.ClusterConfigSpec{
			// OIDCAuth not set
		},
	}

	_, err := provider.GetRESTConfig(context.Background(), cc)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "either oidcAuth or oidcFromIdentityProvider configuration is required")
}

func TestOIDCTokenProvider_GetRESTConfig_WithMockedOIDCServer(t *testing.T) {
	// Create a mock OIDC server
	tokenResponse := tokenResponse{
		AccessToken: "test-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}

	discoveryResponse := oidcDiscovery{
		Issuer:                "http://localhost",
		TokenEndpoint:         "http://localhost/token",
		AuthorizationEndpoint: "http://localhost/auth",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(tokenResponse)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	// Update discovery response with actual server URL
	discoveryResponse.Issuer = server.URL
	discoveryResponse.TokenEndpoint = server.URL + "/token"

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create client secret
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "oidc-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": []byte("test-secret"),
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(secret).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(client, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "oidc-secret",
					Namespace: "default",
					Key:       "client-secret",
				},
			},
		},
	}

	cfg, err := provider.GetRESTConfig(context.Background(), cc)
	require.NoError(t, err)
	assert.NotNil(t, cfg)
	assert.Equal(t, "https://api.example.com:6443", cfg.Host)

	// With WrapTransport, BearerToken is empty - tokens are injected per-request
	assert.Empty(t, cfg.BearerToken, "BearerToken should be empty when using WrapTransport")
	assert.NotNil(t, cfg.WrapTransport, "WrapTransport should be set for dynamic token injection")

	// Verify token injection by wrapping a mock transport and making a request
	var capturedAuthHeader string
	mockTransport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		capturedAuthHeader = req.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	wrappedTransport := cfg.WrapTransport(mockTransport)
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com:6443/api", nil)
	resp, _ := wrappedTransport.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	assert.Equal(t, "Bearer test-access-token", capturedAuthHeader)
}

// roundTripperFunc is a function type that implements http.RoundTripper
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestOIDCTokenProvider_GetRESTConfig_MissingClientSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create mock OIDC server for discovery
	discoveryResponse := oidcDiscovery{
		Issuer:        "http://localhost",
		TokenEndpoint: "http://localhost/token",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error": "invalid_client"}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	discoveryResponse.Issuer = server.URL
	discoveryResponse.TokenEndpoint = server.URL + "/token"

	// No secret created - should fail when fetching
	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(client, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "missing-secret",
					Namespace: "default",
				},
			},
		},
	}

	// With WrapTransport, GetRESTConfig succeeds - error occurs on first request
	cfg, err := provider.GetRESTConfig(context.Background(), cc)
	require.NoError(t, err, "Config creation should succeed - error is deferred to request time")
	assert.NotNil(t, cfg.WrapTransport)

	// Error occurs when the transport tries to get a token
	mockTransport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatal("Should not reach here - token acquisition should fail first")
		return nil, nil
	})
	wrappedTransport := cfg.WrapTransport(mockTransport)
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com:6443/api", nil)
	resp, err := wrappedTransport.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "client secret")
}

func TestOIDCTokenProvider_ConfiguresTLS(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create CA secret
	caSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cluster-ca",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"ca.crt": []byte("-----BEGIN CERTIFICATE-----\ntest-ca-cert\n-----END CERTIFICATE-----"),
		},
	}

	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "oidc-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": []byte("test-secret"),
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(caSecret, clientSecret).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(client, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: "https://idp.example.com",
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "oidc-secret",
					Namespace: "default",
					Key:       "client-secret",
				},
				CASecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "cluster-ca",
					Namespace: "default",
					Key:       "ca.crt",
				},
			},
		},
	}

	// With WrapTransport, GetRESTConfig succeeds - TLS is configured synchronously
	cfg, err := provider.GetRESTConfig(context.Background(), cc)
	require.NoError(t, err)
	assert.NotNil(t, cfg)
	assert.NotNil(t, cfg.WrapTransport, "WrapTransport should be set")
	// TLS CA data should be configured from the secret
	assert.NotEmpty(t, cfg.TLSClientConfig.CAData, "CAData should be set from caSecretRef")
}

func TestOIDCTokenProvider_ConfiguresTLS_InsecureSkipVerify(t *testing.T) {
	// Test that insecureSkipTLSVerify on OIDCAuthConfig sets Insecure on rest.Config
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create only client secret (no CA secret - we're using insecure)
	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "oidc-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": []byte("test-secret"),
		},
	}

	// Create a mock OIDC server
	discoveryResponse := oidcDiscovery{
		Issuer:        "http://localhost",
		TokenEndpoint: "http://localhost/token",
	}
	tokenResp := tokenResponse{
		AccessToken: "test-access-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(tokenResp)
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	discoveryResponse.Issuer = server.URL
	discoveryResponse.TokenEndpoint = server.URL + "/token"

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(clientSecret).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(client, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster", Namespace: "default"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				Server:    "https://api.example.com:6443",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "oidc-secret",
					Namespace: "default",
					Key:       "client-secret",
				},
				InsecureSkipTLSVerify: true,
			},
		},
	}

	cfg, err := provider.GetRESTConfig(context.Background(), cc)
	require.NoError(t, err, "GetRESTConfig should succeed with mock OIDC server")

	// Verify that TLS insecure is set
	assert.True(t, cfg.TLSClientConfig.Insecure, "TLSClientConfig.Insecure should be true when InsecureSkipTLSVerify is enabled")
	assert.Equal(t, "https://api.example.com:6443", cfg.Host)

	// With WrapTransport, BearerToken is empty - verify token is injected via transport
	assert.Empty(t, cfg.BearerToken, "BearerToken should be empty when using WrapTransport")
	assert.NotNil(t, cfg.WrapTransport, "WrapTransport should be set for dynamic token injection")

	// Verify token injection works
	var capturedAuthHeader string
	mockTransport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		capturedAuthHeader = req.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	wrappedTransport := cfg.WrapTransport(mockTransport)
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com:6443/api", nil)
	resp, _ := wrappedTransport.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	assert.Equal(t, "Bearer test-access-token", capturedAuthHeader)
}

func TestOIDCTokenProvider_RefreshToken(t *testing.T) {
	// Create a mock OIDC server that supports refresh tokens
	initialToken := tokenResponse{
		AccessToken:  "initial-access-token",
		RefreshToken: "test-refresh-token",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
	}

	refreshedToken := tokenResponse{
		AccessToken:  "refreshed-access-token",
		RefreshToken: "new-refresh-token",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
	}

	discoveryResponse := oidcDiscovery{
		Issuer:        "http://localhost",
		TokenEndpoint: "http://localhost/token",
	}

	tokenCallCount := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(discoveryResponse)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		grantType := r.Form.Get("grant_type")
		tokenCallCount++

		if grantType == "refresh_token" {
			// Verify refresh token was sent
			assert.Equal(t, "test-refresh-token", r.Form.Get("refresh_token"))
			_ = json.NewEncoder(w).Encode(refreshedToken)
		} else {
			_ = json.NewEncoder(w).Encode(initialToken)
		}
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	discoveryResponse.Issuer = server.URL
	discoveryResponse.TokenEndpoint = server.URL + "/token"

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create client secret
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "oidc-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": []byte("test-secret"),
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(secret).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcConfig := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: server.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "oidc-secret",
			Namespace: "default",
			Key:       "client-secret",
		},
	}

	// First call - should use client credentials
	token1, err := provider.getToken(context.Background(), "test-cluster", oidcConfig, "default")
	require.NoError(t, err)
	assert.Equal(t, "initial-access-token", token1)
	assert.Equal(t, 1, tokenCallCount)

	// Verify token is cached with refresh token
	provider.mu.RLock()
	cached := provider.tokens["default/test-cluster"]
	provider.mu.RUnlock()
	require.NotNil(t, cached)
	assert.Equal(t, "test-refresh-token", cached.refreshToken)

	// Simulate token expiry by manually modifying the cache
	provider.mu.Lock()
	provider.tokens["default/test-cluster"].expiresAt = provider.tokens["default/test-cluster"].expiresAt.Add(-2 * time.Hour)
	provider.mu.Unlock()

	// Second call - should use refresh token
	token2, err := provider.getToken(context.Background(), "test-cluster", oidcConfig, "default")
	require.NoError(t, err)
	assert.Equal(t, "refreshed-access-token", token2)
	assert.Equal(t, 2, tokenCallCount) // One more call for refresh
}

func TestWebhookInvalidationDuringOIDCRefresh(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	for _, scenario := range []string{"duplicate_sar", "duplicate_discovery", "secret_rotation"} {
		t.Run(scenario, func(t *testing.T) {
			rotate := scenario == "secret_rotation"
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			refreshing, release := make(chan struct{}), make(chan struct{})
			var tokens, dispatched atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(oidcDiscovery{TokenEndpoint: "http://" + r.Host + "/token"})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				switch tokens.Add(1) {
				case 1:
					// Preflight succeeds inside the proactive refresh window.
					_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "initial", RefreshToken: "seed", ExpiresIn: 1})
				case 2:
					assert.Equal(t, "refresh_token", r.PostFormValue("grant_type"))
					assert.Equal(t, "seed", r.PostFormValue("refresh_token"))
					assert.Equal(t, "test", r.PostFormValue("client_secret"))
					close(refreshing)
					select {
					case <-release:
						_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "fresh", ExpiresIn: 3600})
					case <-ctx.Done():
					}
				case 3:
					assert.True(t, rotate)
					assert.Equal(t, "client_credentials", r.PostFormValue("grant_type"))
					assert.Equal(t, "rotated", r.PostFormValue("client_secret"))
					_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "replacement", ExpiresIn: 3600})
				default:
					http.Error(w, "unexpected token request", http.StatusBadRequest)
				}
			})
			idp := httptest.NewServer(mux)
			t.Cleanup(idp.Close)
			spoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dispatched.Add(1)
				if rotate {
					assert.Equal(t, "Bearer replacement", r.Header.Get("Authorization"))
				} else {
					assert.Equal(t, "Bearer fresh", r.Header.Get("Authorization"))
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/version":
					_, _ = w.Write([]byte(`{"gitVersion":"v1.36.0"}`))
				case "/apis/authorization.k8s.io/v1/subjectaccessreviews":
					_, _ = w.Write([]byte(`{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`))
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(spoke.Close)

			cc := clusterConfig("hub", "target")
			cc.Spec = breakglassv1alpha1.ClusterConfigSpec{
				AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
				OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
					IssuerURL: idp.URL, ClientID: "test", Server: spoke.URL,
					ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "oidc", Key: "secret"},
				},
			}
			p := newAmbiguityTestProvider(t, cc)
			if scenario == "duplicate_sar" {
				cfg := testConfig()
				cfg.FailureThreshold, cfg.OpenDuration = 1, time.Nanosecond
				p.circuitBreakers = NewCircuitBreakerRegistry(cfg, p.log)
			}
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "oidc"},
				Data:       map[string][]byte{"secret": []byte("test")},
			}
			require.NoError(t, p.k8s.Create(ctx, secret))
			bare, err := p.GetWebhookClients(ctx, "target")
			require.NoError(t, err)
			require.Equal(t, int32(1), tokens.Load())
			qualified, err := p.GetWebhookClients(ctx, "hub/target")
			require.NoError(t, err)
			if scenario == "duplicate_sar" {
				// The blocked SAR takes the only half-open slot. The qualified probe needs it back.
				p.RecordFailure("hub/target", &TransientServerError{StatusCode: http.StatusServiceUnavailable})
			}
			call := func(c *WebhookClients) error {
				if scenario == "duplicate_discovery" {
					dc, err := discovery.NewDiscoveryClientForConfig(c.Config)
					if err != nil {
						return err
					}
					_, err = dc.ServerVersionWithContext(ctx)
					return err
				}
				_, err := c.Authorization.SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{}, metav1.CreateOptions{})
				return err
			}
			result := make(chan error, 1)
			go func() { result <- call(bare) }()
			select {
			case <-refreshing:
			case err := <-result:
				t.Fatalf("request finished before refresh: %v", err)
			case <-ctx.Done():
				t.Fatal("token refresh never started")
			}
			if rotate {
				secret.Data["secret"] = []byte("rotated")
				require.NoError(t, p.k8s.Update(ctx, secret))
				p.InvalidateOIDCSecrets(secret.Namespace, secret.Name)
				// Populate the replacement before the old grant finishes.
				qualified, err = p.GetWebhookClients(ctx, "hub/target")
				require.NoError(t, err)
				require.Equal(t, int32(3), tokens.Load())
			} else {
				require.NoError(t, p.k8s.Create(ctx, clusterConfig("other", "target")))
				_, err = p.GetInNamespace(ctx, "other", "target")
				require.NoError(t, err)
			}
			close(release)
			select {
			case err := <-result:
				require.ErrorIs(t, err, remoteclient.ErrSuperseded)
			case <-ctx.Done():
				t.Fatal("request did not finish after refresh")
			}
			require.Zero(t, dispatched.Load())
			require.NoError(t, call(qualified))
			require.Equal(t, int32(1), dispatched.Load())
		})
	}
}

func TestOIDCTokenProvider_ClientCredentialsFlow_BoundsTokenResponse(t *testing.T) {
	tests := []struct {
		name          string
		statusCode    int
		body          string
		wantToken     string
		wantErr       string
		wantTooLarge  bool
		wantNoContent string
	}{
		{
			name:       "normal response succeeds",
			statusCode: http.StatusOK,
			body:       `{"access_token":"bounded-access-token","token_type":"Bearer","expires_in":3600}`,
			wantToken:  "bounded-access-token",
		},
		{
			name:         "over-limit token response fails",
			statusCode:   http.StatusOK,
			body:         strings.Repeat("x", int(maxOIDCResponseBodyBytes)+1),
			wantErr:      "failed to read token response",
			wantTooLarge: true,
		},
		{
			name:          "over-limit non-200 response remains bounded",
			statusCode:    http.StatusBadGateway,
			body:          strings.Repeat("provider failure\n", int(maxOIDCResponseBodyBytes)/len("provider failure\n")+1) + "tail-marker",
			wantErr:       "token request returned status 502",
			wantTooLarge:  true,
			wantNoContent: "tail-marker",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			_ = corev1.AddToScheme(scheme)

			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "oidc-secret",
					Namespace: "default",
				},
				Data: map[string][]byte{
					"client-secret": []byte("test-secret"),
				},
			}
			k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()
			provider := NewOIDCTokenProvider(k8sClient, zap.NewNop().Sugar())

			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(oidcDiscovery{
					Issuer:        "http://" + r.Host,
					TokenEndpoint: "http://" + r.Host + "/token",
				})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			})

			server := httptest.NewServer(mux)
			defer server.Close()

			oidcConfig := &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: server.URL,
				ClientID:  "test-client",
				ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "oidc-secret",
					Namespace: "default",
					Key:       "client-secret",
				},
			}

			token, err := provider.clientCredentialsFlow(context.Background(), oidcConfig)
			if tt.wantErr == "" {
				require.NoError(t, err)
				require.NotNil(t, token)
				assert.Equal(t, tt.wantToken, token.AccessToken)
				return
			}

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			if tt.wantTooLarge {
				assert.Contains(t, err.Error(), errOIDCResponseBodyTooLarge.Error())
			}
			if tt.wantNoContent != "" {
				assert.NotContains(t, err.Error(), tt.wantNoContent)
				assert.LessOrEqual(t, len(err.Error()), int(maxOIDCResponseBodyBytes)+512)
			}
		})
	}
}

func TestOIDCTokenProvider_DiscoverTokenEndpoint_ResponseBodyTooLarge(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/.well-known/openid-configuration", r.URL.Path)
		_, _ = w.Write([]byte(strings.Repeat("x", int(maxOIDCResponseBodyBytes)+1)))
	}))
	defer server.Close()

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	provider := NewOIDCTokenProvider(k8sClient, zap.NewNop().Sugar())

	_, err := provider.discoverTokenEndpoint(context.Background(), &breakglassv1alpha1.OIDCAuthConfig{IssuerURL: server.URL})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read OIDC discovery")
	assert.Contains(t, err.Error(), errOIDCResponseBodyTooLarge.Error())
}

func TestOIDCTokenProvider_TOFUCache(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Verify TOFU map is initialized
	assert.NotNil(t, provider.tofuCAs)

	// Test InvalidateTOFU
	provider.tofuMu.Lock()
	provider.tofuCAs["https://test-api:6443"] = []byte("test-ca")
	provider.tofuMu.Unlock()

	provider.InvalidateTOFU("https://test-api:6443")

	provider.tofuMu.RLock()
	_, exists := provider.tofuCAs["https://test-api:6443"]
	provider.tofuMu.RUnlock()

	assert.False(t, exists, "TOFU CA should be invalidated")
}

func TestOIDCTokenProvider_CacheToken(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Test caching a token with refresh token - this deprecated method
	// stores with empty namespace prefix, resulting in "/cluster-name" key
	token := &tokenResponse{
		AccessToken:  "test-access",
		RefreshToken: "test-refresh",
		ExpiresIn:    3600,
	}

	provider.cacheToken("test-cluster", token)

	provider.mu.RLock()
	cached := provider.tokens["/test-cluster"]
	provider.mu.RUnlock()

	require.NotNil(t, cached, "Token should be cached at key '/test-cluster' (empty namespace prefix)")
	assert.Equal(t, "test-access", cached.accessToken)
	assert.Equal(t, "test-refresh", cached.refreshToken)
	assert.WithinDuration(t, time.Now().Add(3600*time.Second), cached.expiresAt, 5*time.Second)
}

func TestOIDCTokenProvider_CacheTokenWithNamespaceExplicit(t *testing.T) {
	// This test verifies the primary use case for cacheTokenWithNamespace()
	// with an explicit namespace, ensuring namespace/name format is used
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	token := &tokenResponse{
		AccessToken:  "explicit-ns-token",
		RefreshToken: "explicit-refresh",
		ExpiresIn:    7200,
	}

	// Use explicit namespace
	provider.cacheTokenWithNamespace("production", "my-cluster", token)

	provider.mu.RLock()
	cached := provider.tokens["production/my-cluster"]
	provider.mu.RUnlock()

	require.NotNil(t, cached, "Token should be cached at 'production/my-cluster'")
	assert.Equal(t, "explicit-ns-token", cached.accessToken)
	assert.Equal(t, "explicit-refresh", cached.refreshToken)
	assert.WithinDuration(t, time.Now().Add(7200*time.Second), cached.expiresAt, 5*time.Second)
}

func TestOIDCTokenProvider_CacheTokenWithNamespace(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Cache tokens for the same cluster name in different namespaces
	token1 := &tokenResponse{AccessToken: "token-ns1", ExpiresIn: 3600}
	token2 := &tokenResponse{AccessToken: "token-ns2", ExpiresIn: 3600}

	provider.cacheTokenWithNamespace("namespace1", "cluster", token1)
	provider.cacheTokenWithNamespace("namespace2", "cluster", token2)

	provider.mu.RLock()
	cached1 := provider.tokens["namespace1/cluster"]
	cached2 := provider.tokens["namespace2/cluster"]
	provider.mu.RUnlock()

	require.NotNil(t, cached1, "Token for namespace1/cluster should exist")
	require.NotNil(t, cached2, "Token for namespace2/cluster should exist")
	assert.Equal(t, "token-ns1", cached1.accessToken)
	assert.Equal(t, "token-ns2", cached2.accessToken)
}

func TestOIDCTokenProvider_InvalidateDoesNotMatchSimilarNames(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Cache tokens for clusters with similar names
	token := &tokenResponse{AccessToken: "test", ExpiresIn: 3600}
	provider.cacheTokenWithNamespace("default", "prod", token)
	provider.cacheTokenWithNamespace("default", "my-prod", token)
	provider.cacheTokenWithNamespace("default", "test-prod", token)

	// Invalidate "default/prod" - should NOT affect "my-prod" or "test-prod"
	provider.Invalidate("default", "prod")

	provider.mu.RLock()
	_, hasProd := provider.tokens["default/prod"]
	_, hasMyProd := provider.tokens["default/my-prod"]
	_, hasTestProd := provider.tokens["default/test-prod"]
	provider.mu.RUnlock()

	assert.False(t, hasProd, "default/prod should be invalidated")
	assert.True(t, hasMyProd, "default/my-prod should NOT be invalidated by Invalidate('default/prod')")
	assert.True(t, hasTestProd, "default/test-prod should NOT be invalidated by Invalidate('default/prod')")
}

func TestOIDCTokenProvider_InvalidateWithNamespace(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Cache tokens for the same cluster in different namespaces
	token := &tokenResponse{AccessToken: "test", ExpiresIn: 3600}
	provider.cacheTokenWithNamespace("ns1", "cluster", token)
	provider.cacheTokenWithNamespace("ns2", "cluster", token)

	// Invalidate only ns1/cluster
	provider.Invalidate("ns1", "cluster")

	provider.mu.RLock()
	_, hasNs1 := provider.tokens["ns1/cluster"]
	_, hasNs2 := provider.tokens["ns2/cluster"]
	provider.mu.RUnlock()

	assert.False(t, hasNs1, "ns1/cluster should be invalidated")
	assert.True(t, hasNs2, "ns2/cluster should NOT be invalidated")
}

func TestOIDCTokenProvider_OIDCFromIdentityProvider_NotFound(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "non-existent-idp",
				Server: "https://api.cluster.example.com:6443",
			},
		},
	}

	_, err := provider.GetRESTConfig(context.Background(), cc)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "IdentityProvider \"non-existent-idp\" not found")
}

func TestOIDCTokenProvider_OIDCFromIdentityProvider_Disabled(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "disabled-idp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
				ClientID:  "test-client",
			},
			Disabled: true,
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(idp).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "disabled-idp",
				Server: "https://api.cluster.example.com:6443",
			},
		},
	}

	_, err := provider.GetRESTConfig(context.Background(), cc)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "IdentityProvider \"disabled-idp\" is disabled")
}

func TestOIDCTokenProvider_OIDCFromIdentityProvider_MissingClientSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "test-idp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
				ClientID:  "test-client",
			},
			// No Keycloak config, so no service account credentials
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(idp).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "test-idp",
				Server: "https://api.cluster.example.com:6443",
				// No clientSecretRef provided either
			},
		},
	}

	_, err := provider.GetRESTConfig(context.Background(), cc)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no auth method available")
}

func TestOIDCTokenProvider_TokenExchange(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Token exchange call counter
	exchangeCallCount := 0

	// Create a mock OIDC server that supports token exchange
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			// Return discovery document
			discovery := map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(discovery)
			return
		}

		if r.URL.Path == "/token" && r.Method == http.MethodPost {
			_ = r.ParseForm()

			// Check this is a token exchange request
			if r.Form.Get("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange" {
				exchangeCallCount++

				// Verify required parameters
				subjectToken := r.Form.Get("subject_token")
				subjectTokenType := r.Form.Get("subject_token_type")
				clientID := r.Form.Get("client_id")

				if subjectToken == "" || clientID == "" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
					return
				}

				// Return exchanged token
				token := tokenResponse{
					AccessToken: "exchanged-access-token-" + subjectToken[:8],
					TokenType:   "Bearer",
					ExpiresIn:   3600,
				}

				// Log for debugging
				t.Logf("Token exchange: subject_token_type=%s, client_id=%s", subjectTokenType, clientID)

				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(token)
				return
			}
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer oidcServer.Close()

	// Create secrets for subject token and client secret
	subjectTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "subject-token-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"token": []byte("test-subject-token-12345"),
		},
	}

	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "oidc-client-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": []byte("test-client-secret"),
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(subjectTokenSecret, clientSecret).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcConfig := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "oidc-client-secret",
			Namespace: "default",
			Key:       "client-secret",
		},
		TokenExchange: &breakglassv1alpha1.TokenExchangeConfig{
			Enabled: true,
			SubjectTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "subject-token-secret",
				Namespace: "default",
				Key:       "token",
			},
			SubjectTokenType:   "urn:ietf:params:oauth:token-type:access_token",
			RequestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
			Resource:           "https://api.example.com",
		},
	}

	// Call getToken - should use token exchange
	token, err := provider.getToken(context.Background(), "test-cluster", oidcConfig, "default")
	require.NoError(t, err)
	assert.Contains(t, token, "exchanged-access-token-test-sub")
	assert.Equal(t, 1, exchangeCallCount)

	// Verify token is cached
	provider.mu.RLock()
	cached := provider.tokens["default/test-cluster"]
	provider.mu.RUnlock()
	require.NotNil(t, cached)
	assert.Contains(t, cached.accessToken, "exchanged-access-token")
}

func TestOIDCTokenProvider_TokenExchange_MissingSubjectTokenSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create mock OIDC server for discovery
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			discovery := map[string]string{
				"issuer":         "http://" + r.Host,
				"token_endpoint": "http://" + r.Host + "/token",
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(discovery)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer oidcServer.Close()

	// Only create client secret, not subject token secret
	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "oidc-client-secret",
			Namespace: "default",
		},
		Data: map[string][]byte{
			"client-secret": []byte("test-client-secret"),
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(clientSecret).
		Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcConfig := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "oidc-client-secret",
			Namespace: "default",
			Key:       "client-secret",
		},
		TokenExchange: &breakglassv1alpha1.TokenExchangeConfig{
			Enabled: true,
			SubjectTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "missing-subject-token",
				Namespace: "default",
				Key:       "token",
			},
		},
	}

	// Call getToken - should fail because subject token secret is missing
	_, err := provider.getToken(context.Background(), "test-cluster", oidcConfig, "default")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to get subject token from secret")
}

func TestOIDCTokenProvider_TokenExchange_MissingSubjectTokenSecretRef(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcConfig := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: "https://auth.example.com",
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "oidc-client-secret",
			Namespace: "default",
			Key:       "client-secret",
		},
		TokenExchange: &breakglassv1alpha1.TokenExchangeConfig{
			Enabled: true,
			// Missing SubjectTokenSecretRef
		},
	}

	// Call getToken - should fail because subjectTokenSecretRef is required
	_, err := provider.getToken(context.Background(), "test-cluster", oidcConfig, "default")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "subjectTokenSecretRef")
}

func TestOIDCTokenProvider_PerformTOFU_RejectsInvalidTargets(t *testing.T) {
	// The TOFU path accepts only HTTPS URLs with a concrete host. Connection
	// failures must return with a bounded error instead of hanging indefinitely.

	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	t.Run("invalid URL", func(t *testing.T) {
		_, err := provider.performTOFU(context.Background(), "://invalid-url")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid API server URL")
	})

	t.Run("non-https URL", func(t *testing.T) {
		_, err := provider.performTOFU(context.Background(), "http://localhost:8443")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "TOFU requires an https API server URL")
	})

	t.Run("uppercase HTTPS scheme", func(t *testing.T) {
		_, err := provider.performTOFU(context.Background(), "HTTPS://localhost:9999")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to connect to API server for TOFU")
	})

	t.Run("missing hostname", func(t *testing.T) {
		_, err := provider.performTOFU(context.Background(), "https:///missing-host")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "TOFU requires an API server hostname")
	})

	t.Run("connection failure", func(t *testing.T) {
		// Use a non-routable IP to ensure connection fails
		_, err := provider.performTOFU(context.Background(), "https://192.0.2.1:6443")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to connect to API server for TOFU")
	})

	t.Run("localhost connection timeout", func(t *testing.T) {
		// Use a localhost port that's unlikely to be in use
		_, err := provider.performTOFU(context.Background(), "https://localhost:9999")
		require.Error(t, err)
		// Should fail to connect (not hanging indefinitely due to proper timeout)
		assert.Contains(t, err.Error(), "failed to connect to API server for TOFU")
	})

	t.Run("stalled TLS handshake uses fallback deadline", func(t *testing.T) {
		originalTimeout := tofuHandshakeTimeout
		tofuHandshakeTimeout = 50 * time.Millisecond
		t.Cleanup(func() {
			tofuHandshakeTimeout = originalTimeout
		})

		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = listener.Close()
		})

		release := make(chan struct{})
		accepted := make(chan struct{})
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			close(accepted)
			<-release
		}()
		t.Cleanup(func() {
			close(release)
		})

		start := time.Now()
		_, err = provider.performTOFU(context.Background(), "https://"+listener.Addr().String())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "TLS handshake failed for TOFU")
		assert.Less(t, time.Since(start), time.Second)

		select {
		case <-accepted:
		default:
			t.Fatal("stalled TLS test server did not accept the connection")
		}
	})
}

func TestOIDCTokenProvider_Invalidate(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Add tokens with namespace/name keys
	provider.mu.Lock()
	provider.tokens["ns1/cluster1"] = &cachedToken{accessToken: "ns1-token"}
	provider.tokens["ns2/cluster1"] = &cachedToken{accessToken: "ns2-token"}
	// Different cluster to verify no false matches
	provider.tokens["default/cluster2"] = &cachedToken{accessToken: "cluster2-token"}
	provider.mu.Unlock()

	// Verify all tokens exist before invalidation
	provider.mu.RLock()
	assert.NotNil(t, provider.tokens["ns1/cluster1"])
	assert.NotNil(t, provider.tokens["ns2/cluster1"])
	assert.NotNil(t, provider.tokens["default/cluster2"])
	provider.mu.RUnlock()

	// Invalidate ns1/cluster1 - should remove only that entry
	provider.Invalidate("ns1", "cluster1")

	// Verify: only ns1/cluster1 is removed
	provider.mu.RLock()
	assert.Nil(t, provider.tokens["ns1/cluster1"], "Namespaced ns1/cluster1 should be invalidated")
	assert.NotNil(t, provider.tokens["ns2/cluster1"], "Namespaced ns2/cluster1 should NOT be invalidated")
	assert.NotNil(t, provider.tokens["default/cluster2"], "cluster2 should NOT be affected")
	provider.mu.RUnlock()
}

func TestOIDCTokenProvider_InvalidateAll(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Add multiple tokens to the cache
	provider.mu.Lock()
	provider.tokens["cluster1"] = &cachedToken{accessToken: "test-token-1"}
	provider.tokens["cluster2"] = &cachedToken{accessToken: "test-token-2"}
	provider.tokens["cluster3"] = &cachedToken{accessToken: "test-token-3"}
	provider.mu.Unlock()

	// Verify tokens exist
	provider.mu.RLock()
	assert.Len(t, provider.tokens, 3)
	provider.mu.RUnlock()

	// Invalidate all
	provider.InvalidateAll()

	// Verify all tokens are gone
	provider.mu.RLock()
	assert.Len(t, provider.tokens, 0)
	provider.mu.RUnlock()
}

func TestOIDCTokenProvider_InvalidateTOFU(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	log := zap.NewNop().Sugar()

	provider := NewOIDCTokenProvider(k8sClient, log)

	// Add TOFU CAs to the cache
	provider.tofuMu.Lock()
	provider.tofuCAs["https://api.cluster1.example.com:6443"] = []byte("ca-1")
	provider.tofuCAs["https://api.cluster2.example.com:6443"] = []byte("ca-2")
	provider.tofuMu.Unlock()

	// Verify TOFU CAs exist
	provider.tofuMu.RLock()
	assert.NotNil(t, provider.tofuCAs["https://api.cluster1.example.com:6443"])
	assert.NotNil(t, provider.tofuCAs["https://api.cluster2.example.com:6443"])
	provider.tofuMu.RUnlock()

	// Invalidate one cluster
	provider.InvalidateTOFU("https://api.cluster1.example.com:6443")

	// Verify cluster1 TOFU is gone but cluster2 remains
	provider.tofuMu.RLock()
	assert.Nil(t, provider.tofuCAs["https://api.cluster1.example.com:6443"])
	assert.NotNil(t, provider.tofuCAs["https://api.cluster2.example.com:6443"])
	provider.tofuMu.RUnlock()
}

// =============================================================================
// Refresh Token From Secret Tests
// =============================================================================

// TestOIDCTokenProvider_RefreshTokenFromSecret tests the full refresh-from-secret flow.
func TestOIDCTokenProvider_RefreshTokenFromSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Mock OIDC server
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			grantType := r.FormValue("grant_type")
			refreshToken := r.FormValue("refresh_token")

			if grantType == "refresh_token" && refreshToken == "my-offline-rt" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"access_token":  "fresh-access-token",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"refresh_token": "my-offline-rt",
				})
				return
			}

			http.Error(w, `{"error":"invalid_grant","error_description":"Token is not active"}`, http.StatusBadRequest)
			return
		}
	}))
	defer oidcServer.Close()

	// Create K8s objects
	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "my-refresh-token", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"refresh-token": []byte("my-offline-rt")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.cluster.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "my-refresh-token",
			Namespace: "breakglass-system",
			Key:       "refresh-token",
		},
	}

	token, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "default")
	assert.NoError(t, err)
	assert.Equal(t, "fresh-access-token", token)
}

// TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackNone tests that expired
// refresh token with FallbackPolicy=None returns ErrRefreshTokenExpired.
func TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackNone(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Mock OIDC server that always rejects refresh tokens
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			http.Error(w, `{"error":"invalid_grant","error_description":"Token is not active"}`, http.StatusBadRequest)
			return
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-rt", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"refresh-token": []byte("expired-token")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.cluster.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "expired-rt",
			Namespace: "breakglass-system",
			Key:       "refresh-token",
		},
		FallbackPolicy: breakglassv1alpha1.FallbackPolicyNone,
	}

	_, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "default")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrRefreshTokenExpired)
}

// TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackAuto tests that expired
// refresh token with FallbackPolicy=Auto silently falls back to client_credentials.
func TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackAuto(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Mock OIDC server: rejects refresh, accepts client_credentials
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			grantType := r.FormValue("grant_type")

			if grantType == "refresh_token" {
				http.Error(w, `{"error":"invalid_grant","error_description":"Token is not active"}`, http.StatusBadRequest)
				return
			}
			if grantType == "client_credentials" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"access_token": "fallback-access-token",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
				return
			}
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-rt", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"refresh-token": []byte("expired-token")},
	}
	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "client-secret", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"value": []byte("my-client-secret")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret, clientSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.cluster.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "expired-rt",
			Namespace: "breakglass-system",
			Key:       "refresh-token",
		},
		ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "client-secret",
			Namespace: "breakglass-system",
		},
		FallbackPolicy: breakglassv1alpha1.FallbackPolicyAuto,
	}

	token, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "default")
	assert.NoError(t, err)
	assert.Equal(t, "fallback-access-token", token)
}

// TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackWarn tests that expired
// refresh token with FallbackPolicy=Warn falls back but still succeeds.
func TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackWarn(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Mock OIDC server: rejects refresh, accepts client_credentials
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			if r.FormValue("grant_type") == "refresh_token" {
				http.Error(w, `{"error":"invalid_grant","error_description":"Token is not active"}`, http.StatusBadRequest)
				return
			}
			if r.FormValue("grant_type") == "client_credentials" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"access_token": "warn-fallback-token",
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
				return
			}
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-rt", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"refresh-token": []byte("expired-token")},
	}
	clientSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "client-secret", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"value": []byte("my-client-secret")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret, clientSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.cluster.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "expired-rt",
			Namespace: "breakglass-system",
			Key:       "refresh-token",
		},
		ClientSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "client-secret",
			Namespace: "breakglass-system",
		},
		FallbackPolicy: breakglassv1alpha1.FallbackPolicyWarn,
	}

	token, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "default")
	assert.ErrorIs(t, err, ErrDegradedAuth, "getToken should return ErrDegradedAuth for FallbackPolicyWarn")
	assert.Equal(t, "warn-fallback-token", token)
}

// TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackAutoNoClientSecret tests
// that FallbackPolicy=Auto without client credentials returns ErrRefreshTokenExpired.
func TestOIDCTokenProvider_RefreshTokenFromSecret_Expired_FallbackAutoNoClientSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			http.Error(w, `{"error":"invalid_grant","error_description":"Refresh token expired"}`, http.StatusBadRequest)
			return
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-rt", Namespace: "breakglass-system"},
		Data:       map[string][]byte{"refresh-token": []byte("expired-token")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.cluster.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "expired-rt",
			Namespace: "breakglass-system",
			Key:       "refresh-token",
		},
		FallbackPolicy: breakglassv1alpha1.FallbackPolicyAuto,
	}

	_, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "default")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrRefreshTokenExpired)
	assert.Contains(t, err.Error(), "no client credentials available for fallback")
}

// TestOIDCTokenProvider_RefreshTokenFromSecret_MissingSecret tests missing Secret.
func TestOIDCTokenProvider_RefreshTokenFromSecret_MissingSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: "https://auth.example.com",
		ClientID:  "test-client",
		Server:    "https://api.cluster.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "non-existent",
			Namespace: "breakglass-system",
			Key:       "refresh-token",
		},
		FallbackPolicy: breakglassv1alpha1.FallbackPolicyNone,
	}

	_, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "default")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read refresh token from secret")
}

// TestOIDCTokenProvider_ResolveOIDCFromIDP_RefreshToken tests resolveOIDCFromIdentityProvider
// with refreshTokenSecretRef and no clientSecretRef.
func TestOIDCTokenProvider_ResolveOIDCFromIDP_RefreshToken(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "my-idp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
				ClientID:  "ui-client",
			},
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				ClientID: "keycloak-sa",
				ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
					Name:      "keycloak-secret",
					Namespace: "breakglass-system",
				},
			},
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(idp).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "my-idp",
				Server: "https://api.cluster.example.com:6443",
				RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "my-refresh-token",
					Namespace: "breakglass-system",
					Key:       "refresh-token",
				},
				FallbackPolicy: breakglassv1alpha1.FallbackPolicyWarn,
			},
		},
	}

	resolved, err := provider.resolveOIDCFromIdentityProvider(context.Background(), cc)
	assert.NoError(t, err)
	assert.NotNil(t, resolved)
	assert.Equal(t, "https://auth.example.com", resolved.IssuerURL)
	assert.Equal(t, "https://api.cluster.example.com:6443", resolved.Server)
	// RefreshTokenSecretRef should be propagated
	assert.NotNil(t, resolved.RefreshTokenSecretRef)
	assert.Equal(t, "my-refresh-token", resolved.RefreshTokenSecretRef.Name)
	// FallbackPolicy should be propagated
	assert.Equal(t, breakglassv1alpha1.FallbackPolicyWarn, resolved.FallbackPolicy)
	// In refresh-token mode, ClientSecretRef must NOT be overwritten from IDP Keycloak SA,
	// because the refresh token was issued to the original OIDC client (not the SA).
	assert.Nil(t, resolved.ClientSecretRef, "ClientSecretRef should remain nil in refresh-token mode")
	// ClientID should be the IDP's OIDC ClientID, NOT the Keycloak SA ClientID
	assert.Equal(t, "ui-client", resolved.ClientID, "ClientID should be the IDP's OIDC ClientID for refresh token grants")
	// Instead, IDP Keycloak SA credentials should be stored as fallback on the provider
	cacheKey := tokenCacheKey(cc.Namespace, cc.Name)
	provider.fallbackMu.RLock()
	fb := provider.fallbackCreds[cacheKey]
	provider.fallbackMu.RUnlock()
	assert.NotNil(t, fb, "fallback credentials should be stored on the provider")
	assert.Equal(t, "keycloak-sa", fb.clientID)
	assert.Equal(t, "keycloak-secret", fb.clientSecretRef.Name)
}

// TestOIDCTokenProvider_ResolveOIDCFromIDP_TokenExchange tests resolveOIDCFromIdentityProvider
// with tokenExchange config.
func TestOIDCTokenProvider_ResolveOIDCFromIDP_TokenExchange(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "my-idp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
				ClientID:  "ui-client",
			},
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				ClientID: "keycloak-sa",
				ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
					Name:      "keycloak-secret",
					Namespace: "breakglass-system",
				},
			},
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(idp).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "my-idp",
				Server: "https://api.cluster.example.com:6443",
				TokenExchange: &breakglassv1alpha1.TokenExchangeConfig{
					Enabled: true,
					SubjectTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
						Name:      "subject-token",
						Namespace: "breakglass-system",
						Key:       "token",
					},
				},
				Audience: "https://api.cluster.example.com",
				Scopes:   []string{"groups", "email"},
			},
		},
	}

	resolved, err := provider.resolveOIDCFromIdentityProvider(context.Background(), cc)
	assert.NoError(t, err)
	assert.NotNil(t, resolved)
	// TokenExchange should be propagated
	assert.NotNil(t, resolved.TokenExchange)
	assert.True(t, resolved.TokenExchange.Enabled)
	assert.NotNil(t, resolved.TokenExchange.SubjectTokenSecretRef)
	// Audience and scopes should be propagated
	assert.Equal(t, "https://api.cluster.example.com", resolved.Audience)
	assert.Equal(t, []string{"groups", "email"}, resolved.Scopes)
	// Uses Keycloak SA credentials (no explicit clientSecretRef)
	assert.Equal(t, "keycloak-sa", resolved.ClientID)
	assert.NotNil(t, resolved.ClientSecretRef)
}

// TestOIDCTokenProvider_ResolveOIDCFromIDP_RefreshTokenNoKeycloak tests that
// refreshTokenSecretRef works even without Keycloak SA (no fallback available).
func TestOIDCTokenProvider_ResolveOIDCFromIDP_RefreshTokenNoKeycloak(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "my-idp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
				ClientID:  "ui-client",
			},
			// No Keycloak config — no fallback available
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(idp).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "my-idp",
				Server: "https://api.cluster.example.com:6443",
				RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "my-refresh-token",
					Namespace: "breakglass-system",
					Key:       "refresh-token",
				},
				FallbackPolicy: breakglassv1alpha1.FallbackPolicyNone,
			},
		},
	}

	resolved, err := provider.resolveOIDCFromIdentityProvider(context.Background(), cc)
	assert.NoError(t, err)
	assert.NotNil(t, resolved)
	assert.NotNil(t, resolved.RefreshTokenSecretRef)
	// ClientSecretRef should be nil (no Keycloak SA, no explicit clientSecretRef)
	assert.Nil(t, resolved.ClientSecretRef)
	// ClientID should remain from IDP OIDC config
	assert.Equal(t, "ui-client", resolved.ClientID)
}

// TestIsInvalidGrantError tests the isInvalidGrantError helper.
func TestIsInvalidGrantError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil error", nil, false},
		{"unrelated error", fmt.Errorf("connection refused"), false},
		{"invalid_grant", fmt.Errorf("status 400: {\"error\":\"invalid_grant\"}"), true},
		{"Token is not active", fmt.Errorf("Token is not active"), true},
		{"Session not active", fmt.Errorf("Session not active"), true},
		{"Refresh token expired", fmt.Errorf("Refresh token expired"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, isInvalidGrantError(tt.err))
		})
	}
}

// ---------------------------------------------------------------------------
// Refresh Token Rotation Tests
// ---------------------------------------------------------------------------

func TestOIDCTokenProvider_RefreshTokenRotation_DuringInvalidation(t *testing.T) {
	for _, tc := range []struct{ name, consumed, next string }{
		{"secret", "seed", "replacement"},
		{"cached", "cached", "replacement"},
		{"secret_concurrent_write", "seed", "winner"},
		{"cached_concurrent_write", "cached", "winner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "tokens"},
				Data:       map[string][]byte{"original": []byte("seed")},
			}
			key := client.ObjectKeyFromObject(secret)
			hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(secret).Build()
			provider := NewOIDCTokenProvider(hub, zap.NewNop().Sugar())
			var spent sync.Map
			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(oidcDiscovery{TokenEndpoint: "http://" + r.Host + "/token"})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				rt := r.PostFormValue("refresh_token")
				if _, reused := spent.LoadOrStore(rt, true); reused {
					http.Error(w, "invalid_grant", http.StatusBadRequest)
					return
				}
				switch rt {
				case tc.consumed:
					provider.Invalidate("hub", "target")
					if tc.next == "winner" {
						var current corev1.Secret
						if !assert.NoError(t, hub.Get(ctx, key, &current)) {
							return
						}
						current.Data["rotated"] = []byte("winner")
						assert.NoError(t, hub.Update(ctx, &current))
					}
					_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "stale", RefreshToken: "replacement", ExpiresIn: 3600})
				case "seed":
					// Warm the cache with a grant inside the proactive refresh window.
					_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "initial", RefreshToken: "cached", ExpiresIn: 1})
				case tc.next:
					_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: "fresh", RefreshToken: "final", ExpiresIn: 3600})
				default:
					http.Error(w, "invalid_grant", http.StatusBadRequest)
				}
			})
			idp := httptest.NewServer(mux)
			defer idp.Close()
			cfg := &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: idp.URL, ClientID: "test",
				RefreshTokenSecretRef:  &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "tokens", Key: "original"},
				RotatedRefreshTokenKey: "rotated",
			}
			if tc.consumed == "cached" {
				_, err := provider.getToken(ctx, "target", cfg, "hub")
				require.NoError(t, err)
			}
			token, err := provider.getToken(ctx, "target", cfg, "hub")
			require.ErrorIs(t, err, remoteclient.ErrSuperseded)
			require.Empty(t, token)

			var stored corev1.Secret
			require.NoError(t, hub.Get(ctx, key, &stored))
			require.Equal(t, "seed", string(stored.Data["original"]))
			require.Equal(t, tc.next, string(stored.Data["rotated"]))
			token, err = provider.getToken(ctx, "target", cfg, "hub")
			require.NoError(t, err)
			require.Equal(t, "fresh", token)
		})
	}
}

func TestOIDCTokenProvider_RefreshTokenRotation_Persisted(t *testing.T) {
	// When the IDP returns a new refresh token and rotatedRefreshTokenKey is configured,
	// the controller should persist the new token to the secret under the rotated key.
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	newRT := "rotated-refresh-token-value"

	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token":  "fresh-access-token",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": newRT, // IDP returns a NEW refresh token
			})
			return
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "rt-secret", Namespace: "ns"},
		Data:       map[string][]byte{"refresh-token": []byte("original-seed-token")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "rt-secret",
			Namespace: "ns",
			Key:       "refresh-token",
		},
		RotatedRefreshTokenKey: "refresh-token-rotated",
	}

	token, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "ns")
	require.NoError(t, err)
	assert.Equal(t, "fresh-access-token", token)

	// Verify: the rotated key should now be present in the secret
	var secret corev1.Secret
	err = k8sClient.Get(context.Background(), client.ObjectKey{Name: "rt-secret", Namespace: "ns"}, &secret)
	require.NoError(t, err)
	rotatedValue := string(secret.Data["refresh-token-rotated"])
	assert.Equal(t, newRT, rotatedValue, "rotated key should contain the new refresh token")

	// Original key should be unchanged
	assert.Equal(t, "original-seed-token", string(secret.Data["refresh-token"]),
		"original key should not be modified")
}

func TestOIDCTokenProvider_RefreshTokenRotation_SameToken_StillPersisted(t *testing.T) {
	// When IDP returns the same refresh token, the rotated key should still be
	// populated as a "last known good" marker. This is critical for IDPs like
	// Keycloak that return the same offline token unless revokeRefreshToken is
	// enabled.
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	seedToken := "my-offline-rt"
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token":  "fresh-access-token",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": seedToken, // Same token returned
			})
			return
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "rt-secret", Namespace: "ns"},
		Data:       map[string][]byte{"refresh-token": []byte(seedToken)},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "rt-secret",
			Namespace: "ns",
			Key:       "refresh-token",
		},
		RotatedRefreshTokenKey: "refresh-token-rotated",
	}

	_, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "ns")
	require.NoError(t, err)

	// Verify: rotated key should exist even when IDP returns the same token.
	// This ensures the key is populated as a "last known good" marker.
	var secret corev1.Secret
	err = k8sClient.Get(context.Background(), client.ObjectKey{Name: "rt-secret", Namespace: "ns"}, &secret)
	require.NoError(t, err)
	rotatedValue, exists := secret.Data["refresh-token-rotated"]
	assert.True(t, exists, "rotated key should be written even when token is the same")
	assert.Equal(t, seedToken, string(rotatedValue), "rotated key should contain the token value")

	// Original key should be unchanged
	assert.Equal(t, seedToken, string(secret.Data["refresh-token"]),
		"original key should not be modified")
}

func TestOIDCTokenProvider_RefreshTokenRotation_Disabled(t *testing.T) {
	// When RotatedRefreshTokenKey is empty, no rotation persist should happen.
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token":  "fresh-access-token",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "new-rotated-rt",
			})
			return
		}
	}))
	defer oidcServer.Close()

	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "rt-secret", Namespace: "ns"},
		Data:       map[string][]byte{"refresh-token": []byte("original-rt")},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "rt-secret",
			Namespace: "ns",
			Key:       "refresh-token",
		},
		// RotatedRefreshTokenKey intentionally empty — disabled
	}

	_, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "ns")
	require.NoError(t, err)

	// Verify: secret should only have the original key
	var secret corev1.Secret
	err = k8sClient.Get(context.Background(), client.ObjectKey{Name: "rt-secret", Namespace: "ns"}, &secret)
	require.NoError(t, err)
	assert.Len(t, secret.Data, 1, "secret should only have the original key")
}

func TestOIDCTokenProvider_RefreshTokenRotation_ReadOrder(t *testing.T) {
	// When both original and rotated keys exist, the rotated key should be preferred.
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	validRT := "valid-rotated-token"
	bogusRT := "bogus-original-token"

	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 "https://auth.example.com",
				"token_endpoint":         fmt.Sprintf("http://%s/token", r.Host),
				"authorization_endpoint": fmt.Sprintf("http://%s/auth", r.Host),
				"jwks_uri":               fmt.Sprintf("http://%s/jwks", r.Host),
			})
			return
		}
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			rt := r.FormValue("refresh_token")
			if rt == validRT {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"access_token":  "good-access-token",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"refresh_token": validRT,
				})
				return
			}
			// Reject any other refresh token
			http.Error(w, `{"error":"invalid_grant","error_description":"Token is not active"}`, http.StatusBadRequest)
			return
		}
	}))
	defer oidcServer.Close()

	// Secret with both keys — original is bogus, rotated is valid
	refreshTokenSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "rt-secret", Namespace: "ns"},
		Data: map[string][]byte{
			"refresh-token":         []byte(bogusRT),
			"refresh-token-rotated": []byte(validRT),
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(refreshTokenSecret).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	oidcCfg := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL: oidcServer.URL,
		ClientID:  "test-client",
		Server:    "https://api.example.com:6443",
		RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
			Name:      "rt-secret",
			Namespace: "ns",
			Key:       "refresh-token",
		},
		RotatedRefreshTokenKey: "refresh-token-rotated",
	}

	// Should succeed because it reads the rotated key (valid) first, not the bogus original
	token, err := provider.getToken(context.Background(), "test-cluster", oidcCfg, "ns")
	require.NoError(t, err)
	assert.Equal(t, "good-access-token", token)
}

func TestOIDCTokenProvider_ResolveOIDCFromIDP_RotatedRefreshTokenKey(t *testing.T) {
	// Verify that RotatedRefreshTokenKey is propagated through resolveOIDCFromIdentityProvider.
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)

	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "my-idp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
				ClientID:  "ui-client",
			},
		},
	}

	k8sClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(idp).
		Build()
	log := zap.NewNop().Sugar()
	provider := NewOIDCTokenProvider(k8sClient, log)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "test-cluster"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
				Name:   "my-idp",
				Server: "https://api.cluster.example.com:6443",
				RefreshTokenSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "my-refresh-token",
					Namespace: "breakglass-system",
					Key:       "refresh-token",
				},
				RotatedRefreshTokenKey: "refresh-token-rotated",
				FallbackPolicy:         breakglassv1alpha1.FallbackPolicyWarn,
			},
		},
	}

	resolved, err := provider.resolveOIDCFromIdentityProvider(context.Background(), cc)
	require.NoError(t, err)
	assert.Equal(t, "refresh-token-rotated", resolved.RotatedRefreshTokenKey,
		"RotatedRefreshTokenKey should be propagated from OIDCFromIdentityProviderConfig")
	assert.NotNil(t, resolved.RefreshTokenSecretRef)
	assert.Equal(t, breakglassv1alpha1.FallbackPolicyWarn, resolved.FallbackPolicy)
}
