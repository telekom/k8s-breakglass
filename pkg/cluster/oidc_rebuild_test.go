// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
	"go.uber.org/zap/zaptest"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// newRefreshTokenIDP serves OIDC discovery and a refresh-token grant that
// consumes the presented token and returns a new one, like a one-use issuer.
// grant receives every refresh token the hub presents.
func newRefreshTokenIDP(t *testing.T, grant chan<- string) *httptest.Server {
	t.Helper()
	var issued atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(oidcDiscovery{TokenEndpoint: "http://" + r.Host + "/token"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostFormValue("grant_type") != "refresh_token" {
			http.Error(w, "unexpected grant", http.StatusBadRequest)
			return
		}
		grant <- r.PostFormValue("refresh_token")
		n := issued.Add(1)
		_ = json.NewEncoder(w).Encode(tokenResponse{
			AccessToken:  fmt.Sprintf("access-%d", n),
			RefreshToken: fmt.Sprintf("rotated-%d", n),
			ExpiresIn:    3600,
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// TestPrivilegedRebuildKeepsAcquiredOIDCClients pins the review finding that a
// second privileged operation on the same OIDC cluster evicted the credential
// generation captured by the first one. Already-acquired DebugSession
// deployment and terminal-recording clients then returned ErrSuperseded for
// unrelated work even though the cluster and credentials were unchanged.
func TestPrivilegedRebuildKeepsAcquiredOIDCClients(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	ctx := t.Context()
	grants := make(chan string, 8)
	idp := newRefreshTokenIDP(t, grants)

	var dispatches atomic.Int32
	spoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatches.Add(1)
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "missing token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}`))
	}))
	t.Cleanup(spoke.Close)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "spoke", UID: "spoke-uid"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: idp.URL, ClientID: "breakglass", Server: spoke.URL,
				RefreshTokenSecretRef:  &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "tokens", Key: "seed"},
				RotatedRefreshTokenKey: "rotated",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "tokens", UID: "tokens-uid"},
		Data:       map[string][]byte{"seed": []byte("seed")},
	}
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cc, secret).Build()
	provider := NewClientProvider(hub, zaptest.NewLogger(t).Sugar())

	get := func(cfg *rest.Config) error {
		client, err := rest.HTTPClientFor(cfg)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Host+"/api/v1/namespaces/default", nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("unexpected status %d", resp.StatusCode)
		}
		return nil
	}

	first, snapshot, err := provider.GetRESTConfigForPrivilegedOperation(ctx, "hub/spoke")
	require.NoError(t, err)
	require.Equal(t, "seed", <-grants)
	require.NoError(t, get(first))
	require.EqualValues(t, 1, dispatches.Load())

	// The controller persisted the replacement one-use refresh token.
	var stored corev1.Secret
	require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKeyFromObject(secret), &stored))
	require.Equal(t, "rotated-1", string(stored.Data["rotated"]))
	require.Empty(t, grants, "the preflight must not grant twice")

	// A second privileged operation on the same cluster rebuilds the client
	// without retiring the generation the first client holds.
	_, second, err := provider.GetRESTConfigForPrivilegedOperation(ctx, "hub/spoke")
	require.NoError(t, err)
	require.NotNil(t, second)
	require.NoError(t, get(first), "an already-acquired client must keep dispatching")
	require.EqualValues(t, 2, dispatches.Load())
	require.Empty(t, grants, "a same-input rebuild must not acquire another token")

	// A real credential rotation still retires the generation.
	stored.Data["seed"] = []byte("rotated-externally")
	require.NoError(t, hub.Update(ctx, &stored))
	provider.InvalidateOIDCSecrets("hub", "tokens")
	require.ErrorIs(t, get(first), remoteclient.ErrSuperseded)
	require.EqualValues(t, 2, dispatches.Load(), "a superseded client must not reach the spoke")

	// The replacement credential is usable for new work; the persisted rotated
	// token is the one presented to the issuer.
	reacquired, reacquiredSnapshot, err := provider.GetRESTConfigForPrivilegedOperation(ctx, "hub/spoke")
	require.NoError(t, err)
	require.Equal(t, "rotated-1", <-grants)
	require.NoError(t, get(reacquired))
	require.EqualValues(t, 3, dispatches.Load())
	provider.ReleasePrivilegedOperationClusterConfig(snapshot)
	provider.ReleasePrivilegedOperationClusterConfig(reacquiredSnapshot)
}
