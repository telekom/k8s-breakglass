// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

type oneUseIDP struct {
	*httptest.Server
	mu    sync.Mutex
	live  map[string]bool
	log   []string
	reuse []string
	n     int
}

func newOneUseIDP(t *testing.T, name string, seeds ...string) *oneUseIDP {
	s := &oneUseIDP{live: map[string]bool{}}
	for _, x := range seeds {
		s.live[x] = true
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token_endpoint": "http://" + r.Host + "/token"})
			return
		}
		_ = r.ParseForm()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.n++
		if r.PostFormValue("grant_type") == "client_credentials" {
			s.log = append(s.log, "cc:"+r.PostFormValue("client_id"))
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("%s-%s-%d", name, r.PostFormValue("client_id"), s.n), "expires_in": 3600})
			return
		}
		rt := r.PostFormValue("refresh_token")
		s.log = append(s.log, rt)
		if !s.live[rt] {
			s.reuse = append(s.reuse, rt)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		delete(s.live, rt)
		nt := fmt.Sprintf("R%d", s.n)
		s.live[nt] = true
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("%s-A%d", name, s.n), "refresh_token": nt, "expires_in": 3600})
	}))
	t.Cleanup(s.Close)
	return s
}

func rotationCluster(name, issuer, server string) *breakglassv1alpha1.ClusterConfig {
	return &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: name, UID: "uid"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{IssuerURL: issuer, ClientID: "bg", Server: server,
				RefreshTokenSecretRef:  &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "tokens", Key: "seed"},
				RotatedRefreshTokenKey: "rotated"}}}
}
func rotationSecret() *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "tokens", UID: "tokens-uid"}, Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"seed": []byte("seed")}}
}
func expireToken(p *ClientProvider, name string) {
	p.oidcProvider.mu.Lock()
	p.oidcProvider.tokens["hub/"+name].expiresAt = time.Time{}
	p.oidcProvider.mu.Unlock()
}
func requestSpoke(cfg *rest.Config) error {
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return err
	}
	resp, err := hc.Get(cfg.Host + "/x")
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
func rotationSpoke(t *testing.T) (*httptest.Server, func() string) {
	var mu sync.Mutex
	var last string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = r.Header.Get("Authorization")
		mu.Unlock()
	}))
	t.Cleanup(s.Close)
	return s, func() string { mu.Lock(); defer mu.Unlock(); return last }
}

// One transient failure of the persist must not disable persistence forever.
func TestRotatedRefreshTokenPersistsAfterFailedWrite(t *testing.T) {
	ctx := t.Context()
	idp := newOneUseIDP(t, "idp", "seed")
	spoke, _ := rotationSpoke(t)
	fail := true
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(rotationCluster("a", idp.URL, spoke.URL), rotationSecret()).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, c ctrlclient.WithWatch, o ctrlclient.Object, p ctrlclient.Patch, opts ...ctrlclient.PatchOption) error {
				if fail {
					fail = false
					return errors.New("transient hub error")
				}
				return c.Patch(ctx, o, p, opts...)
			},
		}).Build()
	p := NewClientProvider(hub, zap.NewNop().Sugar())
	cfg, err := p.GetRESTConfig(ctx, "hub/a")
	require.NoError(t, err)
	require.False(t, fail)
	for range 3 {
		expireToken(p, "a")
		require.NoError(t, requestSpoke(cfg))
	}
	var s corev1.Secret
	require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKey{Namespace: "hub", Name: "tokens"}, &s))
	restarted := NewClientProvider(hub, zap.NewNop().Sugar())
	_, err = restarted.GetRESTConfig(ctx, "hub/a")
	require.NoError(t, err, "restart must still authenticate")
}

// Changing the IdentityProvider must not leave privileged work on the old token.
func TestPrivilegedClientUsesChangedIdentityProvider(t *testing.T) {
	ctx := t.Context()
	idp1, idp2 := newOneUseIDP(t, "old"), newOneUseIDP(t, "new")
	spoke, last := rotationSpoke(t)
	cc := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "a", UID: "u"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{Name: "idp", Server: spoke.URL}}}
	mk := func(n string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: n, UID: "s"}, Data: map[string][]byte{"value": []byte(n)}}
	}
	idp := &breakglassv1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "idp"}, Spec: breakglassv1alpha1.IdentityProviderSpec{
		OIDC:     breakglassv1alpha1.OIDCConfig{Authority: idp1.URL, ClientID: "ui"},
		Keycloak: &breakglassv1alpha1.KeycloakGroupSync{ClientID: "compromised", ClientSecretRef: breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "s1", Key: "value"}}}}
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cc, idp, mk("s1"), mk("s2")).Build()
	p := NewClientProvider(hub, zap.NewNop().Sugar())
	cfg, _, err := p.GetRESTConfigForPrivilegedOperation(ctx, "hub/a")
	require.NoError(t, err)
	require.NoError(t, requestSpoke(cfg))
	require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKeyFromObject(idp), idp))
	idp.Spec.OIDC.Authority = idp2.URL
	idp.Spec.Keycloak.ClientID = "replacement"
	idp.Spec.Keycloak.ClientSecretRef.Name = "s2"
	require.NoError(t, hub.Update(ctx, idp))
	cfg, _, err = p.GetRESTConfigForPrivilegedOperation(ctx, "hub/a")
	require.NoError(t, err)
	require.NoError(t, requestSpoke(cfg))
	require.Contains(t, last(), "replacement", "privileged request used the token of the replaced client")
}

func TestPrivilegedClientUsesRotatedClientSecretBeforeWatch(t *testing.T) {
	ctx := t.Context()
	idp := newOneUseIDP(t, "i")
	spoke, last := rotationSpoke(t)
	cc := rotationCluster("a", idp.URL, spoke.URL)
	cc.Spec.OIDCAuth.RotatedRefreshTokenKey = ""
	cc.Spec.OIDCAuth.RefreshTokenSecretRef = nil
	cc.Spec.OIDCAuth.ClientSecretRef = &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "tokens", Key: "seed"}
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cc, rotationSecret()).Build()
	p := NewClientProvider(hub, zap.NewNop().Sugar())
	cfg, _, err := p.GetRESTConfigForPrivilegedOperation(ctx, "hub/a")
	require.NoError(t, err)
	require.NoError(t, requestSpoke(cfg))
	before := last()
	var s corev1.Secret
	require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKey{Namespace: "hub", Name: "tokens"}, &s))
	s.Data["seed"] = []byte("new-seed")
	require.NoError(t, hub.Update(ctx, &s))
	cfg, _, err = p.GetRESTConfigForPrivilegedOperation(ctx, "hub/a")
	require.NoError(t, err)
	require.NoError(t, requestSpoke(cfg))
	require.NotEqual(t, before, last())
}

func secretEvent(t *testing.T, p *ClientProvider, hub ctrlclient.Client, old *corev1.Secret) *corev1.Secret {
	var s corev1.Secret
	require.NoError(t, hub.Get(t.Context(), ctrlclient.ObjectKey{Namespace: "hub", Name: "tokens"}, &s))
	m := func(x *corev1.Secret) any {
		if x == nil {
			return nil
		}
		return &metav1.PartialObjectMetadata{ObjectMeta: x.ObjectMeta}
	}
	secretInvalidationHandler(p, nil).OnUpdate(m(old), m(&s))
	return &s
}

// Two ClusterConfigs share one one-use grant Secret.
func TestSharedRefreshTokenSecretNeverReplaysConsumedToken(t *testing.T) {
	ctx := t.Context()
	idp := newOneUseIDP(t, "idp", "seed")
	spoke, _ := rotationSpoke(t)
	a, b := rotationCluster("a", idp.URL, spoke.URL), rotationCluster("b", idp.URL, spoke.URL)
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(a, b, rotationSecret()).Build()
	p := NewClientProvider(hub, zap.NewNop().Sugar())
	do := func(n string) {
		cfg, err := p.GetRESTConfig(ctx, "hub/"+n)
		require.NoError(t, err)
		require.NoError(t, requestSpoke(cfg))
	}
	do("a")
	s := secretEvent(t, p, hub, nil)
	do("b")
	s = secretEvent(t, p, hub, s)
	for range 2 {
		for _, n := range []string{"a", "b"} {
			if e := p.oidcProvider.tokens["hub/"+n]; e != nil {
				expireToken(p, n)
			}
			do(n)
			s = secretEvent(t, p, hub, s)
		}
	}
	require.Empty(t, idp.reuse, "consumed one-use tokens were presented again")
}

// The informer relists: external version N and our own N+1 arrive as one update.
func TestSecretWatcherSeesExternalChangeBeforeOwnRotation(t *testing.T) {
	ctx := t.Context()
	idp := newOneUseIDP(t, "idp", "seed")
	spoke, _ := rotationSpoke(t)
	cc := rotationCluster("a", idp.URL, spoke.URL)
	cc.Spec.OIDCAuth.ClientSecretRef = &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "tokens", Key: "client-secret"}
	sec := rotationSecret()
	sec.Data["client-secret"] = []byte("old")
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cc, sec).Build()
	p := NewClientProvider(hub, zap.NewNop().Sugar())
	_, err := p.GetRESTConfig(ctx, "hub/a")
	require.NoError(t, err)
	seen := secretEvent(t, p, hub, nil) // no known previous version: a new generation starts
	cfg, err := p.GetRESTConfig(ctx, "hub/a")
	require.NoError(t, err)
	seen = secretEvent(t, p, hub, seen)
	require.NotNil(t, p.rest["hub/a"], "own rotation must keep the client")
	ext := seen.DeepCopy()
	ext.Data["client-secret"] = []byte("rotated-by-operator")
	require.NoError(t, hub.Update(ctx, ext))
	expireToken(p, "a")
	require.NoError(t, requestSpoke(cfg)) // our own rotation lands on top
	secretEvent(t, p, hub, seen)
	require.Nil(t, p.rest["hub/a"], "external change hidden behind our own write")
}

// One hub PATCH that hangs stops credential invalidation of an unrelated Secret.
func TestSecretWatcherDoesNotWaitForUnrelatedRotation(t *testing.T) {
	idp := newOneUseIDP(t, "idp", "seed")
	spoke, _ := rotationSpoke(t)
	b := rotationCluster("b", idp.URL, spoke.URL)
	b.Spec.OIDCAuth.RefreshTokenSecretRef = nil
	b.Spec.OIDCAuth.RotatedRefreshTokenKey = ""
	b.Spec.OIDCAuth.ClientSecretRef = &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "other", Key: "k"}
	other := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "other", UID: "o"}, Data: map[string][]byte{"k": []byte("v")}}
	var hang atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(rotationCluster("a", idp.URL, spoke.URL), b, rotationSecret(), other).
		WithInterceptorFuncs(interceptor.Funcs{Patch: func(ctx context.Context, c ctrlclient.WithWatch, o ctrlclient.Object, p ctrlclient.Patch, opts ...ctrlclient.PatchOption) error {
			if hang.Load() {
				close(entered)
				<-release
			}
			return c.Patch(ctx, o, p, opts...)
		}}).Build()
	p := NewClientProvider(hub, zap.NewNop().Sugar())
	cfg, err := p.GetRESTConfig(t.Context(), "hub/a")
	require.NoError(t, err)
	_, err = p.GetRESTConfig(t.Context(), "hub/b")
	require.NoError(t, err)
	expireToken(p, "a")
	hang.Store(true)
	reqDone := make(chan struct{})
	go func() { defer close(reqDone); _ = requestSpoke(cfg) }()
	<-entered
	done := make(chan struct{})
	go func() {
		defer close(done)
		secretInvalidationHandler(p, nil).OnUpdate(nil, &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "other", UID: "o", ResourceVersion: "77777"}})
	}()
	stalled := false
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		stalled = true
	}
	close(release)
	<-reqDone
	<-done
	require.False(t, stalled, "rotation of an unrelated Secret waited for another cluster's PATCH")
}

// graceIDP rotates refresh tokens but accepts used ones for a while, like
// Keycloak by default. before runs ahead of answering grant number i.
func graceIDP(t *testing.T, before func(i int32)) (*httptest.Server, *atomic.Int32) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token_endpoint": "http://" + r.Host + "/token"})
			return
		}
		i := n.Add(1)
		before(i)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("A%d", i), "refresh_token": fmt.Sprintf("R%d", i), "expires_in": 3600})
	}))
	t.Cleanup(s.Close)
	return s, &n
}

// Two requests refresh with the same seed. The slower answer must not make the
// provider forget the token that the faster one has already written.
func TestSlowGrantDoesNotStopRotatedTokenPersistence(t *testing.T) {
	ctx := t.Context()
	slowStarted, release := make(chan struct{}), make(chan struct{})
	idp, grants := graceIDP(t, func(i int32) {
		if i == 1 {
			close(slowStarted)
			<-release
		}
	})
	secret := rotationSecret()
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(secret).Build()
	p := NewOIDCTokenProvider(hub, zap.NewNop().Sugar())
	oidc := rotationCluster("a", idp.URL, "").Spec.OIDCAuth
	refresh := func() error { _, err := p.getToken(ctx, "a", oidc, "hub"); return err }
	slow := make(chan error, 1)
	go func() { slow <- refresh() }()
	<-slowStarted
	require.NoError(t, refresh())
	close(release)
	require.NoError(t, <-slow)
	for range 2 {
		p.mu.Lock()
		p.tokens["hub/a"].expiresAt = time.Time{}
		p.mu.Unlock()
		require.NoError(t, refresh())
	}
	require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKeyFromObject(secret), secret))
	require.Equal(t, fmt.Sprintf("R%d", grants.Load()), string(secret.Data["rotated"]))
}

// The write limit covers waiting too: hanging hub writes must not add up.
func TestHangingRotatedTokenWritesDoNotAddUp(t *testing.T) {
	const requests = 3
	var arrived sync.WaitGroup
	arrived.Add(requests)
	idp, _ := graceIDP(t, func(int32) { arrived.Done(); arrived.Wait() })
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(rotationSecret()).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(ctx context.Context, _ ctrlclient.WithWatch, _ ctrlclient.Object, _ ctrlclient.Patch, _ ...ctrlclient.PatchOption) error {
				<-ctx.Done()
				return ctx.Err()
			},
		}).Build()
	p := NewOIDCTokenProvider(hub, zap.NewNop().Sugar())
	oidc := rotationCluster("a", idp.URL, "").Spec.OIDCAuth
	start := time.Now()
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			_, err := p.getToken(t.Context(), "a", oidc, "hub")
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	require.Less(t, time.Since(start), 2*rotatedWriteTimeout)
}

// A fallback grant did not come from the Secret, so its refresh token must
// never replace the user's, even after a concurrent rotation.
func TestFallbackGrantForgetsStoredRefreshToken(t *testing.T) {
	p := NewOIDCTokenProvider(nil, zap.NewNop().Sugar())
	entry := p.tokenEntry("hub", "a")
	entry.stored = refreshTokenSource{"rotated", "uid"}
	require.True(t, p.publishToken("hub/a", entry, &tokenResponse{RefreshToken: "fallback"}, refreshTokenSource{"seed", "uid"}, &refreshTokenSource{}))
	require.Empty(t, entry.stored)
}
