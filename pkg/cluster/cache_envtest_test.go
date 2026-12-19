// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
	"go.uber.org/zap/zaptest"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

func TestClientProviderRealAPI(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("envtest assets required; run make test-cluster-clients")
	}
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	environment := &envtest.Environment{CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	config, err := environment.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, environment.Stop()) })
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	live, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	mgr, err := ctrl.NewManager(config, ctrl.Options{
		Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		Client: client.Options{Cache: &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}}}},
	})
	require.NoError(t, err)
	provider := NewClientProvider(mgr.GetClient(), zaptest.NewLogger(t).Sugar()).WithLiveReader(mgr.GetAPIReader())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	require.NoError(t, RegisterInvalidationHandlers(ctx, mgr, provider, zaptest.NewLogger(t).Sugar()))
	go func() { done <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Error("manager did not stop")
		}
	})
	require.True(t, mgr.GetCache().WaitForCacheSync(ctx))

	newNamespace := func(t *testing.T, name string) string {
		t.Helper()
		require.NoError(t, live.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}))
		return name
	}
	kubeconfig := func(t *testing.T, host string) []byte {
		t.Helper()
		raw, err := clientcmd.Write(clientcmdapi.Config{
			Clusters: map[string]*clientcmdapi.Cluster{"target": {
				Server: host, CertificateAuthorityData: config.CAData,
			}},
			AuthInfos: map[string]*clientcmdapi.AuthInfo{"admin": {
				ClientCertificateData: config.CertData, ClientKeyData: config.KeyData,
			}},
			Contexts:       map[string]*clientcmdapi.Context{"target": {Cluster: "target", AuthInfo: "admin"}},
			CurrentContext: "target",
		})
		require.NoError(t, err)
		return raw
	}
	newSecret := func(t *testing.T, namespace, name, host string) *corev1.Secret {
		t.Helper()
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Data: map[string][]byte{"value": kubeconfig(t, host)}}
		require.NoError(t, live.Create(ctx, secret))
		return secret
	}
	newCluster := func(t *testing.T, namespace, name, secret string) *breakglassv1alpha1.ClusterConfig {
		t.Helper()
		cc := &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: breakglassv1alpha1.ClusterConfigSpec{KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
				Namespace: namespace, Name: secret,
			}},
		}
		require.NoError(t, live.Create(ctx, cc))
		require.Eventually(t, func() bool {
			var cached breakglassv1alpha1.ClusterConfig
			return mgr.GetClient().Get(ctx, client.ObjectKeyFromObject(cc), &cached) == nil && cached.ResourceVersion == cc.ResourceVersion
		}, 10*time.Second, 10*time.Millisecond)
		return cc
	}
	waitEvicted := func(t *testing.T, keys ...string) {
		t.Helper()
		require.Eventually(t, func() bool {
			provider.mu.RLock()
			defer provider.mu.RUnlock()
			for _, key := range keys {
				if provider.rest[key] != nil || provider.clientsets[key] != nil {
					return false
				}
			}
			return true
		}, 10*time.Second, 10*time.Millisecond)
	}

	t.Run("ambiguous bare names fail closed while explicit namespaces remain usable", func(t *testing.T) {
		left := newNamespace(t, "remote-ambiguous-left")
		right := newNamespace(t, "remote-ambiguous-right")
		for _, ns := range []string{left, right} {
			secret := newSecret(t, ns, "credentials", config.Host)
			newCluster(t, ns, "ambiguous-target", secret.Name)
		}
		p := NewClientProvider(live, zaptest.NewLogger(t).Sugar())
		_, err := p.GetRESTConfig(ctx, "ambiguous-target")
		require.ErrorContains(t, err, "multiple ClusterConfigs")
		for _, ns := range []string{left, right} {
			cfg, err := p.GetRESTConfig(ctx, cacheKey(ns, "ambiguous-target"))
			require.NoError(t, err)
			require.Equal(t, config.Host, cfg.Host)
		}
		_, err = p.GetAcrossAllNamespaces(ctx, "ambiguous-target")
		require.ErrorContains(t, err, "multiple ClusterConfigs")
		_, snapshot, err := p.GetRESTConfigForPrivilegedOperation(ctx, "ambiguous-target")
		require.ErrorContains(t, err, "multiple ClusterConfigs")
		require.Nil(t, snapshot)
	})

	t.Run("first bare lookup sees a status write before the watcher", func(t *testing.T) {
		ns := newNamespace(t, "remote-alias")
		cc := newCluster(t, ns, "alias-target", newSecret(t, ns, "credentials", config.Host).Name)
		// A live index without event handlers makes the order deterministic.
		p := NewClientProvider(live, zaptest.NewLogger(t).Sugar())
		explicit, err := p.GetWebhookClients(ctx, cacheKey(ns, cc.Name))
		require.NoError(t, err)
		cc.Status.ObservedGeneration = cc.Generation
		require.NoError(t, live.Status().Update(ctx, cc))
		bare, err := p.GetWebhookClients(ctx, cc.Name)
		require.NoError(t, err)
		require.Same(t, explicit.Config.RateLimiter, bare.Config.RateLimiter, "proving uniqueness must not reset the budget")
		current, err := p.GetAcrossAllNamespaces(ctx, cc.Name)
		require.NoError(t, err)
		require.Equal(t, cc.ResourceVersion, current.ResourceVersion)
		require.Equal(t, cc.Generation, current.Status.ObservedGeneration)
		_, err = explicit.Core.Namespaces().Get(ctx, ns, metav1.GetOptions{})
		require.NoError(t, err)

		p = NewClientProvider(live, zaptest.NewLogger(t).Sugar())
		explicit, err = p.GetWebhookClients(ctx, cacheKey(ns, cc.Name))
		require.NoError(t, err)
		cc.Spec.Tenant = "changed"
		require.NoError(t, live.Update(ctx, cc))
		bare, err = p.GetWebhookClients(ctx, cc.Name)
		require.NoError(t, err)
		require.NotSame(t, explicit.Config.RateLimiter, bare.Config.RateLimiter)
		_, err = explicit.Core.Namespaces().Get(ctx, ns, metav1.GetOptions{})
		require.ErrorIs(t, err, remoteclient.ErrSuperseded)
	})

	t.Run("Secret rotation fans out and removes bare aliases and clientsets", func(t *testing.T) {
		ns := newNamespace(t, "remote-fanout")
		secret := newSecret(t, ns, "shared", config.Host)
		a := newCluster(t, ns, "fanout-a", secret.Name)
		b := newCluster(t, ns, "fanout-b", secret.Name)
		keys := []string{a.Name, b.Name, cacheKey(ns, a.Name), cacheKey(ns, b.Name)}
		before, err := provider.GetClientset(ctx, a.Name)
		require.NoError(t, err)
		namespaces, err := before.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		require.NoError(t, err)
		require.NotEmpty(t, namespaces.Items, "Secret-derived client must actually reach the API server")
		clients, err := provider.GetWebhookClients(ctx, cacheKey(ns, b.Name))
		require.NoError(t, err)
		actual, err := clients.Core.Namespaces().Get(ctx, ns, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, ns, actual.Name)
		review, err := clients.Authorization.SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{
				ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "get", Resource: "namespaces", Name: ns},
			},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		require.True(t, review.Status.Allowed)
		bare, err := provider.GetWebhookClients(ctx, b.Name)
		require.NoError(t, err)
		require.Same(t, clients.Config.RateLimiter, bare.Config.RateLimiter)
		b.Status.Conditions = []metav1.Condition{{
			Type: "Ready", Status: metav1.ConditionTrue, Reason: "ValidationSucceeded", LastTransitionTime: metav1.Now(),
		}}
		require.NoError(t, live.Status().Update(ctx, b))
		require.Eventually(t, func() bool {
			current, err := provider.GetAcrossAllNamespaces(ctx, b.Name)
			return err == nil && current.ResourceVersion == b.ResourceVersion && len(current.Status.Conditions) == 1
		}, 10*time.Second, 10*time.Millisecond)
		afterStatus, err := provider.GetWebhookClients(ctx, b.Name)
		require.NoError(t, err)
		require.Same(t, bare, afterStatus, "a status write must not reset the shared budget")
		require.True(t, provider.IsSecretTracked(ns, secret.Name))
		secret.Data["value"] = kubeconfig(t, config.Host+"/rotated")
		require.NoError(t, live.Update(ctx, secret))
		waitEvicted(t, keys...)
		require.False(t, provider.IsSecretTracked(ns, secret.Name))
		_, err = clients.Core.Namespaces().Get(ctx, ns, metav1.GetOptions{})
		require.ErrorIs(t, err, remoteclient.ErrSuperseded)
		for _, key := range keys {
			cfg, err := provider.GetRESTConfig(ctx, key)
			require.NoError(t, err)
			require.Equal(t, config.Host+"/rotated", cfg.Host)
		}
		after, err := provider.GetClientset(ctx, a.Name)
		require.NoError(t, err)
		require.NotSame(t, before, after)
		rotated, err := provider.GetWebhookClients(ctx, b.Name)
		require.NoError(t, err)
		require.Contains(t, rotated.Core.RESTClient().Get().URL().Path, "/rotated")
		require.Contains(t, rotated.Authorization.RESTClient().Post().URL().Path, "/rotated")
		_, err = DoWebhookRequest(ctx, cacheKey(ns, b.Name), clients, func(current *WebhookClients) (*corev1.Namespace, error) {
			return current.Core.Namespaces().Get(ctx, ns, metav1.GetOptions{})
		})
		require.ErrorIs(t, err, remoteclient.ErrSuperseded, "a qualified read must not retry through a different API path")
		require.NoError(t, live.Delete(ctx, secret))
		waitEvicted(t, keys...)
		_, err = provider.GetRESTConfig(ctx, a.Name)
		require.ErrorContains(t, err, "fetch kubeconfig secret")
		_, err = provider.GetWebhookClients(ctx, b.Name)
		require.ErrorContains(t, err, "fetch kubeconfig secret")
	})

	t.Run("new duplicate invalidates warm bare names but not explicit clients", func(t *testing.T) {
		left := newNamespace(t, "remote-warm-left")
		right := newNamespace(t, "remote-warm-right")
		const name = "warm-target"
		newCluster(t, left, name, newSecret(t, left, "credentials", config.Host).Name)
		first, err := provider.GetClientset(ctx, name)
		require.NoError(t, err)
		webhook, err := provider.GetWebhookClients(ctx, name)
		require.NoError(t, err)
		duplicate := newCluster(t, right, name, newSecret(t, right, "credentials", config.Host).Name)
		require.Eventually(t, func() bool {
			_, err := provider.GetClientset(ctx, name)
			return err != nil && strings.Contains(err.Error(), "multiple ClusterConfigs")
		}, 10*time.Second, 10*time.Millisecond)
		_, err = provider.GetAcrossAllNamespaces(ctx, name)
		require.ErrorContains(t, err, "multiple ClusterConfigs")
		_, err = provider.GetWebhookClients(ctx, name)
		require.ErrorContains(t, err, "multiple ClusterConfigs")
		namespaced, err := provider.GetWebhookClients(ctx, cacheKey(left, name))
		require.NoError(t, err)
		require.Same(t, webhook.Config.RateLimiter, namespaced.Config.RateLimiter)
		_, err = webhook.Core.Namespaces().Get(ctx, left, metav1.GetOptions{})
		require.ErrorIs(t, err, remoteclient.ErrSuperseded)
		_, err = namespaced.Core.Namespaces().Get(ctx, left, metav1.GetOptions{})
		require.NoError(t, err)
		explicit, err := provider.GetClientset(ctx, cacheKey(left, name))
		require.NoError(t, err)
		require.Same(t, first, explicit)
		require.NoError(t, live.Delete(ctx, duplicate))
		require.Eventually(t, func() bool {
			cc, err := provider.GetAcrossAllNamespaces(ctx, name)
			return err == nil && cc.Namespace == left
		}, 10*time.Second, 10*time.Millisecond)
		recovered, err := provider.GetWebhookClients(ctx, name)
		require.NoError(t, err)
		require.Same(t, namespaced.Config.RateLimiter, recovered.Config.RateLimiter)
		_, err = recovered.Core.Namespaces().Get(ctx, left, metav1.GetOptions{})
		require.NoError(t, err)
		_, err = webhook.Core.Namespaces().Get(ctx, left, metav1.GetOptions{})
		require.ErrorIs(t, err, remoteclient.ErrSuperseded, "restoring uniqueness must not revive the old bare client")
	})

	t.Run("ClusterConfig reference changes and deletion invalidate all layers", func(t *testing.T) {
		ns := newNamespace(t, "remote-reference")
		old := newSecret(t, ns, "old", config.Host)
		replacement := newSecret(t, ns, "new", config.Host+"/new")
		cc := newCluster(t, ns, "reference-target", old.Name)
		_, err := provider.GetClientset(ctx, cc.Name)
		require.NoError(t, err)
		cc.Spec.KubeconfigSecretRef.Name = replacement.Name
		require.NoError(t, live.Update(ctx, cc))
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		cfg, err := provider.GetRESTConfig(ctx, cc.Name)
		require.NoError(t, err)
		require.Equal(t, config.Host+"/new", cfg.Host)
		require.False(t, provider.IsSecretTracked(ns, old.Name))
		require.True(t, provider.IsSecretTracked(ns, replacement.Name))
		require.NoError(t, live.Delete(ctx, cc))
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		_, err = provider.GetRESTConfig(ctx, cc.Name)
		require.ErrorIs(t, err, ErrClusterConfigNotFound)
	})

	t.Run("privileged client snapshot rejects Secret and spec changes but permits status-only writes", func(t *testing.T) {
		ns := newNamespace(t, "remote-fence")
		secret := newSecret(t, ns, "credentials", config.Host)
		cc := newCluster(t, ns, "fenced-target", secret.Name)
		// No watchers: the live fence must work even while the provider cache is stale.
		fenced := NewClientProvider(live, zaptest.NewLogger(t).Sugar()).WithLiveReader(live)
		target, snapshot, err := fenced.GetClientForPrivilegedOperation(ctx, cacheKey(ns, cc.Name))
		require.NoError(t, err)
		defer fenced.ReleasePrivilegedOperationClusterConfig(snapshot)
		require.NoError(t, target.Get(ctx, client.ObjectKey{Name: ns}, &corev1.Namespace{}))
		require.NoError(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, snapshot))
		secret.Annotations = map[string]string{"rotation": "1"}
		require.NoError(t, live.Update(ctx, secret))
		require.ErrorContains(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, snapshot), "privileged input")
		_, next, err := fenced.GetRESTConfigForPrivilegedOperation(ctx, cacheKey(ns, cc.Name))
		require.NoError(t, err)
		defer fenced.ReleasePrivilegedOperationClusterConfig(next)
		// A metadata write changes resourceVersion but not the privileged input.
		cc.Annotations = map[string]string{"version": "changed"}
		cc.Labels = map[string]string{"status-only": "true"}
		require.NoError(t, live.Update(ctx, cc))
		// This mirrors the ClusterConfig checker, which periodically updates
		// status while a privileged operation may still be deploying.
		var statusOnly breakglassv1alpha1.ClusterConfig
		require.NoError(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if err := live.Get(ctx, client.ObjectKeyFromObject(cc), &statusOnly); err != nil {
				return err
			}
			statusOnly.Status.Conditions = []metav1.Condition{{
				Type:               "Ready",
				Status:             metav1.ConditionTrue,
				Reason:             "ValidationSucceeded",
				LastTransitionTime: metav1.Now(),
			}}
			return live.Status().Update(ctx, &statusOnly)
		}))
		require.NotEqual(t, cc.ResourceVersion, statusOnly.ResourceVersion, "status update must advance ClusterConfig resourceVersion")
		require.NotEqual(t, next.ResourceVersion, statusOnly.ResourceVersion, "status update must advance beyond captured privileged snapshot")
		require.NoError(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, next))
		require.NoError(t, retry.RetryOnConflict(retry.DefaultRetry, func() error {
			if err := live.Get(ctx, client.ObjectKeyFromObject(cc), cc); err != nil {
				return err
			}
			cc.Spec.KubeconfigSecretRef.Key = "value"
			return live.Update(ctx, cc)
		}))
		require.ErrorContains(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, next), "spec changed")
		require.NoError(t, live.Delete(ctx, cc))
		require.Error(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, next))
		recreated := cc.DeepCopy()
		recreated.ResourceVersion, recreated.UID = "", ""
		require.NoError(t, live.Create(ctx, recreated))
		require.NotEqual(t, next.UID, recreated.UID)
		require.ErrorContains(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, next), "was replaced")
	})

	t.Run("privileged rebuild rejects rotation between live input snapshots", func(t *testing.T) {
		ns := newNamespace(t, "remote-rebuild-fence")
		secret := newSecret(t, ns, "credentials", config.Host)
		cc := newCluster(t, ns, "rebuild-target", secret.Name)
		reads := 0
		rotating := interceptor.NewClient(live, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				err := c.Get(ctx, key, obj, opts...)
				if _, ok := obj.(*corev1.Secret); ok && err == nil {
					reads++
					// Only the input snapshot and fenced build read through this client.
					if reads == 2 {
						secret.Annotations = map[string]string{"rotated-during-build": "true"}
						return live.Update(ctx, secret)
					}
				}
				return err
			},
		})
		fenced := NewClientProvider(rotating, zaptest.NewLogger(t).Sugar()).WithLiveReader(live)
		cfg, snapshot, err := fenced.GetRESTConfigForPrivilegedOperation(ctx, cacheKey(ns, cc.Name))
		require.ErrorContains(t, err, "privileged client inputs changed while building target config")
		require.Nil(t, cfg)
		require.Nil(t, snapshot)
		require.Equal(t, 2, reads)
	})

	t.Run("invalidation fences the first in-flight read before it completes", func(t *testing.T) {
		ns := newNamespace(t, "remote-ordering")
		secret := newSecret(t, ns, "credentials", config.Host)
		cc := newCluster(t, ns, "ordering-target", secret.Name)
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		blocked := interceptor.NewClient(live, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				err := c.Get(ctx, key, obj, opts...)
				if _, ok := obj.(*corev1.Secret); ok && key == client.ObjectKeyFromObject(secret) {
					once.Do(func() { close(entered); <-release })
				}
				return err
			},
		})
		p := NewClientProvider(blocked, zaptest.NewLogger(t).Sugar())
		result := make(chan error, 1)
		go func() {
			_, err := p.GetRESTConfig(ctx, cc.Name)
			result <- err
		}()
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			close(release)
			t.Fatal("refresh did not read Secret")
		}
		secret.Data["value"] = kubeconfig(t, config.Host+"/new-generation")
		err = live.Update(ctx, secret)
		if err != nil {
			close(release)
			require.NoError(t, err)
		}
		invalidated := make(chan struct{})
		go func() { p.InvalidateSecret(ns, secret.Name); close(invalidated) }()
		select {
		case <-invalidated:
		case <-time.After(10 * time.Second):
			close(release)
			t.Fatal("invalidation did not complete")
		}
		close(release)
		require.ErrorIs(t, <-result, remoteclient.ErrSuperseded)
		require.False(t, p.IsSecretTracked(ns, secret.Name))
		fresh, err := p.GetRESTConfig(ctx, cc.Name)
		require.NoError(t, err)
		require.Equal(t, config.Host+"/new-generation", fresh.Host)
	})

	t.Run("OIDC Secret rotation refreshes token injection and dependency tracking", func(t *testing.T) {
		ns := newNamespace(t, "remote-oidc")
		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(oidcDiscovery{Issuer: "https://" + r.Host, TokenEndpoint: "https://" + r.Host + "/token"})
		})
		mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid form", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: r.Form.Get("client_secret"), TokenType: "Bearer", ExpiresIn: 3600})
		})
		mux.HandleFunc("/spoke", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(r.Header.Get("Authorization")))
		})
		server := httptest.NewTLSServer(mux)
		defer server.Close()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
		caSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "oidc-ca"}, Data: map[string][]byte{"ca.crt": ca}}
		require.NoError(t, live.Create(ctx, caSecret))
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "oidc-credentials"}, Data: map[string][]byte{"client-secret": []byte("first")}}
		require.NoError(t, live.Create(ctx, secret))
		cc := &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "oidc-target"},
			Spec: breakglassv1alpha1.ClusterConfigSpec{
				AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
				OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
					IssuerURL: server.URL, ClientID: "test-client", Server: server.URL,
					CertificateAuthority: string(ca),
					CASecretRef:          &breakglassv1alpha1.SecretKeyReference{Namespace: ns, Name: caSecret.Name, Key: "ca.crt"},
					ClientSecretRef:      &breakglassv1alpha1.SecretKeyReference{Namespace: ns, Name: secret.Name, Key: "client-secret"},
				},
			},
		}
		require.NoError(t, live.Create(ctx, cc))
		require.Eventually(t, func() bool {
			return mgr.GetClient().Get(ctx, client.ObjectKeyFromObject(cc), &breakglassv1alpha1.ClusterConfig{}) == nil
		}, 10*time.Second, 10*time.Millisecond)
		checkToken := func(expected string) *rest.Config {
			t.Helper()
			cfg, err := provider.GetRESTConfig(ctx, cc.Name)
			require.NoError(t, err)
			clients, err := provider.GetWebhookClients(ctx, cc.Name)
			require.NoError(t, err)
			injected, err := clients.Authorization.RESTClient().Get().AbsPath("/spoke").DoRaw(ctx)
			require.NoError(t, err)
			require.Equal(t, "Bearer "+expected, string(injected))
			httpClient, err := rest.HTTPClientFor(cfg)
			require.NoError(t, err)
			response, err := httpClient.Get(server.URL + "/spoke")
			require.NoError(t, err)
			defer response.Body.Close()
			require.Equal(t, http.StatusOK, response.StatusCode)
			body, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.Equal(t, "Bearer "+expected, string(body))
			return cfg
		}
		before := checkToken("first")
		require.True(t, provider.IsOIDCSecretTracked(ns, secret.Name))
		require.True(t, provider.IsOIDCSecretTracked(ns, caSecret.Name))
		secret.Data["client-secret"] = []byte("second")
		require.NoError(t, live.Update(ctx, secret))
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		after := checkToken("second")
		require.NotSame(t, before, after)
		_, _, rotatedCA := generateTestCACert(t)
		caSecret.Data["ca.crt"] = rotatedCA
		require.NoError(t, live.Update(ctx, caSecret))
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		rotated, err := provider.GetRESTConfig(ctx, cc.Name)
		require.NoError(t, err)
		require.NotSame(t, after, rotated)
		require.Equal(t, rotatedCA, rotated.CAData)
		httpClient, err := rest.HTTPClientFor(rotated)
		require.NoError(t, err)
		response, err := httpClient.Get(server.URL + "/spoke")
		if response != nil {
			require.NoError(t, response.Body.Close())
		}
		require.ErrorContains(t, err, "certificate signed by unknown authority")
		caSecret.Data["ca.crt"] = ca
		require.NoError(t, live.Update(ctx, caSecret))
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		require.Equal(t, ca, checkToken("second").CAData)
		t.Run("inherited credentials and IdentityProvider versions remain live fenced", func(t *testing.T) {
			idp := &breakglassv1alpha1.IdentityProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "remote-inherited-idp"},
				Spec: breakglassv1alpha1.IdentityProviderSpec{
					OIDC: breakglassv1alpha1.OIDCConfig{
						Authority: server.URL, ClientID: "frontend", ExpectedAudience: "test",
						CertificateAuthority: string(ca),
					},
					Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
						BaseURL: server.URL, Realm: "test", ClientID: "service",
						ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
							Namespace: ns, Name: secret.Name, Key: "client-secret",
						},
					},
				},
			}
			require.NoError(t, live.Create(ctx, idp))
			inherited := &breakglassv1alpha1.ClusterConfig{
				ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "inherited-target"},
				Spec: breakglassv1alpha1.ClusterConfigSpec{
					AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
					OIDCFromIdentityProvider: &breakglassv1alpha1.OIDCFromIdentityProviderConfig{
						Name: idp.Name, Server: server.URL,
						CASecretRef: &breakglassv1alpha1.SecretKeyReference{Namespace: ns, Name: caSecret.Name, Key: "ca.crt"},
					},
				},
			}
			require.NoError(t, live.Create(ctx, inherited))
			// No watchers: inherited input fences must reject even a warm stale cache.
			fenced := NewClientProvider(live, zaptest.NewLogger(t).Sugar()).WithLiveReader(live)
			cfg, snapshot, err := fenced.GetRESTConfigForPrivilegedOperation(ctx, cacheKey(ns, inherited.Name))
			require.NoError(t, err)
			defer fenced.ReleasePrivilegedOperationClusterConfig(snapshot)
			require.True(t, fenced.IsOIDCSecretTracked(ns, secret.Name))
			httpClient, err := rest.HTTPClientFor(cfg)
			require.NoError(t, err)
			response, err := httpClient.Get(server.URL + "/spoke")
			require.NoError(t, err)
			body, err := io.ReadAll(response.Body)
			require.NoError(t, response.Body.Close())
			require.NoError(t, err)
			require.Equal(t, "Bearer second", string(body))
			require.NoError(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, snapshot))
			idp.Spec.DisplayName = "updated"
			require.NoError(t, live.Update(ctx, idp))
			require.ErrorContains(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, snapshot), "identityprovider/"+idp.Name+" changed")
			_, next, err := fenced.GetRESTConfigForPrivilegedOperation(ctx, cacheKey(ns, inherited.Name))
			require.NoError(t, err)
			defer fenced.ReleasePrivilegedOperationClusterConfig(next)
			secret.Data["client-secret"] = []byte("third")
			require.NoError(t, live.Update(ctx, secret))
			require.ErrorContains(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, next), "secret/"+cacheKey(ns, secret.Name)+" changed")
			require.NoError(t, live.Delete(ctx, idp))
			require.ErrorContains(t, fenced.ValidatePrivilegedOperationClusterConfig(ctx, next), "get referenced IdentityProvider")
		})
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		checkToken("third")
		require.NoError(t, live.Delete(ctx, secret))
		waitEvicted(t, cc.Name, cacheKey(ns, cc.Name))
		cfg, err := provider.GetRESTConfig(ctx, cc.Name)
		require.NoError(t, err, "OIDC token errors are deferred to the transport")
		httpClient, err = rest.HTTPClientFor(cfg)
		require.NoError(t, err)
		response, err = httpClient.Get(server.URL + "/spoke")
		if response != nil {
			require.NoError(t, response.Body.Close())
		}
		require.Error(t, err, "deleted OIDC credentials must not authorize a request with the cached token")
	})
}
