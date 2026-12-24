package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/clusterconfiglookup"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	authorizationv1client "k8s.io/client-go/kubernetes/typed/authorization/v1"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/transport"
	"k8s.io/client-go/util/flowcontrol"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

// ClientProvider resolves ClusterConfig objects and caches lightweight metadata.
var ErrClusterConfigNotFound = errors.New("clusterconfig not found")

// ErrWebhookClientBuild distinguishes invalid clients from unavailable REST configs.
var ErrWebhookClientBuild = errors.New("failed to create webhook client")

// Cache TTL defaults (can be overridden via environment variables)
var (
	// RESTConfigCacheTTL is how long cached rest.Config entries remain valid.
	// OIDC configs use WrapTransport for dynamic token refresh, but we still
	// expire the cache to pick up TLS/CA changes.
	// Override with BREAKGLASS_REST_CONFIG_CACHE_TTL (e.g., "10m", "300s")
	RESTConfigCacheTTL = getEnvDuration("BREAKGLASS_REST_CONFIG_CACHE_TTL", 5*time.Minute)

	// KubeconfigCacheTTL is longer since kubeconfigs change less frequently.
	// Override with BREAKGLASS_KUBECONFIG_CACHE_TTL (e.g., "30m", "900s")
	KubeconfigCacheTTL = getEnvDuration("BREAKGLASS_KUBECONFIG_CACHE_TTL", 15*time.Minute)
)

// getEnvDuration reads a duration from an environment variable, falling back to defaultVal.
// If the environment variable is set but contains an invalid duration string,
// a warning is printed to stderr and the default value is used.
func getEnvDuration(key string, defaultVal time.Duration) time.Duration {
	if val := os.Getenv(key); val != "" {
		d, err := time.ParseDuration(val)
		if err == nil {
			return d
		}
		// Log warning about invalid value - using fmt.Fprintf since logger may not
		// be initialized yet during package init
		fmt.Fprintf(os.Stderr, "WARNING: invalid duration for %s=%q, using default %v: %v\n", key, val, defaultVal, err)
	}
	return defaultVal
}

// cachedRESTConfig wraps a rest.Config with expiry time for TTL-based eviction.
type cachedRESTConfig struct {
	config        *rest.Config
	expiresAt     time.Time
	authType      breakglassv1alpha1.ClusterAuthType
	clusterConfig *breakglassv1alpha1.ClusterConfig
}

// WebhookClients share a transport and rate budget, never request identities or decisions.
// Config is an immutable copy for capability discovery with the same budget and invalidation fence.
type WebhookClients struct {
	Config        *rest.Config
	Authorization *authorizationv1client.AuthorizationV1Client
	Core          typedcorev1.CoreV1Interface
	provider      *ClientProvider
	source        *cachedRESTConfig
	name          string
	publication   sync.RWMutex
	superseded    atomic.Bool
}

func (c *WebhookClients) invalidate() {
	if c != nil {
		c.publication.Lock()
		c.superseded.Store(true)
		c.publication.Unlock()
	}
}

// DoWebhookRequest retries a superseded read or authorization probe once.
// Reacquire by the original alias, never switching to a different target.
func DoWebhookRequest[T any](ctx context.Context, name string, clients *WebhookClients, request func(*WebhookClients) (T, error)) (T, error) {
	result, err := request(clients)
	if !errors.Is(err, remoteclient.ErrSuperseded) || ctx.Err() != nil || clients == nil || clients.provider == nil {
		return result, err
	}
	fresh, err := clients.provider.GetWebhookClients(ctx, name)
	if err != nil {
		return result, err
	}
	// A Secret can change the endpoint or its trust anchors without a ClusterConfig update.
	if clients.Config.Host != fresh.Config.Host || clients.Config.ServerName != fresh.Config.ServerName ||
		clients.Config.Insecure != fresh.Config.Insecure || clients.Config.CAFile != fresh.Config.CAFile ||
		!bytes.Equal(clients.Config.CAData, fresh.Config.CAData) ||
		!sameClientInputs(clients.source.clusterConfig, fresh.source.clusterConfig) {
		return result, remoteclient.ErrSuperseded
	}
	return request(fresh)
}

// WhileCurrent checks the client generation and optionally publishes derived
// state before invalidation can race it. publish must not block or re-enter the provider.
func (c *WebhookClients) WhileCurrent(name string, expected *breakglassv1alpha1.ClusterConfig, publish func()) error {
	if c.provider != nil {
		// Only publication needs exclusion with invalidation. Never wait for
		// another spoke's OIDC preflight to dispatch an already acquired client.
		if publish != nil {
			c.publication.RLock()
			defer c.publication.RUnlock()
		}
		if c.name != name || c.superseded.Load() || !time.Now().Before(c.source.expiresAt) {
			return remoteclient.ErrSuperseded
		}
		if cc := c.source.clusterConfig; expected != nil && (expected.UID != cc.UID || expected.Generation != cc.Generation) {
			return remoteclient.ErrSuperseded
		}
	}
	if publish != nil {
		publish()
	}
	return nil
}

type cachedClientset struct {
	clientset *kubernetes.Clientset
	transport *webhookTransport
	qualified *WebhookClients
	bare      *WebhookClients
	source    *cachedRESTConfig
}

func (c *cachedClientset) webhookFor(name string) *WebhookClients {
	if strings.Contains(name, "/") {
		return c.qualified
	}
	return c.bare
}

func (c *cachedClientset) usable(webhook bool, name string) bool {
	return c != nil && time.Now().Before(c.source.expiresAt) &&
		((webhook && c.webhookFor(name) != nil) || (!webhook && c.clientset != nil))
}

func (p *ClientProvider) dropClientsetLocked(key string) {
	if old := p.clientsets[key]; old != nil {
		old.bare.invalidate()
		old.qualified.invalidate()
		delete(p.clientsets, key)
	}
}

type cachedClusterName struct {
	key    string // canonical namespace/name; empty when multiple namespaces are cached
	unique bool   // only a cross-namespace lookup can prove uniqueness
}

type kubeconfigRead struct {
	secret types.NamespacedName
	done   chan struct{}
	err    error
}

type ClientProvider struct {
	k8s           ctrlclient.Client
	liveReader    ctrlclient.Reader
	log           *zap.SugaredLogger
	mu            sync.RWMutex
	data          map[string]*breakglassv1alpha1.ClusterConfig
	byName        map[string]cachedClusterName
	rest          map[string]*cachedRESTConfig
	remoteClients *remoteclient.Registry
	// The registry owns dependency invalidation. Count pending reads and canonical
	// cache entries here so unrelated Secret events never scan the registry.
	kubeconfigRefs  map[types.NamespacedName]int
	kubeconfigReads map[string]*kubeconfigRead
	// clusterToOIDCSecrets tracks which OIDC-related secrets each ClusterConfig uses
	// (refresh token, client secret, subject token, CA). Maps cluster key to set of secret keys.
	clusterToOIDCSecrets map[string]map[string]struct{}
	// oidcSecretToClusters reverse index: maps OIDC secret key to set of cluster keys
	oidcSecretToClusters map[string]map[string]struct{}
	// oidcProvider handles OIDC token acquisition for clusters using OIDC auth
	oidcProvider *OIDCTokenProvider
	// circuitBreakers manages per-cluster circuit breakers for spoke cluster resilience.
	// When a spoke becomes unreachable, the circuit opens and requests are rejected immediately
	// instead of blocking on TCP timeout.
	circuitBreakers *CircuitBreakerRegistry
	// One entry per canonical cluster, evicted with its REST config.
	clientsets map[string]*cachedClientset
	// privilegedInputVersions records the resource versions of every hub-side
	// object used to build a privileged target client. The target mutation fence
	// compares these inputs as well as the ClusterConfig itself.
	privilegedInputVersions map[*breakglassv1alpha1.ClusterConfig]map[string]string
	// cleanupOperations marks snapshots taken by GetRESTConfigForCleanupOperation;
	// their fences accept a ClusterConfig whose deletion has started.
	cleanupOperations map[*breakglassv1alpha1.ClusterConfig]bool
}

// WithLiveReader configures an uncached reader for final authorization fences.
// The normal client remains cache-backed for hot-path lookups.
func (p *ClientProvider) WithLiveReader(reader ctrlclient.Reader) *ClientProvider {
	if reader != nil {
		p.liveReader = reader
	}
	return p
}

func NewClientProvider(c ctrlclient.Client, log *zap.SugaredLogger) *ClientProvider {
	return NewClientProviderWithCircuitBreaker(c, log, DefaultClusterCircuitBreakerConfig())
}

// NewClientProviderWithCircuitBreaker creates a ClientProvider with explicit circuit breaker configuration.
func NewClientProviderWithCircuitBreaker(c ctrlclient.Client, log *zap.SugaredLogger, cbCfg ClusterCircuitBreakerConfig) *ClientProvider {
	p := &ClientProvider{
		k8s:                     c,
		log:                     log,
		data:                    map[string]*breakglassv1alpha1.ClusterConfig{},
		byName:                  map[string]cachedClusterName{},
		rest:                    map[string]*cachedRESTConfig{},
		kubeconfigRefs:          map[types.NamespacedName]int{},
		kubeconfigReads:         map[string]*kubeconfigRead{},
		clusterToOIDCSecrets:    map[string]map[string]struct{}{},
		oidcSecretToClusters:    map[string]map[string]struct{}{},
		oidcProvider:            NewOIDCTokenProvider(c, log),
		circuitBreakers:         NewCircuitBreakerRegistry(cbCfg, log),
		clientsets:              map[string]*cachedClientset{},
		privilegedInputVersions: map[*breakglassv1alpha1.ClusterConfig]map[string]string{},
		cleanupOperations:       map[*breakglassv1alpha1.ClusterConfig]bool{},
	}
	var err error
	p.remoteClients, err = remoteclient.New(remoteclient.Options{
		Factory: p.newKubeconfigClient,
		// Every registry mutation is made while holding p.mu; callbacks must not re-lock it.
		OnInvalidate: p.clearClusterLocked,
	})
	if err != nil {
		panic(fmt.Errorf("initialize remote client registry: %w", err))
	}
	return p
}

// cacheKey generates a namespaced cache key for ClusterConfig or Secret lookups.
// Both namespace and name are required to avoid cache collisions between resources
// with the same name in different namespaces.
func cacheKey(namespace, name string) string {
	return fmt.Sprintf("%s/%s", namespace, name)
}

func splitNamespacedName(value string) (string, string, bool) {
	if strings.Contains(value, "/") {
		parts := strings.SplitN(value, "/", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return parts[0], parts[1], true
		}
	}
	return "", "", false
}

// GetAcrossAllNamespaces returns a ClusterConfig by name, searching across all namespaces.
// This method first checks the cache for an exact name match, then queries the
// metadata.name index. For better performance when the namespace is known,
// callers should use GetInNamespace instead.
//
// Ambiguity fails closed. If two namespaces hold a ClusterConfig with the same
// metadata.name, this returns an error rather than an arbitrary one of them. Go map
// iteration order is randomised, so returning "the first match" would resolve the same
// cluster name to different spoke clusters across calls — and this function is reached
// from the authorization webhook. `ClusterConfig.ValidateCreate` enforces
// `ensureClusterWideUniqueName`, so duplicates should not exist; this is defence in depth
// for the case where they do (pre-existing objects, webhook bypass, direct etcd writes).
// Semantics match the unexported getAcrossAllNamespacesLocked twin.
func (p *ClientProvider) GetAcrossAllNamespaces(ctx context.Context, name string) (*breakglassv1alpha1.ClusterConfig, error) {
	p.mu.RLock()
	cached, err := p.cachedByNameLocked(name)
	p.mu.RUnlock()
	if cached != nil || err != nil {
		metrics.ClusterCacheHits.WithLabelValues(name).Inc()
		return cached, err
	}
	metrics.ClusterCacheMisses.WithLabelValues(name).Inc()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.getAcrossAllNamespacesLocked(ctx, name)
}

func (p *ClientProvider) cachedByNameLocked(name string) (*breakglassv1alpha1.ClusterConfig, error) {
	entry, ok := p.byName[name]
	if ok && entry.key == "" {
		metrics.ClusterCacheAmbiguous.WithLabelValues(name, "cache").Inc()
		return nil, fmt.Errorf("multiple ClusterConfigs found for name %q in cache", name)
	}
	if entry.unique {
		return p.data[entry.key], nil
	}
	return nil, nil
}

func (p *ClientProvider) lookupByName(ctx context.Context, name string) (*breakglassv1alpha1.ClusterConfig, error) {
	list := breakglassv1alpha1.ClusterConfigList{}
	err := p.k8s.List(ctx, &list, ctrlclient.MatchingFields{"metadata.name": name})
	if clusterconfiglookup.IsNameIndexError(err) {
		err = p.k8s.List(ctx, &list)
	}
	if err != nil {
		return nil, fmt.Errorf("list clusterconfigs: %w", err)
	}
	var found *breakglassv1alpha1.ClusterConfig
	for _, item := range list.Items {
		if item.Name == name {
			if found != nil {
				// The miss was already counted above; record the ambiguity so the
				// fail-closed path is visible in monitoring rather than only in logs.
				metrics.ClusterCacheAmbiguous.WithLabelValues(name, "list").Inc()
				return nil, fmt.Errorf("multiple ClusterConfigs found for name %q across namespaces", name)
			}
			// Do not retain the full backing array on an unindexed fallback.
			cp := item
			found = &cp
		}
	}
	if found != nil {
		return found, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrClusterConfigNotFound, name)
}

// GetInNamespaceLive reads ClusterConfig directly from the backing client,
// bypassing the provider cache. Authorization callers use this as a final
// fence so a deleted or replaced ClusterConfig cannot leave a cached spoke
// configuration authorizing a session.
func (p *ClientProvider) GetInNamespaceLive(ctx context.Context, namespace, name string) (*breakglassv1alpha1.ClusterConfig, error) {
	return p.getInNamespaceLive(ctx, namespace, name, false)
}

func (p *ClientProvider) getInNamespaceLive(ctx context.Context, namespace, name string, allowDeleting bool) (*breakglassv1alpha1.ClusterConfig, error) {
	if p == nil || (p.k8s == nil && p.liveReader == nil) {
		return nil, fmt.Errorf("cluster config live reader is not configured")
	}
	reader := p.liveReader
	if reader == nil {
		reader = p.k8s
	}
	var found breakglassv1alpha1.ClusterConfig
	if err := reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &found); err != nil {
		return nil, fmt.Errorf("get live clusterconfig %s/%s: %w", namespace, name, err)
	}
	if !allowDeleting && !found.DeletionTimestamp.IsZero() {
		return nil, fmt.Errorf("ClusterConfig %s/%s is being deleted", namespace, name)
	}
	return &found, nil
}

// livePrivilegedOperationClusterConfig re-reads a ClusterConfig through the
// uncached reader and verifies the exact object used to create a target client.
// It returns the live object so client resolution can retain the exact UID and
// spec that were current after the client-producing configuration was checked.
func (p *ClientProvider) livePrivilegedOperationClusterConfig(ctx context.Context, configured *breakglassv1alpha1.ClusterConfig, allowDeleting bool) (*breakglassv1alpha1.ClusterConfig, error) {
	if configured == nil || configured.Namespace == "" || configured.Name == "" || configured.UID == "" {
		return nil, fmt.Errorf("privileged operation cluster config identity is incomplete")
	}
	live, err := p.getInNamespaceLive(ctx, configured.Namespace, configured.Name, allowDeleting)
	if err != nil {
		return nil, err
	}
	if live.UID != configured.UID {
		return nil, fmt.Errorf("ClusterConfig %s/%s was replaced", configured.Namespace, configured.Name)
	}
	if !apiequality.Semantic.DeepEqual(live.Spec, configured.Spec) {
		return nil, fmt.Errorf("ClusterConfig %s/%s spec changed", configured.Namespace, configured.Name)
	}
	return live.DeepCopy(), nil
}

// ValidatePrivilegedOperationClusterConfig checks that the captured live
// ClusterConfig still has the same UID and spec at a target write boundary.
//
// ResourceVersion is intentionally not compared here: ClusterConfig status
// validation is periodic and may update status while a privileged operation is
// deploying. UID/spec plus the separately captured credential/trust input
// versions are the security boundary; status-only writes do not change the
// target client or its authorization inputs.
func (p *ClientProvider) ValidatePrivilegedOperationClusterConfig(ctx context.Context, configured *breakglassv1alpha1.ClusterConfig) error {
	p.mu.RLock()
	expected := p.privilegedInputVersions[configured]
	cleanup := p.cleanupOperations[configured]
	p.mu.RUnlock()
	if _, err := p.livePrivilegedOperationClusterConfig(ctx, configured, cleanup); err != nil {
		return err
	}
	if err := p.validatePrivilegedInputVersions(ctx, configured, expected); err != nil {
		return err
	}
	return nil
}

// ReleasePrivilegedOperationClusterConfig releases the immutable input
// snapshot after the caller has completed all writes for one operation.
func (p *ClientProvider) ReleasePrivilegedOperationClusterConfig(configured *breakglassv1alpha1.ClusterConfig) {
	if p == nil || configured == nil {
		return
	}
	p.mu.Lock()
	delete(p.privilegedInputVersions, configured)
	delete(p.cleanupOperations, configured)
	p.mu.Unlock()
}

// capturePrivilegedInputVersions snapshots the hub resources which contribute
// credentials or trust material to a privileged client. ResourceVersion is
// deliberately used rather than object equality so Secret data and inherited
// IdentityProvider changes cannot be hidden by an unchanged ClusterConfig. A
// refresh-token Secret with a rotated key is the exception: this controller
// writes that key on every one-use rotation, so its version covers the UID and
// every other data key instead (see refreshTokenSecretVersion).
func (p *ClientProvider) capturePrivilegedInputVersions(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig) (map[string]string, error) {
	return p.capturePrivilegedInputVersionsWithReader(ctx, cc, p.liveReaderOrClient())
}

func (p *ClientProvider) capturePrivilegedInputVersionsWithReader(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, reader ctrlclient.Reader) (map[string]string, error) {
	refs := make(map[string]ctrlclient.ObjectKey)
	rotatedKeys := make(map[string]string)
	addSecret := func(ref *breakglassv1alpha1.SecretKeyReference, rotatedKey string) {
		if ref != nil && ref.Name != "" {
			identity := "secret/" + cacheKey(ref.Namespace, ref.Name)
			refs[identity] = ctrlclient.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}
			if rotatedKey != "" {
				rotatedKeys[identity] = rotatedKey
			}
		}
	}
	if cc.Spec.KubeconfigSecretRef != nil {
		addSecret(cc.Spec.KubeconfigSecretRef, "")
	}
	if oidc := cc.Spec.OIDCAuth; oidc != nil {
		addSecret(oidc.ClientSecretRef, "")
		addSecret(oidc.RefreshTokenSecretRef, oidc.RotatedRefreshTokenKey)
		addSecret(oidc.CASecretRef, "")
		if oidc.TokenExchange != nil {
			addSecret(oidc.TokenExchange.SubjectTokenSecretRef, "")
			addSecret(oidc.TokenExchange.ActorTokenSecretRef, "")
		}
	}
	if ref := cc.Spec.OIDCFromIdentityProvider; ref != nil {
		idp := &breakglassv1alpha1.IdentityProvider{}
		if err := reader.Get(ctx, ctrlclient.ObjectKey{Name: ref.Name}, idp); err != nil {
			return nil, fmt.Errorf("get referenced IdentityProvider %s: %w", ref.Name, err)
		}
		refs["identityprovider/"+ref.Name] = ctrlclient.ObjectKey{Name: ref.Name}
		addSecret(ref.ClientSecretRef, "")
		addSecret(ref.RefreshTokenSecretRef, ref.RotatedRefreshTokenKey)
		addSecret(ref.CASecretRef, "")
		if ref.TokenExchange != nil {
			addSecret(ref.TokenExchange.SubjectTokenSecretRef, "")
			addSecret(ref.TokenExchange.ActorTokenSecretRef, "")
		}
		if idp.Spec.Keycloak != nil {
			addSecret(&idp.Spec.Keycloak.ClientSecretRef, "")
		}
	}
	versions := make(map[string]string, len(refs))
	for identity, key := range refs {
		var object ctrlclient.Object
		if strings.HasPrefix(identity, "secret/") {
			object = &corev1.Secret{}
		} else {
			object = &breakglassv1alpha1.IdentityProvider{}
		}
		if err := reader.Get(ctx, key, object); err != nil {
			return nil, fmt.Errorf("read privileged input %s: %w", identity, err)
		}
		if rotatedKey, isRotated := rotatedKeys[identity]; isRotated {
			versions[identity] = refreshTokenSecretVersion(object.(*corev1.Secret), rotatedKey)
			continue
		}
		versions[identity] = object.GetResourceVersion()
	}
	return versions, nil
}

// refreshTokenSecretVersion identifies a refresh-token Secret without the
// rotated key this controller fills with replacement one-use tokens. Writing
// that key is a token rotation, not a credential or trust change, so it must
// not fence a privileged operation or retire a terminal-recording generation.
// The UID and every other data key still identify the Secret: a replacement, a
// changed seed token, client secret or CA all yield a new version.
func refreshTokenSecretVersion(secret *corev1.Secret, rotatedKey string) string {
	keys := make([]string, 0, len(secret.Data))
	for key := range secret.Data {
		if key != rotatedKey {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	digest := sha256.New()
	_, _ = fmt.Fprintf(digest, "uid=%s\n", secret.UID)
	for _, key := range keys {
		_, _ = fmt.Fprintf(digest, "%s=%x\n", key, sha256.Sum256(secret.Data[key]))
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil))
}

// PrivilegedCredentialIdentity identifies, without revealing, every hub input
// that contributes credentials or trust to cc's privileged client: kubeconfig,
// OIDC client, refresh-token, CA and token-exchange Secrets, and for
// oidcFromIdentityProvider the IdentityProvider and its Keycloak Secret
// (including the refresh-token fallback). It returns the UID of the primary
// credential Secret and a digest over the live resourceVersions of all inputs,
// so a change to any of them yields a new identity. The rotated key this
// controller writes with a replacement one-use refresh token is excluded:
// rotating that token is not a credential or trust change. ClusterConfigs
// without a credential Secret return an error so callers that bind readiness
// to a credential identity fail closed.
func (p *ClientProvider) PrivilegedCredentialIdentity(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig) (types.UID, string, error) {
	if cc == nil {
		return "", "", fmt.Errorf("cluster config is required")
	}
	reader := p.liveReaderOrClient()
	versions, err := p.capturePrivilegedInputVersionsWithReader(ctx, cc, reader)
	if err != nil {
		return "", "", fmt.Errorf("read cluster credential inputs: %w", err)
	}
	var primary *breakglassv1alpha1.SecretKeyReference
	candidates := []*breakglassv1alpha1.SecretKeyReference{cc.Spec.KubeconfigSecretRef}
	if oidc := cc.Spec.OIDCAuth; oidc != nil {
		candidates = append(candidates, oidc.ClientSecretRef, oidc.RefreshTokenSecretRef)
	}
	if ref := cc.Spec.OIDCFromIdentityProvider; ref != nil {
		candidates = append(candidates, ref.ClientSecretRef, ref.RefreshTokenSecretRef)
		idp := &breakglassv1alpha1.IdentityProvider{}
		if err := reader.Get(ctx, ctrlclient.ObjectKey{Name: ref.Name}, idp); err != nil {
			return "", "", fmt.Errorf("get referenced IdentityProvider %s: %w", ref.Name, err)
		}
		if idp.Spec.Keycloak != nil {
			candidates = append(candidates, &idp.Spec.Keycloak.ClientSecretRef)
		}
	}
	for _, ref := range candidates {
		if ref != nil && ref.Name != "" {
			primary = ref
			break
		}
	}
	if primary == nil {
		return "", "", fmt.Errorf("cluster config %s has no credential secret", cc.Name)
	}
	secret := &corev1.Secret{}
	if err := reader.Get(ctx, ctrlclient.ObjectKey{Namespace: primary.Namespace, Name: primary.Name}, secret); err != nil {
		return "", "", fmt.Errorf("read cluster credential secret: %w", err)
	}
	if secret.UID == "" || !secret.DeletionTimestamp.IsZero() {
		return "", "", fmt.Errorf("cluster credential secret identity is incomplete")
	}
	keys := make([]string, 0, len(versions))
	for key := range versions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	digest := sha256.New()
	for _, key := range keys {
		if versions[key] == "" {
			return "", "", fmt.Errorf("cluster credential input %s has no resourceVersion", key)
		}
		_, _ = fmt.Fprintf(digest, "%s=%s\n", key, versions[key])
	}
	return secret.UID, "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

func (p *ClientProvider) liveReaderOrClient() ctrlclient.Reader {
	if p.liveReader != nil {
		return p.liveReader
	}
	return p.k8s
}

// ErrPrivilegedInputChanged reports that a credential or trust input of a
// privileged client (Secret, IdentityProvider) changed since its snapshot, for
// example a credential rotation.
var ErrPrivilegedInputChanged = errors.New("privileged input changed")

// privilegedInputChangedError names the changed input and matches
// ErrPrivilegedInputChanged.
type privilegedInputChangedError string

func (e privilegedInputChangedError) Error() string {
	return "privileged input " + string(e) + " changed"
}

func (privilegedInputChangedError) Is(target error) bool { return target == ErrPrivilegedInputChanged }

func (p *ClientProvider) validatePrivilegedInputVersions(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, expected map[string]string) error {
	if len(expected) == 0 {
		return nil
	}
	actual, err := p.capturePrivilegedInputVersions(ctx, cc)
	if err != nil {
		return err
	}
	for identity, version := range expected {
		if actual[identity] != version {
			return privilegedInputChangedError(identity)
		}
	}
	return nil
}

// GetInNamespace fetches a ClusterConfig by metadata.name within the provided namespace.
// This avoids any implicit namespace assumptions; callers that know the namespace
// should use this method. It caches the result keyed by the logical cluster name.
func (p *ClientProvider) GetInNamespace(ctx context.Context, namespace, name string) (*breakglassv1alpha1.ClusterConfig, error) {
	key := cacheKey(namespace, name)
	p.mu.RLock()
	cfg, ok := p.data[key]
	p.mu.RUnlock()
	if ok {
		metrics.ClusterCacheHits.WithLabelValues(name).Inc()
		return cfg, nil
	}
	metrics.ClusterCacheMisses.WithLabelValues(name).Inc()

	p.mu.Lock()
	defer p.mu.Unlock()
	return p.getInNamespaceLocked(ctx, namespace, name)
}

func sameClientInputs(old, current *breakglassv1alpha1.ClusterConfig) bool {
	return old.UID == current.UID && old.Generation == current.Generation &&
		old.DeletionTimestamp.IsZero() && current.DeletionTimestamp.IsZero() &&
		apiequality.Semantic.DeepEqual(old.Spec, current.Spec)
}

// getAcrossAllNamespacesLocked is the lock-held variant of GetAcrossAllNamespaces.
// Caller MUST hold p.mu as a write lock (Lock, not RLock) before calling this method,
// as this function may modify p.data when caching results.
func (p *ClientProvider) getAcrossAllNamespacesLocked(ctx context.Context, name string) (*breakglassv1alpha1.ClusterConfig, error) {
	if cached, err := p.cachedByNameLocked(name); cached != nil || err != nil {
		return cached, err
	}
	found, err := p.lookupByName(ctx, name)
	if err != nil {
		return nil, err
	}
	key := cacheKey(found.Namespace, found.Name)
	if old := p.data[key]; old != nil && !sameClientInputs(old, found) {
		// The index can observe a replacement before our informer handler does.
		p.evictClusterLocked(key)
	}
	p.data[key] = found
	p.byName[name] = cachedClusterName{key: key, unique: true}
	return found, nil
}

// getInNamespaceLocked is the lock-held variant of GetInNamespace.
// Caller MUST hold p.mu as a write lock (Lock, not RLock) before calling this method,
// as this function may modify p.data when caching results.
func (p *ClientProvider) getInNamespaceLocked(ctx context.Context, namespace, name string) (*breakglassv1alpha1.ClusterConfig, error) {
	key := cacheKey(namespace, name)
	if cfg, ok := p.data[key]; ok {
		return cfg, nil
	}

	got := breakglassv1alpha1.ClusterConfig{}
	if err := p.k8s.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &got); err != nil {
		return nil, fmt.Errorf("get clusterconfig %s/%s: %w", namespace, name, err)
	}
	p.data[key] = &got
	entry, ok := p.byName[name]
	if !ok {
		p.byName[name] = cachedClusterName{key: key}
	} else if entry.key != "" && entry.key != key {
		p.forgetBareNameLocked(name)
		p.byName[name] = cachedClusterName{}
	}
	return &got, nil
}

// GetRESTConfig returns a rest.Config for the cluster, supporting both kubeconfig and OIDC authentication.
// The auth method is determined by the ClusterConfig's authType field.
// For OIDC clusters, the config uses WrapTransport for dynamic token injection, allowing caching
// while still refreshing tokens as needed. TTL-based expiry ensures TLS/CA changes are picked up.
//
// If a circuit breaker is enabled and open for this cluster, ErrCircuitOpen is returned immediately
// without attempting any network call. When the breaker is in half-open state, a single probe
// request is allowed through to test cluster reachability; all other callers still receive
// ErrCircuitOpen until the probe succeeds.
//
// OWNERSHIP CONTRACT — the returned *rest.Config is the SHARED cached pointer.
// Callers MUST treat it as read-only. Any caller that needs to change a field
// (Impersonate, QPS/Burst, Timeout, WrapTransport, TLS settings, …) MUST take a
// copy first:
//
//	cfg := rest.CopyConfig(shared)
//	cfg.Impersonate = rest.ImpersonationConfig{...}
//
// Mutating the returned value in place poisons the cache entry for that spoke:
// every subsequent consumer — the authorization webhook's SAR checks, session
// cleanup, workload deployment, and any Clientset built from it — silently
// inherits the mutation until the TTL expires, and concurrent reconciles race on
// the same struct.
//
// The shared pointer is deliberately NOT copied here: the pointer-identity
// caching contract is depended on by GetClientset (which reuses the config to
// avoid duplicate clientsets) and by the TTL/invalidation tests, and copying on
// every call would allocate on a hot webhook path where the overwhelming
// majority of callers are read-only. The three call sites that do mutate all
// copy explicitly.
func (p *ClientProvider) GetRESTConfig(ctx context.Context, name string) (*rest.Config, error) {
	cfg, _, err := p.getRESTConfig(ctx, name)
	return cfg, err
}

// GetRESTConfigForPrivilegedOperation returns a target REST config together
// with the exact live ClusterConfig that produced it. It rejects a stale cached
// config before the caller can use the target client.
func (p *ClientProvider) GetRESTConfigForPrivilegedOperation(ctx context.Context, name string) (*rest.Config, *breakglassv1alpha1.ClusterConfig, error) {
	return p.getRESTConfigForOperation(ctx, name, false)
}

// GetRESTConfigForCleanupOperation is GetRESTConfigForPrivilegedOperation for
// removing state an earlier privileged operation created. It also accepts a
// ClusterConfig whose deletion has started, because that deletion waits for
// the cleanup; the UID, spec and credential-input fences are unchanged, and
// ValidatePrivilegedOperationClusterConfig applies the same rule to the
// returned snapshot. Never use it to create or widen target state.
func (p *ClientProvider) GetRESTConfigForCleanupOperation(ctx context.Context, name string) (*rest.Config, *breakglassv1alpha1.ClusterConfig, error) {
	return p.getRESTConfigForOperation(ctx, name, true)
}

// A forced rebuild is not a rotation. Let an overlapping caller finish its
// read before evicting, while informer invalidations still fence it immediately.
//
// An OIDC token generation survives only if it was built from the same inputs.
// Nothing watches IdentityProviders here, and Secret events can lag. Without
// known inputs a new generation starts.
func (p *ClientProvider) evictForOperation(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, inputs map[string]string) error {
	key := cacheKey(cc.Namespace, cc.Name)
	oidc := usesOIDC(cc) && p.oidcProvider != nil
	if inputs != nil {
		inputs = maps.Clone(inputs)
		inputs["clusterconfig"] = fmt.Sprintf("%s/%d", cc.UID, cc.Generation)
	}
	for {
		p.mu.Lock()
		read := p.kubeconfigReads[key]
		if read == nil {
			if oidc && (inputs == nil || !p.oidcProvider.builtFrom(key, inputs)) {
				p.evictClusterLocked(key)
				if inputs != nil {
					p.oidcProvider.startGeneration(key, inputs)
				}
			} else {
				p.rebuildClusterLocked(key)
			}
			p.mu.Unlock()
			metrics.ClusterCacheInvalidations.WithLabelValues("cluster_update").Inc()
			return nil
		}
		p.mu.Unlock()
		select {
		case <-read.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// rebuildClusterLocked drops the cached REST config and derived clients so the
// next build re-reads the live ClusterConfig and its credential inputs.
//
// A forced rebuild of the same cluster is not a credential rotation. The OIDC
// token generation, its Secret tracking and the cluster's circuit-breaker
// budget survive, so clients already acquired for DebugSession deployments and
// terminal recordings keep working. Only evictClusterLocked, for changed
// credential inputs, retires the credential generation. Caller MUST hold p.mu
// as a write lock.
func (p *ClientProvider) rebuildClusterLocked(clusterKey string) {
	entry := p.rest[clusterKey]
	p.releaseCachedKubeconfigLocked(clusterKey)
	p.dropClientsetLocked(clusterKey)
	delete(p.rest, clusterKey)
	_, name, ok := splitNamespacedName(clusterKey)
	if !ok {
		return
	}
	// A unique bare name aliases the same cached entries.
	if entry != nil && p.rest[name] == entry {
		delete(p.rest, name)
	}
	if cached := p.clientsets[name]; cached != nil && cached.source == entry {
		p.dropClientsetLocked(name)
	}
}

func usesOIDC(cc *breakglassv1alpha1.ClusterConfig) bool {
	return cc.Spec.OIDCAuth != nil || cc.Spec.OIDCFromIdentityProvider != nil
}

func (p *ClientProvider) getRESTConfigForOperation(ctx context.Context, name string, cleanup bool) (*rest.Config, *breakglassv1alpha1.ClusterConfig, error) {
	// Resolve through the hub client without trusting a provider alias.
	var configured *breakglassv1alpha1.ClusterConfig
	if namespace, cluster, ok := splitNamespacedName(name); ok {
		configured = &breakglassv1alpha1.ClusterConfig{}
		if err := p.k8s.Get(ctx, types.NamespacedName{Namespace: namespace, Name: cluster}, configured); err != nil {
			return nil, nil, fmt.Errorf("get clusterconfig %s: %w", name, err)
		}
	} else {
		var err error
		configured, err = p.lookupByName(ctx, name)
		if err != nil {
			return nil, nil, err
		}
	}
	var inputs map[string]string
	if usesOIDC(configured) {
		var err error
		// Preflight can create a missing CA pin, and reports other missing inputs.
		if inputs, err = p.capturePrivilegedInputVersionsWithReader(ctx, configured, p.k8s); err != nil {
			p.log.Debugw("Starting a new OIDC generation without known inputs", "cluster", name, "error", err)
		}
	}
	if err := p.evictForOperation(ctx, configured, inputs); err != nil {
		return nil, nil, err
	}
	// OIDC preflight can persist CA pins or rotated tokens before the snapshot.
	// Kubeconfig resolution needs no throwaway client or extra Secret GET.
	if usesOIDC(configured) {
		if _, err := p.GetRESTConfig(ctx, name); err != nil {
			return nil, nil, err
		}
	}
	live, err := p.livePrivilegedOperationClusterConfig(ctx, configured, cleanup)
	if err != nil {
		return nil, nil, fmt.Errorf("validate privileged operation cluster config: %w", err)
	}
	cachedInputs, err := p.capturePrivilegedInputVersionsWithReader(ctx, live, p.k8s)
	if err != nil {
		return nil, nil, fmt.Errorf("capture cached privileged client inputs: %w", err)
	}
	before, err := p.capturePrivilegedInputVersions(ctx, live)
	if err != nil {
		return nil, nil, fmt.Errorf("capture privileged client inputs: %w", err)
	}
	if !reflect.DeepEqual(cachedInputs, before) {
		return nil, nil, fmt.Errorf("cached privileged client inputs are stale")
	}
	// Force construction after the first live snapshot, even on a concurrent cache fill.
	if err := p.evictForOperation(ctx, live, before); err != nil {
		return nil, nil, err
	}
	cfg, rebuilt, err := p.getRESTConfig(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	liveAfter, err := p.livePrivilegedOperationClusterConfig(ctx, rebuilt, cleanup)
	if err != nil {
		return nil, nil, fmt.Errorf("validate rebuilt privileged operation cluster config: %w", err)
	}
	after, err := p.capturePrivilegedInputVersions(ctx, liveAfter)
	if err != nil {
		return nil, nil, fmt.Errorf("capture rebuilt privileged client inputs: %w", err)
	}
	if liveAfter.UID != live.UID || !apiequality.Semantic.DeepEqual(liveAfter.Spec, live.Spec) || !reflect.DeepEqual(before, after) {
		return nil, nil, fmt.Errorf("privileged client inputs changed while building target config")
	}
	live = liveAfter
	p.mu.Lock()
	p.privilegedInputVersions[live] = after
	if cleanup {
		p.cleanupOperations[live] = true
	}
	p.mu.Unlock()
	return cfg, live, nil
}

// GetClientForPrivilegedOperation creates a controller-runtime client from
// the same live, input-fenced configuration used by privileged writers.
func (p *ClientProvider) GetClientForPrivilegedOperation(ctx context.Context, name string) (ctrlclient.Client, *breakglassv1alpha1.ClusterConfig, error) {
	restConfig, configured, err := p.GetRESTConfigForPrivilegedOperation(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	p.mu.RLock()
	key := ctrlclient.ObjectKeyFromObject(configured)
	remote, found := p.remoteClients.Get(key)
	if found && remote.(*kubeconfigClientBuild).config == restConfig {
		p.mu.RUnlock()
		return remote, configured, nil
	}
	p.mu.RUnlock()
	client, err := ctrlclient.New(restConfig, ctrlclient.Options{})
	if err != nil {
		p.ReleasePrivilegedOperationClusterConfig(configured)
		return nil, nil, fmt.Errorf("create privileged target client: %w", err)
	}
	return client, configured, nil
}

// The transport owns the probe lifecycle; this check must not consume a slot.
func (p *ClientProvider) checkCircuit(key string) error {
	if p.circuitBreakers == nil || !p.circuitBreakers.IsEnabled() {
		return nil
	}
	cb := p.circuitBreakers.Get(key)
	if !cb.IsDefinitelyOpen() {
		return nil
	}
	cb.totalRejections.Add(1)
	metrics.ClusterCircuitBreakerRejections.WithLabelValues(cb.name).Inc()
	return fmt.Errorf("%w: cluster %s temporarily unavailable", ErrCircuitOpen, key)
}

// Both results are immutable cache entries. Privileged callers return a separate live snapshot.
func (p *ClientProvider) getRESTConfig(ctx context.Context, name string) (*rest.Config, *breakglassv1alpha1.ClusterConfig, error) {
	namespace, clusterName, explicit := splitNamespacedName(name)
	if explicit {
		if err := p.checkCircuit(name); err != nil {
			return nil, nil, err
		}
	}
	p.mu.RLock()
	key := p.canonicalKeyLocked(name)
	cached := p.rest[name]
	p.mu.RUnlock()
	if cached != nil && time.Now().Before(cached.expiresAt) {
		if !explicit {
			if err := p.checkCircuit(key); err != nil {
				return nil, nil, err
			}
		}
		metrics.ClusterCacheHits.WithLabelValues(name).Inc()
		return cached.config, cached.clusterConfig, nil
	}
	metrics.ClusterCacheMisses.WithLabelValues(name).Inc()
	p.mu.Lock()
	defer p.mu.Unlock()

	var cc *breakglassv1alpha1.ClusterConfig
	var err error
	var finalCacheKey string
	for {
		if explicit {
			cc, err = p.getInNamespaceLocked(ctx, namespace, clusterName)
		} else {
			cc, err = p.getAcrossAllNamespacesLocked(ctx, name)
		}
		if err != nil {
			metrics.ClusterRESTConfigErrors.WithLabelValues(name, "clusterconfig_not_found").Inc()
			return nil, nil, err
		}
		finalCacheKey = cacheKey(cc.Namespace, cc.Name)
		if err := p.checkCircuit(finalCacheKey); err != nil {
			return nil, nil, err
		}
		// An explicit lookup may have warmed this config before uniqueness was known.
		if entry := p.rest[finalCacheKey]; entry != nil && time.Now().Before(entry.expiresAt) {
			p.rest[name] = entry
			return entry.config, entry.clusterConfig, nil
		}
		read := p.kubeconfigReads[finalCacheKey]
		if read == nil {
			break
		}
		// Only callers already waiting on this read share its failure.
		p.mu.Unlock()
		select {
		case <-read.done:
		case <-ctx.Done():
		}
		p.mu.Lock()
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if read.err != nil && p.canonicalKeyLocked(name) == finalCacheKey {
			if current := p.data[finalCacheKey]; current != nil && (current == cc || sameClientInputs(cc, current)) {
				return nil, nil, read.err
			}
		}
	}

	if expired := p.rest[finalCacheKey]; expired != nil {
		p.log.Debugw("REST config cache expired", "cluster", name, "expiredAt", expired.expiresAt)
	}

	// Determine auth type - check explicit authType or infer from configuration
	authType := cc.Spec.AuthType
	if authType == "" {
		// Infer from configuration
		if cc.Spec.OIDCAuth != nil {
			authType = breakglassv1alpha1.ClusterAuthTypeOIDC
		} else if cc.Spec.KubeconfigSecretRef != nil {
			authType = breakglassv1alpha1.ClusterAuthTypeKubeconfig
		} else {
			return nil, nil, fmt.Errorf("no authentication method configured for cluster %s", name)
		}
	}

	var cfg *rest.Config
	var ttl time.Duration
	now := time.Now()

	switch authType {
	case breakglassv1alpha1.ClusterAuthTypeOIDC:
		// OIDC clusters use WrapTransport for dynamic token refresh
		cfg, err = p.getRESTConfigFromOIDC(ctx, cc)
		ttl = RESTConfigCacheTTL
	case breakglassv1alpha1.ClusterAuthTypeKubeconfig:
		cfg, err = p.getRESTConfigFromKubeconfig(ctx, cc, name, finalCacheKey)
		ttl = KubeconfigCacheTTL
	default:
		return nil, nil, fmt.Errorf("unsupported auth type: %s", authType)
	}

	if err != nil && !errors.Is(err, ErrDegradedAuth) {
		return nil, nil, err
	}
	// ErrDegradedAuth means fallback auth succeeded — the config is valid.
	// Log the degraded state but don't propagate the error to callers, as
	// non-checker callers (webhook, session controller) treat any error as fatal.
	// The checker sets the DegradedAuth condition via OIDCTokenProvider directly.
	if errors.Is(err, ErrDegradedAuth) {
		p.log.Warnw("Cluster operating in degraded auth mode (using fallback credentials)",
			"cluster", finalCacheKey, "error", err)
	}

	entry := &cachedRESTConfig{
		config:        cfg,
		expiresAt:     now.Add(ttl),
		authType:      authType,
		clusterConfig: cc.DeepCopy(),
	}
	p.releaseCachedKubeconfigLocked(finalCacheKey)
	p.dropClientsetLocked(finalCacheKey)
	p.rest[finalCacheKey] = entry
	// An explicit refresh must also replace a previously verified alias.
	if p.canonicalKeyLocked(cc.Name) == finalCacheKey {
		p.rest[cc.Name] = entry
	}

	// Wrap transport with circuit breaker instrumentation so that every HTTP
	// request to this spoke cluster automatically records success/failure.
	// Use the canonical finalCacheKey so that breaker state, metrics, and
	// eviction cleanup are all keyed consistently.
	// Preserve any existing WrapTransport (e.g., OIDC token injector).
	if p.circuitBreakers != nil && p.circuitBreakers.IsEnabled() {
		existingWrap := cfg.WrapTransport
		cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
			if existingWrap != nil {
				rt = existingWrap(rt)
			}
			return &circuitBreakerTransport{
				inner:       rt,
				clusterName: finalCacheKey,
				breakers:    p.circuitBreakers,
			}
		}
	}

	p.log.Debugw("Cached REST config", "cluster", finalCacheKey, "authType", authType, "ttl", ttl)
	return cfg, entry.clusterConfig, nil
}

// Typed clients silently default a missing burst, unlike the full clientset.
func validateClientRateLimit(cfg *rest.Config) error {
	if cfg.RateLimiter == nil && cfg.QPS > 0 && cfg.Burst <= 0 {
		return errors.New("burst is required to be greater than 0 when RateLimiter is not set and QPS is set to greater than 0")
	}
	return nil
}

// NewAuthorizationClient builds only the API used for spoke authorization.
func NewAuthorizationClient(cfg *rest.Config) (*authorizationv1client.AuthorizationV1Client, error) {
	if err := validateClientRateLimit(cfg); err != nil {
		return nil, err
	}
	return authorizationv1client.NewForConfig(cfg)
}

// Both name forms share the connection pool and token bucket, but a duplicate
// ClusterConfig can invalidate the bare name without affecting qualified calls.
type webhookTransport struct {
	config *rest.Config
	client *http.Client
}

// Outbound calls per spoke, independent of inbound SAR admission per source IP.
const (
	defaultWebhookClientQPS   = 1000
	defaultWebhookClientBurst = 5000
)

func newWebhookTransport(source *cachedRESTConfig) (*webhookTransport, error) {
	rc := source.config
	if err := validateClientRateLimit(rc); err != nil {
		return nil, err
	}
	cfg := rest.CopyConfig(rc)
	if cfg.UserAgent == "" {
		cfg.UserAgent = rest.DefaultKubernetesUserAgent()
	}
	if cfg.RateLimiter == nil && cfg.QPS >= 0 {
		// A newly shared client must not turn client-go's implicit 5/10 into
		// the effective limit for an entire API server. Respect explicit settings.
		if cfg.QPS == 0 && cfg.Burst == 0 {
			cfg.QPS, cfg.Burst = defaultWebhookClientQPS, defaultWebhookClientBurst
		} else if cfg.QPS == 0 {
			cfg.QPS = rest.DefaultQPS
		}
		cfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(cfg.QPS, cfg.Burst)
	}
	// OIDC needs per-name wrappers around the injector. Its TLS transport is
	// shared by client-go (no custom proxy or dialer), unlike some kubeconfigs.
	if source.authType == breakglassv1alpha1.ClusterAuthTypeOIDC {
		return &webhookTransport{config: cfg}, nil
	}
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("webhook transport: %w", err)
	}
	return &webhookTransport{config: cfg, client: httpClient}, nil
}

func (p *ClientProvider) newWebhookClients(name string, base *webhookTransport) (*WebhookClients, error) {
	cfg := rest.CopyConfig(base.config)
	clients := &WebhookClients{Config: cfg, provider: p, name: name}
	// client-go waits for a token before dispatch. Fence both the typed clients
	// and any discovery or impersonation clients constructed from Config.
	fence := func(next http.RoundTripper) http.RoundTripper {
		return promhttp.RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			err := req.Context().Err()
			if err == nil {
				err = clients.WhileCurrent(name, nil, nil)
			}
			if err != nil {
				if req.Body != nil {
					_ = req.Body.Close()
				}
				return nil, err
			}
			return next.RoundTrip(req)
		})
	}
	var httpClient *http.Client
	var err error
	if base.client == nil {
		// Check before token acquisition and again after a potentially blocking refresh.
		cfg.WrapTransport = transport.Wrappers(fence, cfg.WrapTransport, fence)
		httpClient, err = rest.HTTPClientFor(cfg)
		if err != nil {
			return nil, fmt.Errorf("webhook transport: %w", err)
		}
	} else {
		cfg.Wrap(fence)
		shared := *base.client
		if shared.Transport == nil {
			shared.Transport = http.DefaultTransport
		}
		shared.Transport = fence(shared.Transport)
		httpClient = &shared
	}
	clients.Authorization, err = authorizationv1client.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, fmt.Errorf("authorization client: %w", err)
	}
	clients.Core, err = typedcorev1.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, fmt.Errorf("core client: %w", err)
	}
	return clients, nil
}

// GetWebhookClients keeps the webhook budget independent of general-purpose clientsets.
func (p *ClientProvider) GetWebhookClients(ctx context.Context, name string) (*WebhookClients, error) {
	entry, err := p.getClientset(ctx, name, true)
	if err != nil {
		return nil, err
	}
	return entry.webhookFor(name), nil
}

// WebhookClientsForConfig binds a probe to an already validated REST config.
// Never resolve replacement credentials in the middle of a privileged operation.
func (p *ClientProvider) WebhookClientsForConfig(name string, cfg *rest.Config) (*WebhookClients, error) {
	entry, err := p.clientsetForConfig(name, cfg, true)
	if err != nil {
		return nil, err
	}
	return entry.webhookFor(name), nil
}

// GetClientset returns a full clientset sharing the REST config's TTL and invalidation.
func (p *ClientProvider) GetClientset(ctx context.Context, name string) (*kubernetes.Clientset, error) {
	entry, err := p.getClientset(ctx, name, false)
	if err != nil {
		return nil, err
	}
	return entry.clientset, nil
}

func (p *ClientProvider) getClientset(ctx context.Context, name string, webhook bool) (*cachedClientset, error) {
	if name == "" {
		return nil, fmt.Errorf("cluster name must not be empty")
	}

	// Resolve and read under one lock so an invalidated alias cannot hit its old client.
	p.mu.RLock()
	key := p.canonicalKeyLocked(name)
	if entry := p.clientsets[key]; entry.usable(webhook, name) {
		p.mu.RUnlock()
		if webhook {
			if err := p.checkCircuit(key); err != nil {
				return nil, err
			}
			metrics.ClusterCacheHits.WithLabelValues(name).Inc()
		}
		return entry, nil
	}
	p.mu.RUnlock()

	// Share one retry across invalidation during the Secret read and client construction.
	cs, err := p.buildClientset(ctx, name, webhook)
	if errors.Is(err, remoteclient.ErrSuperseded) && ctx.Err() == nil {
		return p.buildClientset(ctx, name, webhook)
	}
	return cs, err
}

func (p *ClientProvider) buildClientset(ctx context.Context, name string, webhook bool) (*cachedClientset, error) {
	// GetRESTConfig handles its own locking; we call it outside our lock.
	rc, err := p.GetRESTConfig(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get REST config for clientset: %w", err)
	}
	return p.clientsetForConfig(name, rc, webhook)
}

func (p *ClientProvider) clientsetForConfig(name string, rc *rest.Config, webhook bool) (*cachedClientset, error) {
	p.mu.RLock()
	key := p.canonicalKeyLocked(name)
	source := p.rest[name]
	if source == nil || source != p.rest[key] || source.config != rc {
		p.mu.RUnlock()
		return nil, remoteclient.ErrSuperseded
	}
	previous := p.clientsets[key]
	if previous.usable(webhook, name) {
		p.mu.RUnlock()
		return previous, nil
	}
	p.mu.RUnlock()

	var err error
	var transport *webhookTransport
	var clients *WebhookClients
	var full *kubernetes.Clientset
	if webhook {
		if previous != nil && previous.source.config == rc {
			transport = previous.transport
		}
		if transport == nil {
			transport, err = newWebhookTransport(source)
		}
		if err == nil {
			clients, err = p.newWebhookClients(name, transport)
		}
		if err != nil {
			return nil, fmt.Errorf("%w for cluster %s: %w", ErrWebhookClientBuild, name, err)
		}
	} else {
		full, err = kubernetes.NewForConfig(rc)
		if err != nil {
			return nil, fmt.Errorf("create clientset for cluster %s: %w", name, err)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	key = p.canonicalKeyLocked(name)
	// Rotation or a new namesake can invalidate the input during construction.
	current := p.rest[key]
	if current == nil || current != p.rest[name] || current.config != rc || !strings.Contains(key, "/") || !time.Now().Before(current.expiresAt) {
		return nil, fmt.Errorf("cluster %s: REST config changed while creating clientset: %w", name, remoteclient.ErrSuperseded)
	}
	entry := &cachedClientset{source: current}
	if cached := p.clientsets[key]; cached != nil && cached.source == current {
		if cached.usable(webhook, name) {
			return cached, nil
		}
		*entry = *cached
	}
	if webhook {
		// The other name may have won the cold build. Retry with its budget.
		if entry.transport != nil && entry.transport != transport {
			return nil, fmt.Errorf("cluster %s: webhook transport changed: %w", name, remoteclient.ErrSuperseded)
		}
		entry.transport = transport
		clients.source = current
		if strings.Contains(name, "/") {
			entry.qualified = clients
		} else {
			entry.bare = clients
		}
	} else {
		entry.clientset = full
	}
	p.clientsets[key] = entry
	return entry, nil
}

// getRESTConfigFromKubeconfig builds a rest.Config from a kubeconfig stored in a secret.
// Caller MUST hold p.mu as a write lock before mutating the registry.
func (p *ClientProvider) getRESTConfigFromKubeconfig(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, name, clusterKey string) (config *rest.Config, err error) {
	ref := cc.Spec.KubeconfigSecretRef
	if ref == nil {
		return nil, fmt.Errorf("kubeconfigSecretRef is required for kubeconfig auth")
	}

	secret := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	secretDataKey := ref.Key
	if secretDataKey == "" {
		// default to 'value' for Cluster API compatibility
		secretDataKey = "value"
	}
	read := &kubeconfigRead{secret: secret, done: make(chan struct{})}
	p.kubeconfigReads[clusterKey] = read
	p.kubeconfigRefs[secret]++
	defer func() {
		if p.kubeconfigReads[clusterKey] != read {
			return
		}
		// Publish the final result after parsing. A canceled leader or a
		// superseded lookup must let live waiters resolve their own inputs.
		if ctx.Err() == nil && !errors.Is(err, remoteclient.ErrSuperseded) {
			read.err = err
		}
		p.finishKubeconfigReadLocked(clusterKey)
	}()
	build := &kubeconfigClientBuild{cluster: cc}
	ctx = context.WithValue(ctx, kubeconfigClientBuildKey{}, build)
	err = p.remoteClients.RefreshSecret(ctx, ctrlclient.ObjectKeyFromObject(cc),
		kubeconfigSecretReader{Reader: p.k8s, provider: p, name: name, clusterKey: clusterKey, build: build, dataKey: secretDataKey},
		remoteclient.ResolverFunc(func(context.Context, types.NamespacedName) (remoteclient.SecretReference, error) {
			return remoteclient.SecretReference{Secret: secret, DataKey: secretDataKey}, nil
		}))
	if err != nil {
		if errors.Is(err, remoteclient.ErrInvalidKubeconfig) {
			metrics.ClusterRESTConfigErrors.WithLabelValues(cc.Name, "kubeconfig_parse_failed").Inc()
			return nil, fmt.Errorf("parse kubeconfig: %w", err)
		}
		if len(build.data) == 0 || ctx.Err() != nil || errors.Is(err, remoteclient.ErrSuperseded) {
			return nil, err
		}
		// Preserve lazy TLS/client validation: a parseable config can be returned
		// even when the registry cannot construct a client. Its pending dependency
		// still receives Secret invalidation; it must not reuse an older client.
		cfg, parseErr := clientcmd.RESTConfigFromKubeConfig(build.data)
		if parseErr != nil {
			return nil, fmt.Errorf("parse kubeconfig: %w", parseErr)
		}
		p.configureKubeconfig(cfg, cc)
		build.config = cfg
	}
	build.data = nil
	p.kubeconfigRefs[secret]++
	metrics.ClusterRESTConfigLoaded.WithLabelValues(cc.Name).Inc()
	return build.config, nil
}

type kubeconfigClientBuildKey struct{}

type kubeconfigClientBuild struct {
	ctrlclient.Client
	cluster *breakglassv1alpha1.ClusterConfig
	config  *rest.Config
	data    []byte
}

type kubeconfigSecretReader struct {
	ctrlclient.Reader
	provider   *ClientProvider
	name       string
	clusterKey string
	build      *kubeconfigClientBuild
	dataKey    string
}

func (r kubeconfigSecretReader) Get(ctx context.Context, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
	// RefreshSecret has registered this dependency and released its own lock.
	// Keep all registry mutations and callbacks under p.mu; only the live GET
	// runs unlocked. The flight identity fences removal followed by recreation.
	p := r.provider
	read := p.kubeconfigReads[r.clusterKey]
	err := func() error {
		p.mu.Unlock()
		defer p.mu.Lock()
		return r.Reader.Get(ctx, key, obj, opts...)
	}()
	if p.kubeconfigReads[r.clusterKey] != read || p.canonicalKeyLocked(r.name) != r.clusterKey {
		return remoteclient.ErrSuperseded
	}
	if err != nil {
		metrics.ClusterRESTConfigErrors.WithLabelValues(r.build.cluster.Name, "secret_fetch_failed").Inc()
		return fmt.Errorf("fetch kubeconfig secret: %w", err)
	}
	data, ok := obj.(*corev1.Secret).Data[r.dataKey]
	if !ok {
		metrics.ClusterRESTConfigErrors.WithLabelValues(r.build.cluster.Name, "secret_key_missing").Inc()
		return fmt.Errorf("secret %s/%s missing key %s", key.Namespace, key.Name, r.dataKey)
	}
	r.build.data = data
	return nil
}

func (p *ClientProvider) newKubeconfigClient(ctx context.Context, original *rest.Config, httpClient *http.Client) (ctrlclient.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	build, ok := ctx.Value(kubeconfigClientBuildKey{}).(*kubeconfigClientBuild)
	if !ok {
		return nil, fmt.Errorf("cluster configuration missing from remote client construction")
	}
	cc := build.cluster
	cfg := rest.CopyConfig(original)
	cfg.WrapTransport = nil
	p.configureKubeconfig(cfg, cc)
	if p.circuitBreakers != nil && p.circuitBreakers.IsEnabled() {
		httpClient.Transport = &circuitBreakerTransport{
			inner: httpClient.Transport, clusterName: cacheKey(cc.Namespace, cc.Name), breakers: p.circuitBreakers,
		}
	}
	build.config = cfg
	var err error
	build.Client, err = ctrlclient.New(cfg, ctrlclient.Options{HTTPClient: httpClient})
	return build, err
}

func (p *ClientProvider) configureKubeconfig(cfg *rest.Config, cc *breakglassv1alpha1.ClusterConfig) {
	// If the kubeconfig references a loopback endpoint (kind default), rewrite to in-cluster service DNS
	if strings.Contains(cfg.Host, "127.0.0.1") || strings.Contains(cfg.Host, "localhost") {
		if disableRewrite, _ := strconv.ParseBool(os.Getenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE")); disableRewrite {
			p.log.Debugw("Skipping loopback kubeconfig host rewrite due to BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "host", cfg.Host)
		} else {
			p.log.Infow("Rewriting loopback kubeconfig host to in-cluster DNS", "original", cfg.Host, "replacement", "https://kubernetes.default.svc")
			cfg.Host = "https://kubernetes.default.svc"
		}
	}
	if cc.Spec.QPS != nil {
		cfg.QPS = float32(*cc.Spec.QPS)
	}
	if cc.Spec.Burst != nil {
		cfg.Burst = int(*cc.Spec.Burst)
	}
}

// getRESTConfigFromOIDC builds a rest.Config using OIDC token authentication.
// Caller MUST hold p.mu as a write lock (Lock, not RLock) before calling this method.
func (p *ClientProvider) getRESTConfigFromOIDC(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig) (*rest.Config, error) {
	if p.oidcProvider == nil {
		return nil, fmt.Errorf("OIDC provider not initialized")
	}
	cfg, err := p.oidcProvider.GetRESTConfig(ctx, cc)
	if err != nil && !errors.Is(err, ErrDegradedAuth) {
		return nil, err
	}

	// Track OIDC-related secrets for cache invalidation on secret changes.
	// This allows the Secret watcher to evict cached REST configs when
	// refresh tokens, client secrets, subject tokens, or CAs are rotated.
	p.trackOIDCSecretsLocked(cacheKey(cc.Namespace, cc.Name), cc, p.oidcProvider.ResolvedSecretRefs(cc.Namespace, cc.Name)...)

	return cfg, err // err is nil or ErrDegradedAuth (valid config with degraded auth)
}

// Invalidate removes an entry (called by informer/controller update hooks later).
func (p *ClientProvider) Invalidate(namespace, name string) {
	metrics.ClusterCacheInvalidations.WithLabelValues("cluster_update").Inc()
	p.mu.Lock()
	p.evictClusterLocked(cacheKey(namespace, name))
	p.mu.Unlock()
}

// InvalidateSecret removes all cached entries (ClusterConfig + rest.Config) that rely on a specific secret.
func (p *ClientProvider) InvalidateSecret(namespace, name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := types.NamespacedName{Namespace: namespace, Name: name}
	if p.kubeconfigRefs[key] == 0 {
		return
	}
	metrics.ClusterCacheInvalidations.WithLabelValues("secret_update").Inc()
	p.remoteClients.InvalidateSecret(key)
}

// IsSecretTracked includes the first in-flight read, before a REST config exists.
func (p *ClientProvider) IsSecretTracked(namespace, name string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.kubeconfigRefs[types.NamespacedName{Namespace: namespace, Name: name}] > 0
}

func (p *ClientProvider) releaseKubeconfigRefLocked(key types.NamespacedName) {
	p.kubeconfigRefs[key]--
	if p.kubeconfigRefs[key] == 0 {
		delete(p.kubeconfigRefs, key)
	}
}

func (p *ClientProvider) releaseCachedKubeconfigLocked(clusterKey string) {
	if entry := p.rest[clusterKey]; entry != nil && entry.authType == breakglassv1alpha1.ClusterAuthTypeKubeconfig {
		ref := entry.clusterConfig.Spec.KubeconfigSecretRef
		p.releaseKubeconfigRefLocked(types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name})
	}
}

func (p *ClientProvider) finishKubeconfigReadLocked(clusterKey string) {
	if read := p.kubeconfigReads[clusterKey]; read != nil {
		delete(p.kubeconfigReads, clusterKey)
		p.releaseKubeconfigRefLocked(read.secret)
		close(read.done)
	}
}

// trackOIDCSecretsLocked records all OIDC-related secret references from a ClusterConfig
// for cache invalidation.
//
// The "Locked" suffix follows Go convention to indicate the caller MUST already
// hold p.mu as a write lock. The function cannot self-lock because its only
// production caller (getRESTConfigFromOIDC) already holds p.mu, and sync.Mutex
// is not re-entrant.
func (p *ClientProvider) trackOIDCSecretsLocked(clusterKey string, cc *breakglassv1alpha1.ClusterConfig, effectiveRefs ...breakglassv1alpha1.SecretKeyReference) {
	// Collect all secret references from OIDC configs
	var secretRefs []breakglassv1alpha1.SecretKeyReference
	secretRefs = append(secretRefs, effectiveRefs...)

	if cc.Spec.OIDCAuth != nil {
		if cc.Spec.OIDCAuth.ClientSecretRef != nil {
			secretRefs = append(secretRefs, *cc.Spec.OIDCAuth.ClientSecretRef)
		}
		if cc.Spec.OIDCAuth.RefreshTokenSecretRef != nil {
			secretRefs = append(secretRefs, *cc.Spec.OIDCAuth.RefreshTokenSecretRef)
		}
		if cc.Spec.OIDCAuth.CASecretRef != nil {
			secretRefs = append(secretRefs, *cc.Spec.OIDCAuth.CASecretRef)
		}
		if cc.Spec.OIDCAuth.TokenExchange != nil {
			if cc.Spec.OIDCAuth.TokenExchange.SubjectTokenSecretRef != nil {
				secretRefs = append(secretRefs, *cc.Spec.OIDCAuth.TokenExchange.SubjectTokenSecretRef)
			}
			if cc.Spec.OIDCAuth.TokenExchange.ActorTokenSecretRef != nil {
				secretRefs = append(secretRefs, *cc.Spec.OIDCAuth.TokenExchange.ActorTokenSecretRef)
			}
		}
	}

	if cc.Spec.OIDCFromIdentityProvider != nil {
		if cc.Spec.OIDCFromIdentityProvider.ClientSecretRef != nil {
			secretRefs = append(secretRefs, *cc.Spec.OIDCFromIdentityProvider.ClientSecretRef)
		}
		if cc.Spec.OIDCFromIdentityProvider.RefreshTokenSecretRef != nil {
			secretRefs = append(secretRefs, *cc.Spec.OIDCFromIdentityProvider.RefreshTokenSecretRef)
		}
		if cc.Spec.OIDCFromIdentityProvider.CASecretRef != nil {
			secretRefs = append(secretRefs, *cc.Spec.OIDCFromIdentityProvider.CASecretRef)
		}
		if cc.Spec.OIDCFromIdentityProvider.TokenExchange != nil {
			if cc.Spec.OIDCFromIdentityProvider.TokenExchange.SubjectTokenSecretRef != nil {
				secretRefs = append(secretRefs, *cc.Spec.OIDCFromIdentityProvider.TokenExchange.SubjectTokenSecretRef)
			}
			if cc.Spec.OIDCFromIdentityProvider.TokenExchange.ActorTokenSecretRef != nil {
				secretRefs = append(secretRefs, *cc.Spec.OIDCFromIdentityProvider.TokenExchange.ActorTokenSecretRef)
			}
		}
	}

	if len(secretRefs) == 0 {
		return
	}

	// Clear previous tracking for this cluster
	if oldSecrets, ok := p.clusterToOIDCSecrets[clusterKey]; ok {
		for secretKey := range oldSecrets {
			if clusters, found := p.oidcSecretToClusters[secretKey]; found {
				delete(clusters, clusterKey)
				if len(clusters) == 0 {
					delete(p.oidcSecretToClusters, secretKey)
				}
			}
		}
	}

	// Record new tracking
	p.clusterToOIDCSecrets[clusterKey] = make(map[string]struct{}, len(secretRefs))
	for _, ref := range secretRefs {
		secretKey := cacheKey(ref.Namespace, ref.Name)
		p.clusterToOIDCSecrets[clusterKey][secretKey] = struct{}{}
		if _, ok := p.oidcSecretToClusters[secretKey]; !ok {
			p.oidcSecretToClusters[secretKey] = map[string]struct{}{}
		}
		p.oidcSecretToClusters[secretKey][clusterKey] = struct{}{}
	}
}

// IsOIDCSecretTracked reports whether any cluster OIDC configs reference this secret.
func (p *ClientProvider) IsOIDCSecretTracked(namespace, name string) bool {
	key := cacheKey(namespace, name)
	p.mu.RLock()
	defer p.mu.RUnlock()
	_, ok := p.oidcSecretToClusters[key]
	return ok
}

// InvalidateOIDCSecrets removes all cached entries for clusters that reference
// the given OIDC-related secret (refresh token, client secret, subject token, CA).
func (p *ClientProvider) InvalidateOIDCSecrets(namespace, name string) {
	p.invalidateOIDCSecrets(cacheKey(namespace, name), nil, nil)
}

// invalidateOIDCSecrets keeps clusters whose own token rotations are the only
// changes between old and current, and reports whether it evicted any other.
func (p *ClientProvider) invalidateOIDCSecrets(key string, old, current *metav1.PartialObjectMetadata) bool {
	p.mu.RLock()
	clusters := slices.Collect(maps.Keys(p.oidcSecretToClusters[key]))
	p.mu.RUnlock()
	// This can wait for a racing PATCH, so don't hold p.mu.
	clusters = slices.DeleteFunc(clusters, func(cluster string) bool {
		return p.oidcProvider.ownRotation(cluster, key, old, current)
	})
	if len(clusters) == 0 {
		return false
	}
	metrics.ClusterCacheInvalidations.WithLabelValues("oidc_secret_update").Inc()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, cluster := range clusters {
		p.log.Debugw("Invalidating cluster cache due to OIDC secret change",
			"cluster", cluster, "secret", key)
		p.evictClusterLocked(cluster)
	}
	p.log.Infow("Invalidated cluster caches due to OIDC secret change",
		"secret", key, "clusterCount", len(clusters))
	return true
}

func (p *ClientProvider) evictClusterLocked(clusterKey string) {
	namespace, name, ok := splitNamespacedName(clusterKey)
	if ok {
		p.remoteClients.Remove(types.NamespacedName{Namespace: namespace, Name: name})
	}
}

func (p *ClientProvider) forgetBareNameLocked(name string) {
	key := p.byName[name].key
	if cs := p.clientsets[key]; cs != nil && cs.bare != nil {
		cs.bare.invalidate()
		updated := *cs
		updated.bare = nil
		p.clientsets[key] = &updated
	}
	delete(p.byName, name)
	delete(p.rest, name)
	delete(p.clientsets, name)
}

func (p *ClientProvider) clearClusterLocked(key types.NamespacedName) {
	clusterKey := cacheKey(key.Namespace, key.Name)
	p.finishKubeconfigReadLocked(clusterKey)
	p.releaseCachedKubeconfigLocked(clusterKey)
	p.dropClientsetLocked(clusterKey)
	delete(p.data, clusterKey)
	delete(p.rest, clusterKey)
	p.forgetBareNameLocked(key.Name)
	if p.oidcProvider != nil {
		p.oidcProvider.Invalidate(key.Namespace, key.Name)
	}
	if p.circuitBreakers != nil {
		p.circuitBreakers.Remove(clusterKey)
	}
	// Clean up OIDC secret tracking
	if oidcSecrets, ok := p.clusterToOIDCSecrets[clusterKey]; ok {
		for secretKey := range oidcSecrets {
			if clusters, found := p.oidcSecretToClusters[secretKey]; found {
				delete(clusters, clusterKey)
				if len(clusters) == 0 {
					delete(p.oidcSecretToClusters, secretKey)
				}
			}
		}
		delete(p.clusterToOIDCSecrets, clusterKey)
	}
}

func (p *ClientProvider) canonicalKeyLocked(clusterName string) string {
	canonical := p.byName[clusterName]
	if canonical.unique {
		return canonical.key
	}
	return clusterName
}

func (p *ClientProvider) canonicalBreakerKey(clusterName string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.canonicalKeyLocked(clusterName)
}

// AllowCluster checks whether a non-HTTP operation may start and returns the
// circuit breaker epoch that must be passed to RecordSuccessAtEpoch or
// RecordFailureAtEpoch when that operation completes.
func (p *ClientProvider) AllowCluster(clusterName string) (int64, error) {
	if p.circuitBreakers == nil || !p.circuitBreakers.IsEnabled() {
		return 0, nil
	}
	return p.circuitBreakers.Get(p.canonicalBreakerKey(clusterName)).Allow()
}

// RecordSuccessAtEpoch notifies the circuit breaker that an operation admitted
// by AllowCluster succeeded. Stale epochs are ignored so requests started before
// an open/half-open transition cannot corrupt the current state.
func (p *ClientProvider) RecordSuccessAtEpoch(clusterName string, epoch int64) {
	if p.circuitBreakers != nil && p.circuitBreakers.IsEnabled() {
		p.circuitBreakers.Get(p.canonicalBreakerKey(clusterName)).RecordSuccess(epoch)
	}
}

// RecordFailureAtEpoch notifies the circuit breaker that an operation admitted
// by AllowCluster failed. Stale epochs are ignored so requests started before an
// open/half-open transition cannot corrupt the current state.
func (p *ClientProvider) RecordFailureAtEpoch(clusterName string, epoch int64, err error) {
	if p.circuitBreakers != nil && p.circuitBreakers.IsEnabled() {
		p.circuitBreakers.Get(p.canonicalBreakerKey(clusterName)).RecordFailure(epoch, err)
	}
}

// RecordSuccess notifies the circuit breaker that a call to the named cluster succeeded.
// The circuit breaker transport automatically records outcomes for every HTTP request,
// so this method is only needed for non-HTTP operations (e.g., watch setup, informer startup).
// clusterName should be the canonical "namespace/name" key.
func (p *ClientProvider) RecordSuccess(clusterName string) {
	if p.circuitBreakers != nil && p.circuitBreakers.IsEnabled() {
		cb := p.circuitBreakers.Get(p.canonicalBreakerKey(clusterName))
		cb.RecordSuccess(cb.Generation())
	}
}

// RecordFailure notifies the circuit breaker that a call to the named cluster failed.
// Only transient errors (network, timeout) trip the breaker. Auth errors are ignored.
// The circuit breaker transport automatically records outcomes for every HTTP request,
// so this method is only needed for non-HTTP operations (e.g., watch setup, informer startup).
// clusterName should be the canonical "namespace/name" key.
func (p *ClientProvider) RecordFailure(clusterName string, err error) {
	if p.circuitBreakers != nil && p.circuitBreakers.IsEnabled() {
		cb := p.circuitBreakers.Get(p.canonicalBreakerKey(clusterName))
		cb.RecordFailure(cb.Generation(), err)
	}
}

// CircuitBreakers returns the underlying registry for status inspection.
// Returns nil if circuit breakers are not configured.
func (p *ClientProvider) CircuitBreakers() *CircuitBreakerRegistry {
	return p.circuitBreakers
}
