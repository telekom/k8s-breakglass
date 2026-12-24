package cluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/utils"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
)

// TokenRefreshBuffer is the duration before expiry when we proactively refresh tokens
const TokenRefreshBuffer = 30 * time.Second

const maxOIDCResponseBodyBytes = 256 << 10

var tofuHandshakeTimeout = 5 * time.Second

// ErrRefreshTokenExpired indicates the offline refresh token is invalid, expired, or revoked.
// The checker uses this to set the RefreshTokenExpired condition on ClusterConfig.
var ErrRefreshTokenExpired = errors.New("refresh token expired or revoked")

// ErrDegradedAuth indicates the primary auth flow (refresh token) failed but fallback
// to client_credentials succeeded. The checker uses this to set DegradedAuth condition.
var ErrDegradedAuth = errors.New("primary auth degraded, using fallback credentials")

var errOIDCResponseBodyTooLarge = errors.New("oidc response body too large")

// ErrTOFUPinMismatch indicates the CA presented by a spoke API server differs
// from the CA already pinned in the referenced Secret. TOFU deliberately treats
// this as a loud failure rather than re-pinning: a changing trust anchor is
// indistinguishable from an active MITM, and silently accepting it would make
// the pin worthless. Operators who intentionally rotated the cluster CA clear
// the pinned key (or point caSecretRef at the new CA) to re-bootstrap.
var ErrTOFUPinMismatch = errors.New("TOFU CA pin mismatch")

// fallbackCredentials stores IDP Keycloak SA credentials for fallback auth
// when the primary refresh token flow fails. Stored separately from the primary
// OIDCAuthConfig to avoid overwriting the client_id used for refresh token grants.
type fallbackCredentials struct {
	clientID        string
	clientSecretRef *breakglassv1alpha1.SecretKeyReference
}

// OIDCTokenProvider manages OIDC token acquisition for cluster authentication.
// It supports both client credentials flow and token exchange flow, with automatic
// token refresh and TOFU (Trust On First Use) for API server CA certificates.
type OIDCTokenProvider struct {
	k8s    client.Client
	log    *zap.SugaredLogger
	tokens map[string]*cachedToken
	mu     sync.RWMutex
	// httpClients caches OIDC HTTP clients by issuer/config key
	httpClients map[string]*http.Client
	httpMu      sync.RWMutex
	// tofuCAs stores discovered CA certificates for TOFU (cluster name -> CA PEM)
	tofuCAs map[string][]byte
	tofuMu  sync.RWMutex
	// issuerTOFUCAs stores discovered CA certificates for OIDC issuers (issuer URL -> CA PEM)
	issuerTOFUCAs map[string][]byte
	issuerTOFUMu  sync.RWMutex
	// fallbackCreds stores IDP Keycloak SA credentials for fallback auth,
	// keyed by tokenCacheKey(namespace, clusterName). Used instead of
	// overwriting the primary OIDCAuthConfig.ClientID.
	fallbackCreds map[string]*fallbackCredentials
	// resolvedSecretRefs records effective inherited credential references from
	// the same IdentityProvider snapshot used to build an OIDC config.
	resolvedSecretRefs map[string][]breakglassv1alpha1.SecretKeyReference
	fallbackMu         sync.RWMutex
}

// cachedToken is one credential generation of one cluster.
// OIDCTokenProvider.mu guards the fields.
type cachedToken struct {
	accessToken  string
	expiresAt    time.Time
	refreshToken string
	// stored is the token the Secret last held as far as this generation knows.
	// It lags behind refreshToken after a failed write, so the next rotation can
	// still replace it.
	stored refreshTokenSource
	// inputs are the credential inputs a privileged operation verified for this
	// generation, or nil if none did.
	inputs map[string]string

	// pending is open while pendingSecret is written. It serializes the writes,
	// and the watch event can arrive before PATCH returns the new resourceVersion.
	pending       chan struct{}
	pendingSecret string
	writes        []rotatedWrite
}

// rotatedWrite is one Secret update that only stored a rotated refresh token.
type rotatedWrite struct {
	secret   string
	uid      types.UID
	from, to string // resourceVersions
}

const (
	// A slow informer can deliver several rotations at once.
	maxRotatedWrites = 8
	// The issuer has already consumed the old token, so a cancelled request must
	// not stop the write. The Secret watcher may wait for it.
	rotatedWriteTimeout = 5 * time.Second
)

// Bind a refresh grant to the Secret it came from without retaining the Secret.
type refreshTokenSource struct {
	refreshToken string
	secretUID    types.UID
}

// tokenResponse represents the OIDC token endpoint response
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// oidcDiscovery represents the OIDC discovery document
type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	TokenEndpoint         string `json:"token_endpoint"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func readOIDCResponseBody(body io.Reader) ([]byte, error) {
	limit := int(maxOIDCResponseBodyBytes)
	data, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return data[:limit], fmt.Errorf("%w: exceeded %d bytes", errOIDCResponseBodyTooLarge, limit)
	}
	return data, nil
}

// NewOIDCTokenProvider creates a new OIDC token provider
func NewOIDCTokenProvider(k8s client.Client, log *zap.SugaredLogger) *OIDCTokenProvider {
	return &OIDCTokenProvider{
		k8s:                k8s,
		log:                log.Named("oidc-token-provider"),
		tokens:             make(map[string]*cachedToken),
		httpClients:        make(map[string]*http.Client),
		tofuCAs:            make(map[string][]byte),
		issuerTOFUCAs:      make(map[string][]byte),
		fallbackCreds:      make(map[string]*fallbackCredentials),
		resolvedSecretRefs: make(map[string][]breakglassv1alpha1.SecretKeyReference),
	}
}

// tokenCacheKey generates a namespaced cache key for OIDC tokens.
// This ensures tokens from ClusterConfigs with the same name in different namespaces
// are cached separately and don't collide.
//
// When namespace is the empty string, the returned key will have a leading slash,
// e.g. "/cluster-name". This behavior is intentional and kept for backward
// compatibility with the deprecated cacheToken() method. Callers must not rely
// on the presence or absence of a leading slash to infer whether a namespace was
// set; they should treat the returned value as an opaque cache key.
func tokenCacheKey(namespace, name string) string {
	return fmt.Sprintf("%s/%s", namespace, name)
}

// GetRESTConfig builds a rest.Config using OIDC authentication for the given cluster config.
// It supports both direct oidcAuth configuration and oidcFromIdentityProvider references.
// The returned config uses WrapTransport to inject fresh tokens on each request,
// allowing the config to be cached while tokens are refreshed dynamically.
func (p *OIDCTokenProvider) GetRESTConfig(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig) (*rest.Config, error) {
	key := tokenCacheKey(cc.Namespace, cc.Name)
	p.fallbackMu.Lock()
	delete(p.fallbackCreds, key)
	delete(p.resolvedSecretRefs, key)
	p.fallbackMu.Unlock()

	var oidc *breakglassv1alpha1.OIDCAuthConfig

	// Resolve OIDC configuration from either direct config or IdentityProvider reference
	if cc.Spec.OIDCFromIdentityProvider != nil {
		var err error
		oidc, err = p.resolveOIDCFromIdentityProvider(ctx, cc)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve OIDC from IdentityProvider: %w", err)
		}
	} else if cc.Spec.OIDCAuth != nil {
		oidc = cc.Spec.OIDCAuth
	} else {
		return nil, fmt.Errorf("either oidcAuth or oidcFromIdentityProvider configuration is required")
	}

	clusterName := cc.Name
	namespace := cc.Namespace

	// Build rest.Config without static bearer token - we'll use WrapTransport instead
	cfg := &rest.Config{
		Host: oidc.Server,
	}

	// Configure TLS for the cluster API server
	if err := p.configureTLS(ctx, cfg, oidc); err != nil {
		return nil, fmt.Errorf("failed to configure TLS for cluster %s: %w", clusterName, err)
	}

	// Use WrapTransport to inject fresh tokens on each request
	// This allows the rest.Config to be cached while tokens are refreshed dynamically
	cfg.WrapTransport = p.createTokenInjector(clusterName, oidc, namespace)

	// Apply QPS and burst settings
	if cc.Spec.QPS != nil {
		cfg.QPS = float32(*cc.Spec.QPS)
	}
	if cc.Spec.Burst != nil {
		cfg.Burst = int(*cc.Spec.Burst)
	}

	// Preflight token acquisition: warm the cache and detect degraded/expired auth early.
	// This allows callers (e.g., checker's handleOIDCAuthError) to set the
	// DegradedAuth or RefreshTokenExpired condition before the first real request.
	// Other errors are intentionally NOT propagated here — they will surface at
	// request time via the transport wrapper (preserving lazy token semantics).
	_, preflightErr := p.getToken(ctx, cc.Name, oidc, cc.Namespace)
	if errors.Is(preflightErr, ErrDegradedAuth) || errors.Is(preflightErr, ErrRefreshTokenExpired) {
		return cfg, preflightErr
	}

	return cfg, nil
}

// tokenInjectorRoundTripper wraps an http.RoundTripper to inject OIDC bearer tokens.
type tokenInjectorRoundTripper struct {
	delegate    http.RoundTripper
	provider    *OIDCTokenProvider
	clusterName string
	oidc        *breakglassv1alpha1.OIDCAuthConfig
	namespace   string
	entry       *cachedToken
}

// RoundTrip implements http.RoundTripper, injecting fresh bearer tokens on each request.
func (t *tokenInjectorRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Get fresh token (uses cache with automatic refresh)
	token, err := t.provider.getTokenFor(req.Context(), t.clusterName, t.oidc, t.namespace, t.entry)
	if err != nil && !errors.Is(err, ErrDegradedAuth) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("failed to get OIDC token for cluster %s: %w", t.clusterName, err)
	}

	// Clone request to avoid modifying the original
	reqClone := req.Clone(req.Context())
	reqClone.Header.Set("Authorization", "Bearer "+token)

	return t.delegate.RoundTrip(reqClone)
}

// createTokenInjector returns a transport wrapper that injects fresh OIDC tokens.
func (p *OIDCTokenProvider) createTokenInjector(clusterName string, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string) func(rt http.RoundTripper) http.RoundTripper {
	entry := p.tokenEntry(namespace, clusterName)
	return func(rt http.RoundTripper) http.RoundTripper {
		return &tokenInjectorRoundTripper{
			delegate:    rt,
			provider:    p,
			clusterName: clusterName,
			oidc:        oidc,
			namespace:   namespace,
			entry:       entry,
		}
	}
}

// resolveOIDCFromIdentityProvider builds an OIDCAuthConfig by resolving the referenced IdentityProvider
// and merging it with the cluster-specific configuration from OIDCFromIdentityProviderConfig.
func (p *OIDCTokenProvider) resolveOIDCFromIdentityProvider(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig) (*breakglassv1alpha1.OIDCAuthConfig, error) {
	ref := cc.Spec.OIDCFromIdentityProvider

	// Fetch the referenced IdentityProvider
	idp := &breakglassv1alpha1.IdentityProvider{}
	if err := p.k8s.Get(ctx, types.NamespacedName{Name: ref.Name}, idp); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("IdentityProvider %q not found", ref.Name)
		}
		return nil, fmt.Errorf("failed to get IdentityProvider %q: %w", ref.Name, err)
	}

	// Check if the IdentityProvider is disabled
	if idp.Spec.Disabled {
		return nil, fmt.Errorf("IdentityProvider %q is disabled", ref.Name)
	}
	cacheKey := tokenCacheKey(cc.Namespace, cc.Name)
	p.fallbackMu.Lock()
	delete(p.fallbackCreds, cacheKey)
	delete(p.resolvedSecretRefs, cacheKey)
	p.fallbackMu.Unlock()

	// Determine clientID - use override from ref, or fall back to IdentityProvider
	clientID := ref.ClientID
	if clientID == "" {
		clientID = idp.Spec.OIDC.ClientID
	}

	// Build OIDCAuthConfig from IdentityProvider OIDC settings + cluster-specific settings
	oidc := &breakglassv1alpha1.OIDCAuthConfig{
		IssuerURL:             idp.Spec.OIDC.Authority,
		CertificateAuthority:  idp.Spec.OIDC.CertificateAuthority,
		ClientID:              clientID,
		Server:                ref.Server,
		CASecretRef:           ref.CASecretRef,
		ClientSecretRef:       ref.ClientSecretRef,
		InsecureSkipTLSVerify: ref.InsecureSkipTLSVerify,
		AllowTOFU:             ref.AllowTOFU,
	}

	// Propagate new fields from OIDCFromIdentityProviderConfig
	oidc.RefreshTokenSecretRef = ref.RefreshTokenSecretRef
	oidc.RotatedRefreshTokenKey = ref.RotatedRefreshTokenKey
	oidc.FallbackPolicy = ref.FallbackPolicy

	// Propagate audience — default to server URL if not specified
	if ref.Audience != "" {
		oidc.Audience = ref.Audience
	}

	// Propagate scopes
	if len(ref.Scopes) > 0 {
		oidc.Scopes = ref.Scopes
	}

	// Propagate token exchange config — when using via IDP reference and no
	// clientSecretRef is set, the IDP's Keycloak SA credentials will be used
	if ref.TokenExchange != nil {
		oidc.TokenExchange = ref.TokenExchange
	}

	// Determine auth flow and resolve credentials:
	// 1. RefreshTokenSecretRef set → refresh token flow (no client secret needed for primary auth)
	// 2. TokenExchange set + ClientSecretRef present → token exchange with explicit credentials
	// 3. TokenExchange set + no ClientSecretRef → token exchange with IDP Keycloak SA
	// 4. ClientSecretRef present → client_credentials flow
	// 5. No ClientSecretRef → try IDP Keycloak SA for client_credentials

	if oidc.RefreshTokenSecretRef != nil {
		// Refresh token mode: client secret is NOT required for the primary flow.
		// We intentionally do NOT overwrite oidc.ClientID or oidc.ClientSecretRef here,
		// to avoid changing the client_id used for refresh-token grants (the refresh
		// token was issued to the original OIDC client, not the Keycloak SA).
		// Instead, we store the IDP Keycloak SA credentials separately for use as
		// fallback if the refresh token expires (see evaluateFallback).
		if oidc.ClientSecretRef == nil && idp.Spec.Keycloak != nil &&
			(ref.FallbackPolicy == breakglassv1alpha1.FallbackPolicyAuto || ref.FallbackPolicy == breakglassv1alpha1.FallbackPolicyWarn) {
			p.log.Debugw("Storing IDP Keycloak SA credentials for potential fallback",
				"cluster", cc.Name, "identityProvider", ref.Name,
				"fallbackPolicy", string(ref.FallbackPolicy))
			p.fallbackMu.Lock()
			p.fallbackCreds[cacheKey] = &fallbackCredentials{
				clientID:        idp.Spec.Keycloak.ClientID,
				clientSecretRef: &idp.Spec.Keycloak.ClientSecretRef,
			}
			p.resolvedSecretRefs[cacheKey] = []breakglassv1alpha1.SecretKeyReference{idp.Spec.Keycloak.ClientSecretRef}
			p.fallbackMu.Unlock()
		}
	} else if oidc.ClientSecretRef == nil && idp.Spec.Keycloak != nil {
		// No refresh token and no explicit client secret → use Keycloak SA
		p.log.Debugw("Using Keycloak service account credentials for OIDC auth",
			"cluster", cc.Name, "identityProvider", ref.Name)
		oidc.ClientID = idp.Spec.Keycloak.ClientID
		oidc.ClientSecretRef = &idp.Spec.Keycloak.ClientSecretRef
		p.fallbackMu.Lock()
		p.resolvedSecretRefs[cacheKey] = []breakglassv1alpha1.SecretKeyReference{idp.Spec.Keycloak.ClientSecretRef}
		p.fallbackMu.Unlock()
	}

	// Validate: at least one auth method must be available
	if oidc.RefreshTokenSecretRef == nil && oidc.ClientSecretRef == nil && (oidc.TokenExchange == nil || !oidc.TokenExchange.Enabled) {
		return nil, fmt.Errorf("no auth method available: specify refreshTokenSecretRef, clientSecretRef, or tokenExchange in oidcFromIdentityProvider, or ensure the IdentityProvider has Keycloak service account configured")
	}

	p.log.Debugw("Resolved OIDC config from IdentityProvider",
		"cluster", cc.Name,
		"identityProvider", ref.Name,
		"issuerURL", oidc.IssuerURL,
		"clientID", oidc.ClientID,
		"server", oidc.Server,
		"hasRefreshTokenSecretRef", oidc.RefreshTokenSecretRef != nil,
		"hasTokenExchange", oidc.TokenExchange != nil && oidc.TokenExchange.Enabled,
		"fallbackPolicy", string(oidc.FallbackPolicy))

	return oidc, nil
}

// ResolvedSecretRefs returns effective inherited Secret references captured
// while resolving this cluster's IdentityProvider. It avoids a second API read
// after the OIDC config has been built.
func (p *OIDCTokenProvider) ResolvedSecretRefs(namespace, clusterName string) []breakglassv1alpha1.SecretKeyReference {
	key := tokenCacheKey(namespace, clusterName)
	p.fallbackMu.RLock()
	refs := append([]breakglassv1alpha1.SecretKeyReference(nil), p.resolvedSecretRefs[key]...)
	p.fallbackMu.RUnlock()
	return refs
}

// The entry identifies one credential generation, even before its first grant succeeds.
func (p *OIDCTokenProvider) tokenEntry(namespace, clusterName string) *cachedToken {
	key := tokenCacheKey(namespace, clusterName)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tokens[key] == nil {
		p.tokens[key] = &cachedToken{}
	}
	return p.tokens[key]
}

func (p *OIDCTokenProvider) getToken(ctx context.Context, clusterName string, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string) (string, error) {
	return p.getTokenFor(ctx, clusterName, oidc, namespace, p.tokenEntry(namespace, clusterName))
}

// Flow: cache → refresh(cached RT) → refresh(secret RT) → evaluate fallback → token_exchange/client_credentials
func (p *OIDCTokenProvider) getTokenFor(ctx context.Context, clusterName string, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string, entry *cachedToken) (string, error) {
	key := tokenCacheKey(namespace, clusterName)
	p.mu.RLock()
	current := p.tokens[key] == entry
	accessToken, expiresAt, refreshToken, stored := entry.accessToken, entry.expiresAt, entry.refreshToken, entry.stored
	p.mu.RUnlock()
	if !current {
		return "", remoteclient.ErrSuperseded
	}

	// Return cached token if still valid (with buffer for proactive refresh)
	if time.Now().Add(TokenRefreshBuffer).Before(expiresAt) {
		p.log.Debugw("Using cached token", "cluster", clusterName, "namespace", namespace, "expiresAt", expiresAt)
		return accessToken, nil
	}

	finishRefresh := func(token *tokenResponse, consumed string, fromSecret *refreshTokenSource) (string, error) {
		// The write can trigger our own invalidation. A retired grant cannot
		// enter the cache, but the issuer may already have consumed its token.
		published := p.publishToken(key, entry, token, stored, fromSecret)
		if fromSecret != nil {
			stored = *fromSecret
		}
		if published || token.RefreshToken != consumed {
			p.persistRotatedRefreshToken(ctx, oidc, namespace, entry, published, token.RefreshToken, stored)
		}
		if !published {
			return "", remoteclient.ErrSuperseded
		}
		return token.AccessToken, nil
	}

	// Step 1: Try to refresh using cached refresh token if available
	if refreshToken != "" {
		p.log.Debugw("Attempting token refresh from cache", "cluster", clusterName, "namespace", namespace)
		token, err := p.refreshToken(ctx, oidc, refreshToken)
		if err == nil {
			p.log.Debugw("Token refreshed successfully from cache", "cluster", clusterName, "namespace", namespace, "expiresIn", token.ExpiresIn)
			return finishRefresh(token, refreshToken, nil)
		}
		p.log.Warnw("Cached refresh token failed, trying next auth method", "cluster", clusterName, "namespace", namespace, "error", err)
	}

	// Step 2: Try to refresh using offline refresh token from K8s Secret
	if oidc.RefreshTokenSecretRef != nil {
		token, source, err := p.refreshTokenFromSecret(ctx, oidc, namespace)
		if err == nil {
			p.log.Debugw("Token refreshed from secret", "cluster", clusterName, "namespace", namespace, "expiresIn", token.ExpiresIn)
			return finishRefresh(token, source.refreshToken, &source)
		}

		// Refresh from secret failed — evaluate fallback policy
		p.log.Warnw("Refresh token from secret failed", "cluster", clusterName, "namespace", namespace, "error", err)

		token, fallbackErr := p.evaluateFallback(ctx, clusterName, oidc, namespace, err)
		if token != nil {
			if !p.publishToken(key, entry, token, stored, &refreshTokenSource{}) {
				return "", remoteclient.ErrSuperseded
			}
			if errors.Is(fallbackErr, ErrDegradedAuth) {
				// Degraded auth: token is valid but using fallback credentials.
				// Propagate ErrDegradedAuth so callers (e.g., checker via
				// handleOIDCAuthError) can set the DegradedAuth condition.
				p.log.Warnw("Cluster operating in degraded auth mode",
					"cluster", clusterName, "namespace", namespace)
				return token.AccessToken, fallbackErr
			}
			return token.AccessToken, nil
		}
		if fallbackErr != nil {
			return "", fallbackErr
		}
	}

	// Step 3: Acquire new token via token exchange or client credentials
	var token *tokenResponse
	var err error

	if oidc.TokenExchange != nil && oidc.TokenExchange.Enabled {
		token, err = p.tokenExchangeFromSecret(ctx, oidc, namespace)
		if err != nil {
			return "", fmt.Errorf("token exchange flow failed: %w", err)
		}
	} else if oidc.ClientSecretRef != nil {
		token, err = p.clientCredentialsFlow(ctx, oidc)
		if err != nil {
			return "", fmt.Errorf("client credentials flow failed: %w", err)
		}
	} else {
		return "", fmt.Errorf("no auth method available: refresh token, token exchange, or client credentials required")
	}

	// Cache the token (including refresh token if provided)
	if !p.publishToken(key, entry, token, stored, &refreshTokenSource{}) {
		return "", remoteclient.ErrSuperseded
	}

	p.log.Debugw("Acquired OIDC token", "cluster", clusterName, "namespace", namespace, "expiresIn", token.ExpiresIn, "hasRefreshToken", token.RefreshToken != "")
	return token.AccessToken, nil
}

// refreshTokenFromSecret reads an offline refresh token from a K8s Secret and attempts
// to exchange it for a fresh access token. This is the primary flow for the refresh token
// auth mode — no client secret is required because the IDP's existing client is reused.
//
// Read order when rotatedRefreshTokenKey is configured:
//  1. Try the rotated key first (freshest token from a previous rotation)
//  2. Fall back to the original key (seed token, e.g. managed by Flux)
func (p *OIDCTokenProvider) refreshTokenFromSecret(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string) (*tokenResponse, refreshTokenSource, error) {
	source, _, err := p.readBestRefreshToken(ctx, oidc, namespace)
	if err != nil {
		return nil, source, fmt.Errorf("failed to read refresh token from secret: %w", err)
	}

	token, err := p.refreshToken(ctx, oidc, source.refreshToken)
	if err != nil {
		if isInvalidGrantError(err) {
			return nil, source, fmt.Errorf("%w: %w", ErrRefreshTokenExpired, err)
		}
		return nil, source, fmt.Errorf("refresh token exchange failed: %w", err)
	}

	return token, source, nil
}

// Select the rotated key or seed from a single Secret version.
func (p *OIDCTokenProvider) readBestRefreshToken(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string) (refreshTokenSource, *corev1.Secret, error) {
	secret, err := p.getTokenSecret(ctx, oidc.RefreshTokenSecretRef, namespace)
	if err != nil {
		return refreshTokenSource{}, nil, err
	}
	if oidc.RotatedRefreshTokenKey != "" {
		rotatedTok, err := tokenValue(secret, oidc.RotatedRefreshTokenKey)
		if err == nil && rotatedTok != "" {
			p.log.Debugw("Using rotated refresh token", "key", oidc.RotatedRefreshTokenKey)
			return refreshTokenSource{rotatedTok, secret.UID}, secret, nil
		}
		p.log.Debugw("Rotated refresh token key not found, falling back to original key",
			"rotatedKey", oidc.RotatedRefreshTokenKey, "error", err)
	}
	key := breakglassv1alpha1.ResolveSecretKey(oidc.RefreshTokenSecretRef, breakglassv1alpha1.DefaultRefreshTokenSecretKey)
	seed, err := tokenValue(secret, key)
	return refreshTokenSource{seed, secret.UID}, secret, err
}

// ApplyObject can create a deleted Secret or force ownership over a newer grant.
// Patch only the rotated key, and only while the Secret still holds the token
// this generation last read or wrote. That comparison survives failed writes:
// the next rotation stores its own token instead of leaving a consumed one.
// stored is only used for a grant that was not published to the cache.
func (p *OIDCTokenProvider) persistRotatedRefreshToken(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string, entry *cachedToken, published bool, newRefreshToken string, stored refreshTokenSource) {
	ref, key := oidc.RefreshTokenSecretRef, oidc.RotatedRefreshTokenKey
	if ref == nil || key == "" ||
		key == breakglassv1alpha1.ResolveSecretKey(ref, breakglassv1alpha1.DefaultRefreshTokenSecretKey) {
		return
	}
	if ref.Namespace != "" {
		namespace = ref.Namespace
	}
	secretKey := cacheKey(namespace, ref.Name)

	// The limit includes waiting for other writes, so they cannot add up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rotatedWriteTimeout)
	defer cancel()
	p.mu.Lock()
	for entry.pending != nil {
		pending := entry.pending
		p.mu.Unlock()
		select {
		case <-pending:
		case <-ctx.Done():
			p.log.Warnw("Failed to persist rotated refresh token, retrying at the next rotation",
				"secret", ref.Name, "namespace", namespace, "key", key, "error", ctx.Err())
			return
		}
		p.mu.Lock()
	}
	if published {
		// A concurrent rotation may already have replaced this one.
		newRefreshToken, stored = entry.refreshToken, entry.stored
	}
	if newRefreshToken == "" || stored.refreshToken == "" {
		p.mu.Unlock()
		return
	}
	done := make(chan struct{})
	entry.pending, entry.pendingSecret = done, secretKey
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		entry.pending = nil
		p.mu.Unlock()
		close(done)
	}()

	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current, secret, err := p.readBestRefreshToken(ctx, oidc, namespace)
		if err != nil {
			return err
		}
		if string(secret.Data[key]) == newRefreshToken {
			return nil
		}
		if current != stored || !secret.DeletionTimestamp.IsZero() {
			p.log.Warnw("Did not persist rotated refresh token because its Secret changed",
				"secret", secret.Name, "namespace", secret.Namespace, "key", key)
			return nil
		}
		before := secret.DeepCopy()
		secret.Data[key] = []byte(newRefreshToken)
		want := secret.DeepCopy()
		patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
		if err := p.k8s.Patch(ctx, secret, patch, client.FieldOwner(utils.FieldOwnerController)); err != nil {
			return err
		}
		p.mu.Lock()
		entry.stored = refreshTokenSource{newRefreshToken, secret.UID}
		// Admission may have changed another credential in the same Secret.
		if maps.EqualFunc(want.Data, secret.Data, bytes.Equal) {
			entry.writes = append(entry.writes, rotatedWrite{secretKey, secret.UID, before.ResourceVersion, secret.ResourceVersion})
			entry.writes = entry.writes[max(0, len(entry.writes)-maxRotatedWrites):]
		}
		p.mu.Unlock()
		p.log.Infow("Persisted rotated refresh token",
			"secret", secret.Name, "namespace", secret.Namespace, "key", key)
		return nil
	})
	if err != nil {
		p.log.Warnw("Failed to persist rotated refresh token, retrying at the next rotation",
			"secret", ref.Name, "namespace", namespace, "key", key, "error", err)
	}
}

// ownRotation reports whether this cluster's current generation made every
// change between two observed versions of a Secret, only to store its rotated
// refresh token. Another cluster's write does not count: it consumed the token
// this generation still holds. Unknown and external versions do not count.
func (p *OIDCTokenProvider) ownRotation(clusterKey, secretKey string, old, current *metav1.PartialObjectMetadata) bool {
	if p == nil || old == nil || old.UID == "" || old.UID != current.UID || !current.DeletionTimestamp.IsZero() {
		return false
	}
	p.mu.RLock()
	entry := p.tokens[clusterKey]
	if entry != nil && entry.pending != nil && entry.pendingSecret == secretKey {
		pending := entry.pending
		p.mu.RUnlock()
		<-pending
		p.mu.RLock()
	}
	defer p.mu.RUnlock()
	if entry == nil || p.tokens[clusterKey] != entry {
		return false
	}
	version := old.ResourceVersion
	for _, write := range entry.writes {
		if write.secret == secretKey && write.uid == current.UID && write.from == version {
			version = write.to
			if version == current.ResourceVersion {
				return true
			}
		}
	}
	return false
}

// builtFrom reports whether the cluster's current generation is known to use
// exactly these credential inputs.
func (p *OIDCTokenProvider) builtFrom(clusterKey string, inputs map[string]string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	entry := p.tokens[clusterKey]
	return entry != nil && entry.inputs != nil && maps.Equal(entry.inputs, inputs)
}

// startGeneration replaces the cluster's token. Its grants read the inputs
// later, so they never use older ones than recorded here.
func (p *OIDCTokenProvider) startGeneration(clusterKey string, inputs map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens[clusterKey] = &cachedToken{inputs: inputs}
}

// evaluateFallback handles the fallback logic when the primary refresh token flow fails.
// It evaluates the FallbackPolicy and either falls back to client_credentials or returns an error.
// For FallbackPolicyWarn, it returns both a valid token and ErrDegradedAuth so the caller
// can use the token while signalling the degraded state.
func (p *OIDCTokenProvider) evaluateFallback(ctx context.Context, clusterName string, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string, primaryErr error) (*tokenResponse, error) {
	policy := oidc.FallbackPolicy
	if policy == "" {
		policy = breakglassv1alpha1.FallbackPolicyNone
	}

	switch policy {
	case breakglassv1alpha1.FallbackPolicyNone:
		// Hard fail — no fallback. Propagate the primary error as-is; it is
		// already wrapped with ErrRefreshTokenExpired by refreshTokenFromSecret
		// when the failure is actually an expired/revoked refresh token.
		p.log.Errorw("Refresh token failed and fallbackPolicy=None, cluster is unreachable",
			"cluster", clusterName, "namespace", namespace, "error", primaryErr)
		return nil, primaryErr

	case breakglassv1alpha1.FallbackPolicyAuto:
		// Silent fallback to client_credentials
		fbOIDC := p.applyFallbackCredentials(oidc, namespace, clusterName)
		if fbOIDC.ClientSecretRef == nil {
			return nil, fmt.Errorf("%w: fallbackPolicy=Auto but no client credentials available for fallback: %w", ErrRefreshTokenExpired, primaryErr)
		}
		p.log.Warnw("Refresh token failed, silently falling back to client_credentials (fallbackPolicy=Auto)",
			"cluster", clusterName, "namespace", namespace)
		token, err := p.clientCredentialsFlow(ctx, fbOIDC)
		if err != nil {
			return nil, fmt.Errorf("fallback client_credentials flow also failed: %w", err)
		}
		return token, nil

	case breakglassv1alpha1.FallbackPolicyWarn:
		// Fallback with degraded auth warning
		fbOIDC := p.applyFallbackCredentials(oidc, namespace, clusterName)
		if fbOIDC.ClientSecretRef == nil {
			return nil, fmt.Errorf("%w: fallbackPolicy=Warn but no client credentials available for fallback: %w", ErrRefreshTokenExpired, primaryErr)
		}
		p.log.Warnw("Refresh token failed, falling back to client_credentials with degraded warning (fallbackPolicy=Warn)",
			"cluster", clusterName, "namespace", namespace)
		token, err := p.clientCredentialsFlow(ctx, fbOIDC)
		if err != nil {
			return nil, fmt.Errorf("fallback client_credentials flow also failed: %w", err)
		}
		// Signal degraded auth to the caller — the checker sets the DegradedAuth condition
		p.log.Warnw("Cluster is operating in degraded auth mode (using fallback credentials)",
			"cluster", clusterName, "namespace", namespace)
		return token, fmt.Errorf("%w: primary refresh token failed (%w), using fallback credentials", ErrDegradedAuth, primaryErr)

	default:
		return nil, fmt.Errorf("unknown fallback policy %q: %w", policy, primaryErr)
	}
}

// applyFallbackCredentials returns a deep copy of the OIDC config with fallback
// credentials applied (if available). If no fallback credentials are stored or the
// config already has a ClientSecretRef, the original config is returned as-is.
func (p *OIDCTokenProvider) applyFallbackCredentials(oidc *breakglassv1alpha1.OIDCAuthConfig, namespace, clusterName string) *breakglassv1alpha1.OIDCAuthConfig {
	if oidc.ClientSecretRef != nil {
		return oidc // already has explicit client credentials
	}
	cacheKey := tokenCacheKey(namespace, clusterName)
	p.fallbackMu.RLock()
	fb := p.fallbackCreds[cacheKey]
	p.fallbackMu.RUnlock()
	if fb == nil {
		return oidc // no fallback credentials available
	}
	// Deep copy to avoid mutating the primary OIDC config
	fbOIDC := oidc.DeepCopy()
	fbOIDC.ClientID = fb.clientID
	fbOIDC.ClientSecretRef = fb.clientSecretRef
	return fbOIDC
}

// isInvalidGrantError checks if an error indicates an expired or revoked refresh token.
// The OAuth 2.0 spec returns "invalid_grant" for expired/revoked refresh tokens.
func isInvalidGrantError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	return strings.Contains(errStr, "invalid_grant") ||
		strings.Contains(errStr, "Token is not active") ||
		strings.Contains(errStr, "Session not active") ||
		strings.Contains(errStr, "Refresh token expired")
}

// Invalidation detaches the entry. An in-flight grant must not recreate or overwrite it.
// stored is the Secret token the grant used, or nil for a refresh from the cache.
// It replaces entry.stored only if that is still what it was when the grant
// started: a slow grant must not undo what a faster one has written since. An
// empty value always applies, so that a fallback token is never written there.
func (p *OIDCTokenProvider) publishToken(key string, entry *cachedToken, token *tokenResponse, was refreshTokenSource, stored *refreshTokenSource) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tokens[key] != entry {
		return false
	}
	entry.accessToken = token.AccessToken
	entry.expiresAt = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)
	entry.refreshToken = token.RefreshToken
	if stored != nil && (stored.refreshToken == "" || entry.stored == was) {
		entry.stored = *stored
	}
	return true
}

func (p *OIDCTokenProvider) cacheTokenWithNamespace(namespace, clusterName string, token *tokenResponse) {
	p.publishToken(tokenCacheKey(namespace, clusterName), p.tokenEntry(namespace, clusterName), token, refreshTokenSource{}, &refreshTokenSource{})
}

// Deprecated: cacheToken stores a token in the cache using an empty namespace.
// Use cacheTokenWithNamespace instead for proper namespace isolation.
// This method is kept for backward compatibility and will be removed in v2.0.
// Migration: Replace `p.cacheToken(name, token)` with `p.cacheTokenWithNamespace(namespace, name, token)`.
func (p *OIDCTokenProvider) cacheToken(clusterName string, token *tokenResponse) {
	p.cacheTokenWithNamespace("", clusterName, token)
}

// refreshToken attempts to refresh an access token using a refresh token
func (p *OIDCTokenProvider) refreshToken(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, refreshTok string) (*tokenResponse, error) {
	// Discover token endpoint
	tokenEndpoint, err := p.discoverTokenEndpoint(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to discover token endpoint: %w", err)
	}

	// Build refresh token request
	data := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {oidc.ClientID},
		"refresh_token": {refreshTok},
	}

	// Get client secret if available (not required for public clients in refresh token flow)
	if oidc.ClientSecretRef != nil {
		clientSecret, err := p.getClientSecret(ctx, oidc)
		if err != nil {
			return nil, fmt.Errorf("failed to get client secret: %w", err)
		}
		data.Set("client_secret", clientSecret)
	}

	// Create HTTP client
	httpClient, err := p.createOIDCHTTPClient(oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	// Make request
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create refresh token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("refresh token request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readOIDCResponseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if err != nil {
			return nil, fmt.Errorf("refresh token request returned status %d: %s: %w", resp.StatusCode, string(body), err)
		}
		return nil, fmt.Errorf("refresh token request returned status %d: %s", resp.StatusCode, string(body))
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read refresh token response: %w", err)
	}

	var tokenResp tokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse refresh token response: %w", err)
	}

	// Some providers return the same refresh token, some return a new one
	// If no new refresh token, keep the old one
	if tokenResp.RefreshToken == "" {
		tokenResp.RefreshToken = refreshTok
	}

	return &tokenResp, nil
}

// clientCredentialsFlow performs the OAuth 2.0 client credentials flow
func (p *OIDCTokenProvider) clientCredentialsFlow(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig) (*tokenResponse, error) {
	// Discover token endpoint
	tokenEndpoint, err := p.discoverTokenEndpoint(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to discover token endpoint: %w", err)
	}

	// Get client secret
	clientSecret, err := p.getClientSecret(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to get client secret: %w", err)
	}

	// Build request
	data := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {oidc.ClientID},
		"client_secret": {clientSecret},
	}

	// Add audience if specified
	if oidc.Audience != "" {
		data.Set("audience", oidc.Audience)
	}

	// Add scopes
	scopes := []string{"openid"}
	scopes = append(scopes, oidc.Scopes...)
	data.Set("scope", strings.Join(scopes, " "))

	// Create HTTP client with TLS config for OIDC issuer
	httpClient, err := p.createOIDCHTTPClient(oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	// Make request
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readOIDCResponseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if err != nil {
			return nil, fmt.Errorf("token request returned status %d: %s: %w", resp.StatusCode, string(body), err)
		}
		return nil, fmt.Errorf("token request returned status %d: %s", resp.StatusCode, string(body))
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read token response: %w", err)
	}

	var tokenResp tokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}

	return &tokenResp, nil
}

// TokenExchangeFlow performs OAuth 2.0 token exchange (RFC 8693)
// This exchanges a subject token (e.g., user's token) for a new token scoped to the target cluster.
func (p *OIDCTokenProvider) TokenExchangeFlow(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, subjectToken string) (*tokenResponse, error) {
	if oidc.TokenExchange == nil || !oidc.TokenExchange.Enabled {
		return nil, fmt.Errorf("token exchange is not enabled")
	}

	// Discover token endpoint
	tokenEndpoint, err := p.discoverTokenEndpoint(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to discover token endpoint: %w", err)
	}

	// Get client secret
	clientSecret, err := p.getClientSecret(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to get client secret: %w", err)
	}

	// Build token exchange request
	subjectTokenType := oidc.TokenExchange.SubjectTokenType
	if subjectTokenType == "" {
		subjectTokenType = "urn:ietf:params:oauth:token-type:access_token"
	}

	requestedTokenType := oidc.TokenExchange.RequestedTokenType
	if requestedTokenType == "" {
		requestedTokenType = "urn:ietf:params:oauth:token-type:access_token"
	}

	data := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":            {oidc.ClientID},
		"client_secret":        {clientSecret},
		"subject_token":        {subjectToken},
		"subject_token_type":   {subjectTokenType},
		"requested_token_type": {requestedTokenType},
	}

	// Add audience if specified
	if oidc.Audience != "" {
		data.Set("audience", oidc.Audience)
	}

	// Add resource if specified
	if oidc.TokenExchange.Resource != "" {
		data.Set("resource", oidc.TokenExchange.Resource)
	}

	// Add scopes
	if len(oidc.Scopes) > 0 {
		data.Set("scope", strings.Join(oidc.Scopes, " "))
	}

	// Create HTTP client
	httpClient, err := p.createOIDCHTTPClient(oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	// Make request
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create token exchange request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readOIDCResponseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if err != nil {
			return nil, fmt.Errorf("token exchange returned status %d: %s: %w", resp.StatusCode, string(body), err)
		}
		return nil, fmt.Errorf("token exchange returned status %d: %s", resp.StatusCode, string(body))
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read token exchange response: %w", err)
	}

	var tokenResp tokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token exchange response: %w", err)
	}

	p.log.Debugw("Token exchange successful", "expiresIn", tokenResp.ExpiresIn)
	return &tokenResp, nil
}

// tokenExchangeFromSecret performs token exchange using a subject token from a Kubernetes secret.
// This is used when the controller needs to exchange a stored service token for a cluster-scoped token.
func (p *OIDCTokenProvider) tokenExchangeFromSecret(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, namespace string) (*tokenResponse, error) {
	if oidc.TokenExchange == nil || !oidc.TokenExchange.Enabled {
		return nil, fmt.Errorf("token exchange is not enabled")
	}

	if oidc.TokenExchange.SubjectTokenSecretRef == nil {
		return nil, fmt.Errorf("token exchange requires subjectTokenSecretRef when used for service authentication")
	}

	// Get subject token from secret
	subjectToken, err := p.getTokenFromSecret(ctx, oidc.TokenExchange.SubjectTokenSecretRef, namespace)
	if err != nil {
		return nil, fmt.Errorf("failed to get subject token from secret: %w", err)
	}

	// Get actor token if specified (for delegation scenarios)
	var actorToken string
	if oidc.TokenExchange.ActorTokenSecretRef != nil {
		actorToken, err = p.getTokenFromSecret(ctx, oidc.TokenExchange.ActorTokenSecretRef, namespace)
		if err != nil {
			return nil, fmt.Errorf("failed to get actor token from secret: %w", err)
		}
	}

	// Perform the token exchange
	return p.tokenExchangeWithActorToken(ctx, oidc, subjectToken, actorToken)
}

// tokenExchangeWithActorToken performs token exchange with optional actor token (RFC 8693)
func (p *OIDCTokenProvider) tokenExchangeWithActorToken(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig, subjectToken, actorToken string) (*tokenResponse, error) {
	// Discover token endpoint
	tokenEndpoint, err := p.discoverTokenEndpoint(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to discover token endpoint: %w", err)
	}

	// Get client secret
	clientSecret, err := p.getClientSecret(ctx, oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to get client secret: %w", err)
	}

	// Build token exchange request
	subjectTokenType := oidc.TokenExchange.SubjectTokenType
	if subjectTokenType == "" {
		subjectTokenType = "urn:ietf:params:oauth:token-type:access_token"
	}

	requestedTokenType := oidc.TokenExchange.RequestedTokenType
	if requestedTokenType == "" {
		requestedTokenType = "urn:ietf:params:oauth:token-type:access_token"
	}

	data := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":            {oidc.ClientID},
		"client_secret":        {clientSecret},
		"subject_token":        {subjectToken},
		"subject_token_type":   {subjectTokenType},
		"requested_token_type": {requestedTokenType},
	}

	// Add actor token if present (for delegation)
	if actorToken != "" {
		actorTokenType := "urn:ietf:params:oauth:token-type:access_token"
		if oidc.TokenExchange.ActorTokenType != "" {
			actorTokenType = oidc.TokenExchange.ActorTokenType
		}
		data.Set("actor_token", actorToken)
		data.Set("actor_token_type", actorTokenType)
	}

	// Add audience if specified
	if oidc.Audience != "" {
		data.Set("audience", oidc.Audience)
	}

	// Add resource if specified
	if oidc.TokenExchange.Resource != "" {
		data.Set("resource", oidc.TokenExchange.Resource)
	}

	// Add scopes
	if len(oidc.Scopes) > 0 {
		data.Set("scope", strings.Join(oidc.Scopes, " "))
	}

	// Create HTTP client
	httpClient, err := p.createOIDCHTTPClient(oidc)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %w", err)
	}

	// Make request
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create token exchange request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readOIDCResponseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if err != nil {
			return nil, fmt.Errorf("token exchange returned status %d: %s: %w", resp.StatusCode, string(body), err)
		}
		return nil, fmt.Errorf("token exchange returned status %d: %s", resp.StatusCode, string(body))
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read token exchange response: %w", err)
	}

	var tokenResp tokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token exchange response: %w", err)
	}

	p.log.Debugw("Token exchange with actor successful", "expiresIn", tokenResp.ExpiresIn, "hasActorToken", actorToken != "")
	return &tokenResp, nil
}

// getTokenFromSecret retrieves a token from a Kubernetes secret
func (p *OIDCTokenProvider) getTokenFromSecret(ctx context.Context, secretRef *breakglassv1alpha1.SecretKeyReference, namespace string) (string, error) {
	secret, err := p.getTokenSecret(ctx, secretRef, namespace)
	if err != nil {
		return "", err
	}
	return tokenValue(secret, breakglassv1alpha1.ResolveSecretKey(secretRef, breakglassv1alpha1.DefaultRefreshTokenSecretKey))
}

func (p *OIDCTokenProvider) getTokenSecret(ctx context.Context, secretRef *breakglassv1alpha1.SecretKeyReference, namespace string) (*corev1.Secret, error) {
	if secretRef == nil {
		return nil, fmt.Errorf("secret reference is nil")
	}

	ns := namespace
	if secretRef.Namespace != "" {
		ns = secretRef.Namespace
	}

	var secret corev1.Secret
	if err := p.k8s.Get(ctx, types.NamespacedName{
		Namespace: ns,
		Name:      secretRef.Name,
	}, &secret); err != nil {
		return nil, fmt.Errorf("failed to get secret %s/%s: %w", ns, secretRef.Name, err)
	}
	return &secret, nil
}

func tokenValue(secret *corev1.Secret, key string) (string, error) {
	tokenBytes, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("secret %s/%s does not contain key %q", secret.Namespace, secret.Name, key)
	}

	return strings.TrimSpace(string(tokenBytes)), nil
}

// discoverTokenEndpoint discovers the token endpoint from OIDC discovery
func (p *OIDCTokenProvider) discoverTokenEndpoint(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig) (string, error) {
	discoveryURL := strings.TrimSuffix(oidc.IssuerURL, "/") + "/.well-known/openid-configuration"

	httpClient, err := p.createOIDCHTTPClient(oidc)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return "", err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("OIDC discovery request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("OIDC discovery returned status %d", resp.StatusCode)
	}

	body, err := readOIDCResponseBody(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read OIDC discovery: %w", err)
	}

	var discovery oidcDiscovery
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&discovery); err != nil {
		return "", fmt.Errorf("failed to parse OIDC discovery: %w", err)
	}

	if discovery.TokenEndpoint == "" {
		return "", fmt.Errorf("OIDC discovery missing token_endpoint")
	}

	// Validate the discovered token_endpoint to prevent SSRF and token leakage
	if !isValidTokenEndpointURL(discovery.TokenEndpoint) {
		return "", fmt.Errorf("OIDC discovery returned invalid token_endpoint: %s", discovery.TokenEndpoint)
	}
	if !tokenEndpointHostMatchesIssuer(discovery.TokenEndpoint, oidc.IssuerURL) {
		return "", fmt.Errorf("OIDC discovery returned token_endpoint with mismatched host: %s (expected origin matching %s)", discovery.TokenEndpoint, oidc.IssuerURL)
	}

	return discovery.TokenEndpoint, nil
}

func isValidTokenEndpointURL(tokenURL string) bool {
	if len(tokenURL) == 0 || len(tokenURL) > 512 {
		return false
	}
	u, err := url.Parse(tokenURL)
	if err != nil {
		return false
	}
	if u.Host == "" {
		return false
	}
	if u.Fragment != "" || u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return isLoopbackHost(u.Hostname())
	default:
		return false
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func tokenEndpointHostMatchesIssuer(tokenURL, issuerURL string) bool {
	tURL, err := url.Parse(tokenURL)
	if err != nil {
		return false
	}
	iURL, err := url.Parse(issuerURL)
	if err != nil || !iURL.IsAbs() {
		return false
	}
	if !strings.EqualFold(tURL.Hostname(), iURL.Hostname()) {
		return false
	}
	if !strings.EqualFold(tURL.Scheme, iURL.Scheme) {
		return false
	}
	tPort := tURL.Port()
	if tPort == "" {
		tPort = defaultPortForScheme(tURL.Scheme)
	}
	iPort := iURL.Port()
	if iPort == "" {
		iPort = defaultPortForScheme(iURL.Scheme)
	}
	return tPort == iPort
}

func defaultPortForScheme(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

// getClientSecret retrieves the client secret from the referenced secret
func (p *OIDCTokenProvider) getClientSecret(ctx context.Context, oidc *breakglassv1alpha1.OIDCAuthConfig) (string, error) {
	if oidc.ClientSecretRef == nil {
		return "", fmt.Errorf("clientSecretRef is required for client credentials flow")
	}

	var secret corev1.Secret
	if err := p.k8s.Get(ctx, types.NamespacedName{
		Name:      oidc.ClientSecretRef.Name,
		Namespace: oidc.ClientSecretRef.Namespace,
	}, &secret); err != nil {
		return "", fmt.Errorf("failed to get client secret: %w", err)
	}

	key := breakglassv1alpha1.ResolveSecretKey(oidc.ClientSecretRef, breakglassv1alpha1.DefaultSecretKey)

	secretData, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("secret %s/%s missing key %s", oidc.ClientSecretRef.Namespace, oidc.ClientSecretRef.Name, key)
	}

	return string(secretData), nil
}

// createOIDCHTTPClient creates an HTTP client for OIDC requests with appropriate TLS config.
// It supports:
// 1. InsecureSkipTLSVerify - skip all TLS verification (not recommended)
// 2. Explicit CertificateAuthority - use provided CA
// 3. TOFU (Trust On First Use) - auto-discover and cache CA on first connection to the issuer
func (p *OIDCTokenProvider) createOIDCHTTPClient(oidc *breakglassv1alpha1.OIDCAuthConfig) (*http.Client, error) {
	cacheKey := p.oidcHTTPClientCacheKey(oidc)
	p.httpMu.RLock()
	if client := p.httpClients[cacheKey]; client != nil {
		p.httpMu.RUnlock()
		return client, nil
	}
	p.httpMu.RUnlock()

	transport := &http.Transport{}

	if oidc.InsecureSkipTLSVerify {
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- user explicitly requested insecure TLS verification
		}
	} else if oidc.CertificateAuthority != "" {
		roots := x509.NewCertPool()
		if ok := roots.AppendCertsFromPEM([]byte(oidc.CertificateAuthority)); !ok {
			return nil, fmt.Errorf("failed to parse certificateAuthority")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	} else if oidc.AllowTOFU {
		// Check if we have a cached TOFU CA for this issuer
		issuerKey := oidc.IssuerURL
		p.issuerTOFUMu.RLock()
		cachedCA, hasCachedCA := p.issuerTOFUCAs[issuerKey]
		p.issuerTOFUMu.RUnlock()

		if hasCachedCA {
			roots := x509.NewCertPool()
			if ok := roots.AppendCertsFromPEM(cachedCA); ok {
				transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
				p.log.Debugw("Using cached TOFU CA for OIDC issuer", "issuer", issuerKey)
			}
		} else {
			// Perform TOFU for the OIDC issuer with a short timeout to avoid blocking requests
			tofuCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ca, err := p.performTOFU(tofuCtx, oidc.IssuerURL)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("TOFU failed for OIDC issuer %s: %w", issuerKey, err)
			}
			// Cache the CA
			p.issuerTOFUMu.Lock()
			p.issuerTOFUCAs[issuerKey] = ca
			p.issuerTOFUMu.Unlock()

			roots := x509.NewCertPool()
			if ok := roots.AppendCertsFromPEM(ca); ok {
				transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
				p.log.Infow("TOFU: captured and cached OIDC issuer CA", "issuer", issuerKey)
			}
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		// OIDC discovery and token grants must never replay credentials to a
		// redirect target, even when the endpoint returns 307/308.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if cacheKey != "" {
		p.httpMu.Lock()
		p.httpClients[cacheKey] = client
		p.httpMu.Unlock()
	}
	return client, nil
}

// configureTLS configures TLS for the cluster API server connection.
// It supports:
// 1. Explicit CA from caSecretRef
// 2. TOFU (Trust On First Use) - auto-discover and cache CA on first connection
// 3. Insecure skip verify (not recommended)
func (p *OIDCTokenProvider) configureTLS(ctx context.Context, cfg *rest.Config, oidc *breakglassv1alpha1.OIDCAuthConfig) error {
	clusterName := oidc.Server // Use API server URL as key for TOFU cache

	// 0. Handle insecure skip verify first
	if oidc.InsecureSkipTLSVerify {
		cfg.TLSClientConfig.Insecure = true
		p.log.Warnw("InsecureSkipTLSVerify enabled for cluster connection - NOT recommended for production",
			"cluster", clusterName)
		return nil
	}

	// 1. Check for explicit CA in secret
	if oidc.CASecretRef != nil {
		var secret corev1.Secret
		if err := p.k8s.Get(ctx, types.NamespacedName{
			Name:      oidc.CASecretRef.Name,
			Namespace: oidc.CASecretRef.Namespace,
		}, &secret); err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("failed to get cluster CA secret: %w", err)
			}
			// Secret doesn't exist yet, will try TOFU
			p.log.Debugw("CA secret not found, will attempt TOFU", "cluster", clusterName)
		} else {
			secretName := fmt.Sprintf("%s/%s", oidc.CASecretRef.Namespace, oidc.CASecretRef.Name)
			ca, key, legacy := ReadPinnedCA(&secret, oidc.CASecretRef)
			if len(ca) > 0 {
				if legacy {
					p.log.Warnw("Loaded pinned cluster CA from the legacy secret key; it will be migrated "+
						"to the canonical key on the next TOFU write. Set caSecretRef.key explicitly to pin it.",
						"cluster", clusterName, "secret", secretName,
						"legacyKey", key, "canonicalKey", breakglassv1alpha1.DefaultCASecretKey)
				} else {
					p.log.Debugw("Loaded cluster CA from secret", "cluster", clusterName,
						"secret", secretName, "key", key)
				}
				cfg.TLSClientConfig.CAData = ca
				// Seed the in-memory TOFU cache from the persisted pin so that a
				// later reconnect compares against it instead of re-bootstrapping.
				if oidc.AllowTOFU {
					p.tofuMu.Lock()
					if _, cached := p.tofuCAs[clusterName]; !cached {
						p.tofuCAs[clusterName] = ca
					}
					p.tofuMu.Unlock()
				}
				return nil
			}
			p.log.Warnw("Cluster CA secret key missing or empty; will attempt TOFU", "cluster", clusterName,
				"secret", secretName,
				"key", breakglassv1alpha1.ResolveSecretKey(oidc.CASecretRef, breakglassv1alpha1.DefaultCASecretKey))
		}
	}

	if !oidc.AllowTOFU {
		// No explicit CA and TOFU disabled: rely on system trust store
		p.log.Debugw("No CA configured and TOFU disabled; using system trust store", "cluster", clusterName)
		return nil
	}

	// 2. Check TOFU cache
	p.tofuMu.RLock()
	cachedCA, hasCachedCA := p.tofuCAs[clusterName]
	p.tofuMu.RUnlock()

	if hasCachedCA {
		cfg.TLSClientConfig.CAData = cachedCA
		p.log.Debugw("Using cached TOFU CA for cluster", "cluster", clusterName)
		return nil
	}

	// 3. Perform TOFU - connect to API server and capture the CA certificate
	ca, err := p.performTOFU(ctx, oidc.Server)
	if err != nil {
		return fmt.Errorf("TOFU failed for cluster %s: %w", clusterName, err)
	}

	// Validate the captured CA against the persisted pin BEFORE publishing it to
	// the shared cache. p.tofuCAs is read by every concurrent configureTLS call,
	// so caching first and deleting on mismatch would leave a window in which
	// another goroutine could observe and use a CA that contradicts the pin —
	// exactly the MITM the pin exists to detect.
	if oidc.CASecretRef != nil {
		if err := p.persistTOFUCA(ctx, oidc.CASecretRef, ca); err != nil {
			if errors.Is(err, ErrTOFUPinMismatch) {
				// A CA that contradicts the persisted pin is treated as an
				// active MITM, not as a rotation. The CA was never cached, so
				// the next attempt re-reads the pin. Fail loudly.
				p.log.Errorw("TOFU CA pin mismatch: refusing to re-pin a different CA for cluster",
					"cluster", clusterName,
					"secret", fmt.Sprintf("%s/%s", oidc.CASecretRef.Namespace, oidc.CASecretRef.Name),
					"error", err)
				return fmt.Errorf("TOFU failed for cluster %s: %w", clusterName, err)
			}
			// Any other failure (API error, conflict, RBAC) is transient and does
			// not contradict the pin, so the captured CA is still usable.
			p.log.Warnw("Failed to persist TOFU CA to secret", "cluster", clusterName, "error", err)
		} else {
			p.log.Infow("Persisted TOFU CA to secret", "cluster", clusterName,
				"secret", fmt.Sprintf("%s/%s", oidc.CASecretRef.Namespace, oidc.CASecretRef.Name))
		}
	}

	// The CA is now known not to contradict the pin: publish it.
	p.tofuMu.Lock()
	p.tofuCAs[clusterName] = ca
	p.tofuMu.Unlock()

	// Set the CA for this connection
	cfg.TLSClientConfig.CAData = ca
	p.log.Infow("TOFU: captured CA for cluster", "cluster", clusterName)

	return nil
}

func (p *OIDCTokenProvider) oidcHTTPClientCacheKey(oidc *breakglassv1alpha1.OIDCAuthConfig) string {
	if oidc == nil {
		return ""
	}
	var caHash string
	if oidc.CertificateAuthority != "" {
		sum := sha256.Sum256([]byte(oidc.CertificateAuthority))
		caHash = hex.EncodeToString(sum[:])
	}
	return fmt.Sprintf("%s|ca=%s|insecure=%t|tofu=%t", oidc.IssuerURL, caHash, oidc.InsecureSkipTLSVerify, oidc.AllowTOFU)
}

// performTOFU performs Trust On First Use for the API server certificate.
// It opens a bounded TLS handshake, captures the presented certificate chain,
// and returns the CA when the only verification failure is an unknown/private CA.
//
// Security Note - trust bootstrap:
// Trust On First Use (TOFU) has to connect to an API server whose CA is not
// trusted yet. That first connection is constrained to HTTPS URLs, checks the
// presented certificate host name and validity period, logs the trusted CA
// fingerprint, and stores the CA for fully verified future connections.
//
// The initial handshake uses Go's normal verifier and allows one
// trust-bootstrap verification failure because:
//  1. TOFU by definition connects to a server whose CA is not yet trusted
//  2. Go returns the presented certificate chain in CertificateVerificationError
//  3. After first use, the captured CA is stored and all subsequent connections are fully verified
func (p *OIDCTokenProvider) performTOFU(ctx context.Context, apiServerURL string) ([]byte, error) {
	u, err := url.Parse(apiServerURL)
	if err != nil {
		return nil, fmt.Errorf("invalid API server URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("TOFU requires an https API server URL")
	}
	hostname := u.Hostname()
	if hostname == "" {
		return nil, fmt.Errorf("TOFU requires an API server hostname")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	host := net.JoinHostPort(hostname, port)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: hostname,
	}

	// Create a dialer that respects the context
	dialer := &net.Dialer{Timeout: 10 * time.Second}

	// Connect with custom verification callback, respecting the context
	netConn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to API server for TOFU: %w", err)
	}

	// Upgrade to TLS
	conn := tls.Client(netConn, tlsConfig)
	defer func() { _ = conn.Close() }()

	// Bound the TLS handshake even when callers pass a context without a
	// deadline. DialContext only covers the TCP connect; a peer can still accept
	// the socket and then never complete TLS.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(tofuHandshakeTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("failed to set connection deadline: %w", err)
	}
	var peerCertificates []*x509.Certificate
	if err := conn.Handshake(); err != nil {
		var verificationErr *tls.CertificateVerificationError
		if !errors.As(err, &verificationErr) || !isTOFUTrustBootstrapError(verificationErr.Err) {
			return nil, fmt.Errorf("TLS handshake failed for TOFU: %w", err)
		}
		peerCertificates = verificationErr.UnverifiedCertificates
	} else {
		peerCertificates = conn.ConnectionState().PeerCertificates
	}
	if len(peerCertificates) == 0 {
		return nil, fmt.Errorf("no certificates presented by API server")
	}

	return p.captureTOFUCA(apiServerURL, hostname, peerCertificates)
}

func isTOFUTrustBootstrapError(err error) bool {
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}

	// Go may report some locally generated self-signed certificates as
	// CertificateInvalidError with "certificate is not trusted" instead of
	// exposing UnknownAuthorityError through errors.As. Treat only that trust
	// bootstrap failure as acceptable; hostname and validity errors are still
	// rejected by captureTOFUCA below.
	return strings.Contains(err.Error(), "not trusted") || strings.Contains(err.Error(), "unknown authority")
}

func (p *OIDCTokenProvider) captureTOFUCA(apiServerURL, hostname string, peerCertificates []*x509.Certificate) ([]byte, error) {
	leaf := peerCertificates[0]

	if err := leaf.VerifyHostname(hostname); err != nil {
		return nil, fmt.Errorf("TOFU hostname verification failed: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("TOFU certificate is not currently valid")
	}

	var caCert *x509.Certificate
	for i := len(peerCertificates) - 1; i >= 0; i-- {
		cert := peerCertificates[i]
		if cert.IsCA || cert.Subject.String() == cert.Issuer.String() {
			caCert = cert
			break
		}
	}
	if caCert == nil {
		caCert = leaf
	}

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caCert.Raw,
	})

	fingerprint := sha256.Sum256(caCert.Raw)
	p.log.Infow("TOFU: Trusting API server certificate",
		"apiServer", apiServerURL,
		"subject", caCert.Subject.String(),
		"issuer", caCert.Issuer.String(),
		"fingerprint", hex.EncodeToString(fingerprint[:]),
		"notBefore", caCert.NotBefore,
		"notAfter", caCert.NotAfter,
	)

	return caPEM, nil
}

// caPinKeys returns every data key a CA read may resolve to for secretRef.
// An explicit key is authoritative and is the only key considered.
func caPinKeys(secretRef *breakglassv1alpha1.SecretKeyReference) []string {
	if secretRef != nil && secretRef.Key != "" {
		return []string{secretRef.Key}
	}
	return []string{breakglassv1alpha1.DefaultCASecretKey, breakglassv1alpha1.LegacyCASecretKey}
}

// ReadPinnedCA returns the pinned CA stored in secret for secretRef, the data key
// it was read from, and whether that key was the legacy read key.
//
// Resolution order:
//  1. An explicitly configured caSecretRef.key — honoured exactly, no fallback.
//  2. The canonical default key ("ca.crt"), which is what TOFU writes.
//  3. The legacy default read key ("value"), for clusters provisioned while
//     configureTLS read that key. Flagged so callers can migrate and warn.
//
// Returns a nil slice when no pin is present.
func ReadPinnedCA(secret *corev1.Secret, secretRef *breakglassv1alpha1.SecretKeyReference) (ca []byte, key string, legacy bool) {
	if secret == nil || secretRef == nil {
		return nil, "", false
	}
	if secretRef.Key != "" {
		if data := secret.Data[secretRef.Key]; len(data) > 0 {
			return data, secretRef.Key, false
		}
		// An explicit key must not silently fall back to another key: doing so
		// would trust material the operator did not point at.
		return nil, secretRef.Key, false
	}
	if data := secret.Data[breakglassv1alpha1.DefaultCASecretKey]; len(data) > 0 {
		return data, breakglassv1alpha1.DefaultCASecretKey, false
	}
	if data := secret.Data[breakglassv1alpha1.LegacyCASecretKey]; len(data) > 0 {
		return data, breakglassv1alpha1.LegacyCASecretKey, true
	}
	return nil, breakglassv1alpha1.DefaultCASecretKey, false
}

// tofuCALabels and tofuCAAnnotations mark a Secret that holds a TOFU-pinned CA,
// so operators can locate and audit pinned CAs with a label selector.
func tofuCALabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by":          "breakglass",
		"breakglass.t-caas.telekom.com/tofu-ca": "true",
	}
}

func tofuCAAnnotations() map[string]string {
	return map[string]string{
		"breakglass.t-caas.telekom.com/tofu-timestamp": time.Now().UTC().Format(time.RFC3339),
	}
}

// persistTOFUCA saves the discovered CA certificate to the referenced secret.
//
// The write key is resolved with the same defaults as [ReadPinnedCA], so a CA
// captured by TOFU is guaranteed to be found again by the next read. When the
// secret already holds a different CA under the canonical or legacy key the
// write is refused with [ErrTOFUPinMismatch]: silently re-pinning would defeat
// the entire point of Trust On First Use.
//
// The mismatch check and the write MUST be atomic. A plain read-compare-apply is
// a TOCTOU race: another replica can pin a different CA in between, and a
// server-side apply carries no resourceVersion precondition, so it would happily
// overwrite that pin without ever reporting a mismatch. Instead the write is an
// optimistic-concurrency Update carrying the resourceVersion the comparison was
// made against — if anything changed the Secret in the meantime the API server
// rejects it with a conflict, and RetryOnConflict re-runs the whole
// read-compare-write so the mismatch is evaluated against the current state. A
// missing Secret is created with Create, which fails with AlreadyExists if
// another replica wins the race, and that is likewise retried.
func (p *OIDCTokenProvider) persistTOFUCA(ctx context.Context, secretRef *breakglassv1alpha1.SecretKeyReference, caPEM []byte) error {
	key := breakglassv1alpha1.ResolveSecretKey(secretRef, breakglassv1alpha1.DefaultCASecretKey)
	name := types.NamespacedName{Name: secretRef.Name, Namespace: secretRef.Namespace}

	// Treat AlreadyExists like a conflict: it means a concurrent creator won, so
	// re-reading and re-comparing is exactly the right recovery.
	isRetryable := func(err error) bool {
		return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err)
	}

	return retry.OnError(retry.DefaultRetry, isRetryable, func() error {
		var existing corev1.Secret
		if err := p.k8s.Get(ctx, name, &existing); err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("failed to read cluster CA secret before pinning: %w", err)
			}
			// No Secret yet: create it. Create fails with AlreadyExists if another
			// replica created it first, which the retry re-evaluates.
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:        secretRef.Name,
					Namespace:   secretRef.Namespace,
					Labels:      tofuCALabels(),
					Annotations: tofuCAAnnotations(),
				},
				Type: corev1.SecretTypeOpaque,
				Data: map[string][]byte{key: caPEM},
			}
			if err := p.k8s.Create(ctx, secret); err != nil {
				if isRetryable(err) {
					return err
				}
				return fmt.Errorf("failed to create cluster CA secret while pinning: %w", err)
			}
			return nil
		}

		// Compare against every key a read could resolve to, not just the write
		// key: a pin left under the legacy key must still block a re-pin.
		for _, pinnedKey := range caPinKeys(secretRef) {
			pinned := existing.Data[pinnedKey]
			if len(pinned) > 0 && !bytes.Equal(pinned, caPEM) {
				return fmt.Errorf("%w: secret %s/%s key %q holds a different CA than the one presented by the server",
					ErrTOFUPinMismatch, secretRef.Namespace, secretRef.Name, pinnedKey)
			}
		}

		// Mutate the object we just compared, so the Update carries its
		// resourceVersion and fails with a conflict if the Secret changed.
		if existing.Data == nil {
			existing.Data = map[string][]byte{}
		}
		existing.Data[key] = caPEM
		if existing.Labels == nil {
			existing.Labels = map[string]string{}
		}
		for k, v := range tofuCALabels() {
			existing.Labels[k] = v
		}
		if existing.Annotations == nil {
			existing.Annotations = map[string]string{}
		}
		for k, v := range tofuCAAnnotations() {
			existing.Annotations[k] = v
		}

		if err := p.k8s.Update(ctx, &existing); err != nil {
			if isRetryable(err) {
				return err
			}
			return fmt.Errorf("failed to pin cluster CA to secret: %w", err)
		}
		return nil
	})
}

// InvalidateTOFU removes a cached TOFU CA for the specified cluster
func (p *OIDCTokenProvider) InvalidateTOFU(apiServerURL string) {
	p.tofuMu.Lock()
	delete(p.tofuCAs, apiServerURL)
	p.tofuMu.Unlock()
}

// Invalidate removes a cached token and fallback credentials for the specified namespace/cluster combination.
// Callers must provide the namespace to avoid cross-namespace collisions.
func (p *OIDCTokenProvider) Invalidate(namespace, clusterName string) {
	cacheKey := tokenCacheKey(namespace, clusterName)
	p.mu.Lock()
	delete(p.tokens, cacheKey)
	p.mu.Unlock()
	p.fallbackMu.Lock()
	delete(p.fallbackCreds, cacheKey)
	delete(p.resolvedSecretRefs, cacheKey)
	p.fallbackMu.Unlock()
}

// InvalidateAll removes all cached tokens and fallback credentials
func (p *OIDCTokenProvider) InvalidateAll() {
	p.mu.Lock()
	p.tokens = make(map[string]*cachedToken)
	p.mu.Unlock()
	p.fallbackMu.Lock()
	p.fallbackCreds = make(map[string]*fallbackCredentials)
	p.resolvedSecretRefs = make(map[string][]breakglassv1alpha1.SecretKeyReference)
	p.fallbackMu.Unlock()
}
