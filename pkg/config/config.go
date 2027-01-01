package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"gopkg.in/yaml.v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apiserver/pkg/apis/apiserver"
)

// CachedLoader provides thread-safe cached access to config with automatic reload on file change.
// This avoids reading the config file from disk on every request.
type CachedLoader struct {
	path        string
	mu          sync.RWMutex
	config      Config
	lastModTime time.Time
	lastCheck   time.Time
	checkEvery  time.Duration // how often to stat the file (default: 5s)
}

// NewCachedLoader creates a new cached config loader for the given path.
// The loader will check for file modifications at most once per checkInterval.
func NewCachedLoader(path string, checkInterval time.Duration) *CachedLoader {
	if checkInterval <= 0 {
		checkInterval = 5 * time.Second
	}
	return &CachedLoader{
		path:       path,
		checkEvery: checkInterval,
	}
}

// Get returns the cached config, reloading from disk only if the file has been modified.
// This is safe for concurrent use.
func (cl *CachedLoader) Get() (Config, error) {
	cl.mu.RLock()
	// Fast path: if we checked recently, return cached config
	if time.Since(cl.lastCheck) < cl.checkEvery && !cl.lastModTime.IsZero() {
		cfg := cl.config
		cl.mu.RUnlock()
		return cfg, nil
	}
	cl.mu.RUnlock()

	// Slow path: check if file was modified
	cl.mu.Lock()
	defer cl.mu.Unlock()

	// Double-check after acquiring write lock
	if time.Since(cl.lastCheck) < cl.checkEvery && !cl.lastModTime.IsZero() {
		return cl.config, nil
	}

	// Stat the file to check modification time
	info, err := os.Stat(cl.path)
	if err != nil {
		// If file doesn't exist but we have a cached config, return it
		if !cl.lastModTime.IsZero() {
			cl.lastCheck = time.Now()
			return cl.config, nil
		}
		return Config{}, fmt.Errorf("config file stat error: %w", err)
	}

	cl.lastCheck = time.Now()

	// If file hasn't changed, return cached config
	if info.ModTime().Equal(cl.lastModTime) {
		return cl.config, nil
	}

	// File changed, reload
	cfg, err := Load(cl.path)
	if err != nil {
		// On error, keep returning old config if we have one
		if !cl.lastModTime.IsZero() {
			return cl.config, nil
		}
		return Config{}, err
	}

	cl.config = cfg
	cl.lastModTime = info.ModTime()
	return cl.config, nil
}

// IdentityProviderConfig represents the runtime identity provider configuration
// loaded from IdentityProvider CRD resources
type IdentityProviderConfig struct {
	UserIdentifierPrefix string
	// UserIdentifierClaim is the provider default claim used for Kubernetes
	// username construction when a target cluster has no override.
	UserIdentifierClaim string
	// KubernetesIdentity is the kube-apiserver-compatible structured JWT policy.
	KubernetesIdentity *apiserver.JWTAuthenticator

	// Name is the name of the IdentityProvider CRD resource (metadata.name)
	// Used to reference this IDP in ClusterConfig and BreakglassEscalation specs
	Name string

	// Issuer is the OIDC issuer URL (must match the 'iss' claim in JWT tokens)
	// Used to identify which IDP authenticated a user based on their JWT
	Issuer string

	// Type is the provider type (OIDC, Keycloak, LDAP, AzureAD)
	Type string

	// Authority/URL for OIDC and other endpoint-based providers
	Authority string

	// ClientID for OIDC and Keycloak
	ClientID string

	// ExpectedAudience is the expected JWT audience claim value.
	// The auth middleware validates the aud claim against this value for
	// CRD-backed identity providers.
	ExpectedAudience string
	// Audiences contains all accepted JWT audiences, including ExpectedAudience.
	Audiences []string
	// SupportedSigningAlgs restricts JWT signature algorithms when configured.
	SupportedSigningAlgs []string
	// DiscoveryURL overrides the issuer's OIDC discovery endpoint.
	DiscoveryURL string
	// JWKSURL overrides discovery with a directly configured JWKS endpoint.
	JWKSURL string

	// ClientSecret for Keycloak (loaded from secret reference)
	ClientSecret string

	// CertificateAuthority contains a PEM encoded CA certificate for TLS validation
	// Loaded from spec.oidc.certificateAuthority
	CertificateAuthority string

	// InsecureSkipVerify is loaded for backwards compatibility. Admission and
	// runtime auth/OIDC proxy/group sync paths reject it. Configure
	// CertificateAuthority.
	InsecureSkipVerify bool

	// Other provider-specific fields (BaseURL for Keycloak, etc.)
	Keycloak *KeycloakRuntimeConfig

	// Raw provider config for extensibility
	RawConfig interface{}
}

// KeycloakRuntimeConfig is Keycloak-specific runtime configuration
type KeycloakRuntimeConfig struct {
	BaseURL             string
	Realm               string
	ClientID            string
	ClientSecret        string
	ServiceAccountToken string
	CacheTTL            string
	RequestTimeout      string
	// InsecureSkipVerify is loaded for backwards compatibility. Admission and
	// runtime auth/OIDC proxy/group sync paths reject it. Configure
	// CertificateAuthority.
	InsecureSkipVerify   bool
	CertificateAuthority string
}

type Frontend struct {
	BaseURL string `yaml:"baseURL"`
	// BrandingName optionally overrides the UI product name shown in the frontend
	// e.g. "Platform Breakglass". If empty, the frontend may use a hardcoded
	// default or its own placeholder.
	BrandingName string `yaml:"brandingName"`
	// UIFlavour optionally specifies the UI theme/flavour at runtime (e.g. "telekom", "oss", "neutral").
	// If empty, defaults to "oss". This allows the UI appearance to be configured server-side
	// without requiring a rebuild.
	UIFlavour string `yaml:"uiFlavour"`
	// MonitorSession makes the UI watch the identity provider session through
	// the OIDC check_session_iframe and sign out when that session ends.
	// Defaults to true. Set it to false to restore the previous behaviour, in
	// which the UI session lasts until the access token expires. Transitional
	// opt-out.
	MonitorSession *bool `yaml:"monitorSession,omitempty"`
}

// SessionMonitoringEnabled reports whether the UI monitors the identity
// provider session. Unset means enabled.
func (f Frontend) SessionMonitoringEnabled() bool {
	return f.MonitorSession == nil || *f.MonitorSession
}

type Server struct {
	ListenAddress  string   `yaml:"listenAddress"`
	TLSCertFile    string   `yaml:"tlsCertFile"`
	TLSKeyFile     string   `yaml:"tlsKeyFile"`
	TrustedProxies []string `yaml:"trustedProxies"` // IPs/CIDRS to trust for X-Forwarded-For headers (e.g., ["10.0.0.0/8", "127.0.0.1"])
	AllowedOrigins []string `yaml:"allowedOrigins"` // Explicit list of origins permitted for credentialed browser calls
	// ClientCAFile is a PEM bundle of CAs that sign accepted client
	// certificates. Required for clientAuth verifyIfGiven and require.
	// Re-read while the server runs unless TLSReloadDisabled is set.
	// +optional
	ClientCAFile string `yaml:"clientCAFile,omitempty"`
	// ClientAuth selects the TLS client-certificate policy: none (default),
	// request, verifyIfGiven or require. Only applies when HTTPS is enabled.
	// +optional
	ClientAuth string `yaml:"clientAuth,omitempty"`
	// TLSReloadDisabled restores the previous behaviour of reading
	// TLSCertFile, TLSKeyFile and ClientCAFile once at startup. By default
	// the server re-reads them when they change. Transitional opt-out; it
	// will be removed in a future release.
	// +optional
	TLSReloadDisabled bool `yaml:"tlsReloadDisabled,omitempty"`
	// TLSAcceptPlainHTTP makes the HTTPS listener at ListenAddress serve
	// plain HTTP as well: a connection whose first byte does not start a TLS
	// handshake is served without TLS. It lets a proxy in front of the
	// server move from HTTP to HTTPS without failed requests; turn it off
	// when the move is done. Needs TLSCertFile and TLSKeyFile and no client
	// certificate policy. The dedicated webhook listener never accepts plain
	// HTTP.
	// +optional
	TLSAcceptPlainHTTP bool `yaml:"tlsAcceptPlainHTTP,omitempty"`
	// Webhook optionally serves the SubjectAccessReview authorization webhook
	// on a dedicated mTLS listener. Empty Webhook.ListenAddress keeps the
	// webhook on ListenAddress only.
	// +optional
	Webhook ServerWebhook `yaml:"webhook,omitempty"`
	// HardenedIDPHints when true, prevents disclosure of available identity providers in error messages.
	// Default: true (hardened) unless explicitly set to false in config.
	// +optional
	HardenedIDPHints *bool `yaml:"hardenedIDPHints"`

	// Timeouts configures HTTP server timeouts.
	// All values are Go duration strings (e.g. "30s", "2m", "1h").
	// When omitted, sensible production defaults are applied automatically.
	// +optional
	Timeouts *ServerTimeouts `yaml:"timeouts,omitempty"`

	// ShutdownTimeout controls how long the server waits for in-flight requests
	// to complete during graceful shutdown. Go duration string.
	// Default: "30s"
	// +optional
	ShutdownTimeout string `yaml:"shutdownTimeout,omitempty"`

	// EnableActivityTracking enables buffered session activity tracking.
	// When true, the webhook records per-session LastActivity timestamps and
	// request counts via a background flush goroutine. When false (default),
	// only Prometheus counters are incremented — no status writes occur.
	// +optional
	EnableActivityTracking bool `yaml:"enableActivityTracking,omitempty"`

	// RedactLogs enables redaction of sensitive values (group names, member
	// lists, email subjects) in log output. When false (default), full values
	// are logged for easier debugging. Enable in production if log aggregation
	// systems are broadly accessible.
	// +optional
	RedactLogs bool `yaml:"redactLogs,omitempty"`

	// AllowOIDCProxyRedirects permits the OIDC proxy's HTTP client to follow
	// 30x responses from a configured identity provider authority.
	//
	// SECURITY: leave this unset. The OIDC proxy only validates the FIRST hop
	// against the configured-authority allowlist, so following a redirect lets a
	// trusted-but-redirecting IdP steer a server-side request to an arbitrary
	// host (SSRF, CWE-918). The endpoints the proxy is permitted to reach
	// (discovery, JWKS, token, userinfo, introspection, revocation) are
	// specified to be served directly and have no legitimate need to redirect.
	//
	// Unset or false (the secure default) means redirects are never followed;
	// the 30x status is relayed to the caller with Location and Set-Cookie
	// stripped. Set to true only as a temporary escape hatch for a
	// non-conforming IdP, and only when the redirect targets are trusted.
	// +optional
	AllowOIDCProxyRedirects *bool `yaml:"allowOIDCProxyRedirects,omitempty"`
}

// Artifacts configures the opt-in diagnostic artifact transport. Storage
// credentials are referenced by exact Secret name; provider endpoints and
// storage contracts are administrator-owned settings, never request inputs.
type Artifacts struct {
	Enabled        bool   `yaml:"enabled,omitempty"`
	Backend        string `yaml:"backend,omitempty"`
	StagingDir     string `yaml:"stagingDir,omitempty"`
	CollectorImage string `yaml:"collectorImage,omitempty"`
	// CollectorImagePullSecrets references administrator-provisioned Secrets
	// in each target debug namespace, not the controller's namespace.
	CollectorImagePullSecrets []corev1.LocalObjectReference `yaml:"collectorImagePullSecrets,omitempty"`
	ControllerURL             string                        `yaml:"controllerURL,omitempty"`
	UploadMaxBytes            int64                         `yaml:"uploadMaxBytes,omitempty"`
	// TerminalRecordingMaxBytes caps one terminal recording. Zero keeps the
	// historic behaviour (the recording may use up to UploadMaxBytes); otherwise
	// it must be within 1..UploadMaxBytes.
	TerminalRecordingMaxBytes int64 `yaml:"terminalRecordingMaxBytes,omitempty"`
	// TerminalRecordingMaxConcurrent caps live recording streams per replica.
	// Zero keeps the default of 2; otherwise 1..32.
	TerminalRecordingMaxConcurrent int `yaml:"terminalRecordingMaxConcurrent,omitempty"`
	// TerminalRecordingSegmentBytes opts in to incremental terminal recording
	// flush: frames are persisted as segments of about this size plus a hash
	// chain manifest while the stream runs. Zero (default) disables it.
	TerminalRecordingSegmentBytes int64          `yaml:"terminalRecordingSegmentBytes,omitempty"`
	TokenSecretName               string         `yaml:"tokenSecretName,omitempty"`
	TokenSignerKeyID              string         `yaml:"tokenSignerKeyID,omitempty"`
	S3                            *ArtifactS3    `yaml:"s3,omitempty"`
	Local                         *ArtifactLocal `yaml:"local,omitempty"`
	// CredentialRotationGrace is how long a retired target-credential
	// generation keeps serving already-running terminal streams after a
	// rotation (blue/green), for example "30s". New streams always bind to the
	// new generation immediately. Empty or "0s" (the default) revokes the old
	// generation at once; the maximum is 15m.
	CredentialRotationGrace string `yaml:"credentialRotationGrace,omitempty"`
	// TerminalRecordingStrictAuthorization re-checks a recorded stream's
	// authority with live API reads before every terminal transport read and
	// write, as before #1761. Off (the default), a successful live check is
	// reused for at most 1s: a revocation stops recorded terminal I/O within 1s
	// instead of on the next write, and output is not throttled by API reads.
	TerminalRecordingStrictAuthorization bool `yaml:"terminalRecordingStrictAuthorization,omitempty"`
}

// RotationGrace parses CredentialRotationGrace. Unset means no grace period;
// negative or over-long values are rejected so the window stays bounded.
func (a Artifacts) RotationGrace() (time.Duration, error) {
	value := strings.TrimSpace(a.CredentialRotationGrace)
	if value == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 || d > 15*time.Minute {
		return 0, fmt.Errorf("artifacts.credentialRotationGrace must be a duration between 0s and 15m, got %q", a.CredentialRotationGrace)
	}
	return d, nil
}

// ArtifactS3 contains administrator-owned S3 settings. The credential Secret
// is always read from the configured breakglass namespace by the host startup
// initializer; request and CRD data cannot select it.
type ArtifactS3 struct {
	Endpoint              string `yaml:"endpoint,omitempty"`
	Region                string `yaml:"region,omitempty"`
	Bucket                string `yaml:"bucket,omitempty"`
	Prefix                string `yaml:"prefix,omitempty"`
	InstanceID            string `yaml:"instanceID,omitempty"`
	UsePathStyle          bool   `yaml:"usePathStyle,omitempty"`
	RequireVersioned      bool   `yaml:"requireVersioned,omitempty"`
	CredentialsSecretName string `yaml:"credentialsSecretName,omitempty"`
}

// ArtifactLocal contains the explicit single-replica PVC contract. It is
// never selected as a fallback when S3 configuration is incomplete.
type ArtifactLocal struct {
	PrivateRootAcknowledged bool   `yaml:"privateRootAcknowledged,omitempty"`
	ArtifactRoot            string `yaml:"artifactRoot,omitempty"`
	StagingRoot             string `yaml:"stagingRoot,omitempty"`
	InstanceID              string `yaml:"instanceID,omitempty"`
	ExpectedUID             int    `yaml:"expectedUID,omitempty"`
	ExpectedGID             int    `yaml:"expectedGID,omitempty"`
	ServingReplicas         int    `yaml:"servingReplicas,omitempty"`
	AccessMode              string `yaml:"accessMode,omitempty"`
	DeploymentStrategy      string `yaml:"deploymentStrategy,omitempty"`
	EncryptionAcknowledged  bool   `yaml:"encryptionAcknowledged,omitempty"`
	SnapshotPolicy          string `yaml:"snapshotPolicy,omitempty"`
	MaximumObjectBytes      int64  `yaml:"maximumObjectBytes,omitempty"`
	MinimumFreeBytes        int64  `yaml:"minimumFreeBytes,omitempty"`
}

// ServerTimeouts configures HTTP server timeouts.
// Zero or unset values are replaced with production defaults via the GetX() accessor methods.
type ServerTimeouts struct {
	// ReadTimeout is the maximum duration for reading the entire request, including the body.
	// Default: "30s"
	// +optional
	ReadTimeout string `yaml:"readTimeout,omitempty"`
	// ReadHeaderTimeout is the maximum duration for reading request headers.
	// Default: "10s"
	// +optional
	ReadHeaderTimeout string `yaml:"readHeaderTimeout,omitempty"`
	// WriteTimeout is the maximum duration before timing out writes of the response.
	// This covers the entire response lifetime for normal HTTP responses, including
	// streaming/SSE and long-running endpoints. Note: this does not apply after a
	// connection is hijacked (e.g. for WebSocket upgrades). For workloads that
	// require long-running responses, set this to a sufficiently large value (e.g. "24h").
	// Default: "60s"
	// +optional
	WriteTimeout string `yaml:"writeTimeout,omitempty"`
	// IdleTimeout is the maximum duration an idle (keep-alive) connection will remain open.
	// Default: "120s"
	// +optional
	IdleTimeout string `yaml:"idleTimeout,omitempty"`
	// MaxHeaderBytes controls the maximum number of bytes the server will read
	// parsing the request header's keys and values, including the request line.
	// Default: 1048576 (1 MB)
	// +optional
	MaxHeaderBytes int `yaml:"maxHeaderBytes,omitempty"`
}

const (
	// DefaultReadTimeout is the default maximum duration for reading the entire request.
	DefaultReadTimeout = 30 * time.Second
	// DefaultReadHeaderTimeout is the default maximum duration for reading request headers.
	DefaultReadHeaderTimeout = 10 * time.Second
	// DefaultWriteTimeout is the default maximum duration before timing out response writes.
	DefaultWriteTimeout = 60 * time.Second
	// DefaultIdleTimeout is the default maximum duration an idle connection remains open.
	DefaultIdleTimeout = 120 * time.Second
	// DefaultMaxHeaderBytes is the default maximum size of request headers (1 MB).
	DefaultMaxHeaderBytes = 1 << 20
	// DefaultShutdownTimeout is the default graceful shutdown timeout.
	DefaultShutdownTimeout = 30 * time.Second
)

// GetReadTimeout returns the configured read timeout or the default value.
func (t *ServerTimeouts) GetReadTimeout() time.Duration {
	if t == nil {
		return DefaultReadTimeout
	}
	return parseDurationOrDefault(t.ReadTimeout, DefaultReadTimeout)
}

// GetReadHeaderTimeout returns the configured read header timeout or the default value.
func (t *ServerTimeouts) GetReadHeaderTimeout() time.Duration {
	if t == nil {
		return DefaultReadHeaderTimeout
	}
	return parseDurationOrDefault(t.ReadHeaderTimeout, DefaultReadHeaderTimeout)
}

// GetWriteTimeout returns the configured write timeout or the default value.
func (t *ServerTimeouts) GetWriteTimeout() time.Duration {
	if t == nil {
		return DefaultWriteTimeout
	}
	return parseDurationOrDefault(t.WriteTimeout, DefaultWriteTimeout)
}

// GetIdleTimeout returns the configured idle timeout or the default value.
func (t *ServerTimeouts) GetIdleTimeout() time.Duration {
	if t == nil {
		return DefaultIdleTimeout
	}
	return parseDurationOrDefault(t.IdleTimeout, DefaultIdleTimeout)
}

// GetMaxHeaderBytes returns the configured max header bytes or the default value.
func (t *ServerTimeouts) GetMaxHeaderBytes() int {
	if t == nil {
		return DefaultMaxHeaderBytes
	}
	if t.MaxHeaderBytes > 0 {
		return t.MaxHeaderBytes
	}
	return DefaultMaxHeaderBytes
}

// GetServerTimeouts returns the server timeouts config.
// If nil, returns an empty ServerTimeouts whose getter methods apply defaults.
func (s Server) GetServerTimeouts() *ServerTimeouts {
	if s.Timeouts != nil {
		return s.Timeouts
	}
	return &ServerTimeouts{}
}

// GetShutdownTimeout returns the configured graceful shutdown timeout or the default value.
func (s Server) GetShutdownTimeout() time.Duration {
	return parseDurationOrDefault(s.ShutdownTimeout, DefaultShutdownTimeout)
}

// ServerWebhook configures the optional dedicated listener for the
// SubjectAccessReview authorization webhook. It uses the server certificate
// (TLSCertFile/TLSKeyFile) and its own client certificate policy.
type ServerWebhook struct {
	// ListenAddress of the dedicated webhook listener, for example ":8443".
	// Empty (default) disables the listener.
	ListenAddress string `yaml:"listenAddress,omitempty"`
	// ClientAuth is the client certificate policy of the webhook listener,
	// with the values of Server.ClientAuth.
	ClientAuth string `yaml:"clientAuth,omitempty"`
	// ClientCAFile is a PEM bundle of CAs that sign kube-apiserver client
	// certificates. Required for verifyIfGiven and require.
	ClientCAFile string `yaml:"clientCAFile,omitempty"`
	// RequireCommonNameMatch rejects a verified client certificate whose
	// identity does not name the cluster in the request path. Defaults to
	// true when ClientAuth is require. false is a transitional escape.
	RequireCommonNameMatch *bool `yaml:"requireCommonNameMatch,omitempty"`
	// DisableOnMainListener removes the webhook routes from ListenAddress.
	DisableOnMainListener bool `yaml:"disableOnMainListener,omitempty"`
}

// Enabled reports whether the dedicated webhook listener is configured.
func (w ServerWebhook) Enabled() bool { return w.ListenAddress != "" }

// IdentityRequired reports whether the client certificate must name the
// cluster: RequireCommonNameMatch, or by default whether ClientAuth is require.
func (w ServerWebhook) IdentityRequired() bool {
	if w.RequireCommonNameMatch != nil {
		return *w.RequireCommonNameMatch
	}
	return w.ClientAuth == ClientAuthRequire
}

// WebhookServer returns the server settings of the dedicated webhook
// listener: the server certificate, reload policy and timeouts with the
// webhook's listen address and client certificate policy.
func (s Server) WebhookServer() Server {
	return Server{
		ListenAddress:     s.Webhook.ListenAddress,
		TLSCertFile:       s.TLSCertFile,
		TLSKeyFile:        s.TLSKeyFile,
		ClientAuth:        s.Webhook.ClientAuth,
		ClientCAFile:      s.Webhook.ClientCAFile,
		TLSReloadDisabled: s.TLSReloadDisabled,
		Timeouts:          s.Timeouts,
	}
}

// ValidateWebhook checks server.webhook. It fails on a dedicated listener
// without server TLS or on the main listen address, on an invalid client
// certificate policy (see ClientTLS), on requireCommonNameMatch without a
// verifying policy, and on disableOnMainListener without a listener.
func (s Server) ValidateWebhook() error {
	w := s.Webhook
	if !w.Enabled() {
		if w.ClientAuth != "" || w.ClientCAFile != "" || w.RequireCommonNameMatch != nil || w.DisableOnMainListener {
			return errors.New("server.webhook settings need server.webhook.listenAddress")
		}
		return nil
	}
	if s.TLSCertFile == "" || s.TLSKeyFile == "" {
		return errors.New("server.webhook.listenAddress needs server.tlsCertFile and server.tlsKeyFile")
	}
	if w.ListenAddress == s.ListenAddress {
		return fmt.Errorf("server.webhook.listenAddress %q must differ from server.listenAddress", w.ListenAddress)
	}
	mode, _, err := s.WebhookServer().clientTLS("server.webhook")
	if err != nil {
		return err
	}
	if w.IdentityRequired() && mode != tls.VerifyClientCertIfGiven && mode != tls.RequireAndVerifyClientCert {
		return errors.New("server.webhook.requireCommonNameMatch needs server.webhook.clientAuth verifyIfGiven or require")
	}
	return nil
}

// ValidatePlainHTTP checks server.tlsAcceptPlainHTTP. It fails without
// server TLS, and with a client certificate policy, because a plain HTTP
// connection carries no client certificate.
func (s Server) ValidatePlainHTTP() error {
	if !s.TLSAcceptPlainHTTP {
		return nil
	}
	if s.TLSCertFile == "" || s.TLSKeyFile == "" {
		return errors.New("server.tlsAcceptPlainHTTP needs server.tlsCertFile and server.tlsKeyFile")
	}
	if mode, ok := clientAuthTypes[s.ClientAuth]; !ok || mode != tls.NoClientCert {
		return fmt.Errorf("server.tlsAcceptPlainHTTP cannot be combined with server.clientAuth %q: "+
			"a plain HTTP connection carries no client certificate", s.ClientAuth)
	}
	return nil
}

// Client certificate modes accepted by Server.ClientAuth.
const (
	ClientAuthNone          = "none"
	ClientAuthRequest       = "request"
	ClientAuthVerifyIfGiven = "verifyIfGiven"
	ClientAuthRequire       = "require"
)

var clientAuthTypes = map[string]tls.ClientAuthType{
	"":                      tls.NoClientCert,
	ClientAuthNone:          tls.NoClientCert,
	ClientAuthRequest:       tls.RequestClientCert,
	ClientAuthVerifyIfGiven: tls.VerifyClientCertIfGiven,
	ClientAuthRequire:       tls.RequireAndVerifyClientCert,
}

// ClientTLS returns the TLS client authentication policy and the client CA
// pool (nil when no CA is configured). It fails on an unknown mode, on a
// verifying mode without clientCAFile, on clientCAFile without a verifying
// mode, on client authentication without server TLS, and on an unreadable or
// empty CA bundle.
func (s Server) ClientTLS() (tls.ClientAuthType, *x509.CertPool, error) {
	return s.clientTLS("server")
}

// clientTLS implements ClientTLS; section names the config section of
// ClientAuth and ClientCAFile in error messages.
func (s Server) clientTLS(section string) (tls.ClientAuthType, *x509.CertPool, error) {
	mode, ok := clientAuthTypes[s.ClientAuth]
	if !ok {
		return 0, nil, fmt.Errorf("%s.clientAuth %q: want one of %s, %s, %s, %s",
			section, s.ClientAuth, ClientAuthNone, ClientAuthRequest, ClientAuthVerifyIfGiven, ClientAuthRequire)
	}
	verifies := mode == tls.VerifyClientCertIfGiven || mode == tls.RequireAndVerifyClientCert
	switch {
	case mode != tls.NoClientCert && (s.TLSCertFile == "" || s.TLSKeyFile == ""):
		return 0, nil, fmt.Errorf("%s.clientAuth %q needs server.tlsCertFile and server.tlsKeyFile", section, s.ClientAuth)
	case verifies && s.ClientCAFile == "":
		return 0, nil, fmt.Errorf("%s.clientAuth %q needs %s.clientCAFile", section, s.ClientAuth, section)
	case !verifies && s.ClientCAFile != "":
		return 0, nil, fmt.Errorf("%s.clientCAFile is set but %s.clientAuth is not verifyIfGiven or require", section, section)
	case !verifies:
		return mode, nil, nil
	}
	pem, err := os.ReadFile(s.ClientCAFile)
	if err != nil {
		return 0, nil, fmt.Errorf("read %s.clientCAFile: %w", section, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return 0, nil, fmt.Errorf("%s.clientCAFile %s contains no PEM certificates", section, s.ClientCAFile)
	}
	return mode, pool, nil
}

// parseDurationOrDefault parses a Go duration string, returning the default on empty, invalid, or non-positive input.
func parseDurationOrDefault(value string, defaultVal time.Duration) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return defaultVal
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return defaultVal
	}
	return d
}

type Kubernetes struct {
	Context      string   `yaml:"context"`
	OIDCPrefixes []string `yaml:"oidcPrefixes"`
	// ApproverGroupCaseInsensitiveFallback is a transitional opt-out for
	// Keycloak approver group sync. By default only a group with the exact,
	// case-sensitive configured name resolves. When true, a unique
	// case-insensitive match is accepted if no exact match exists; several
	// candidates still fail closed. Read at startup. Default: false.
	// +optional
	ApproverGroupCaseInsensitiveFallback bool `yaml:"approverGroupCaseInsensitiveFallback"`
	// ClusterConfigCheckInterval controls how often ClusterConfig resources are validated (e.g. "10m").
	// +optional
	ClusterConfigCheckInterval string `yaml:"clusterConfigCheckInterval"`
	// UserIdentifierClaim specifies which OIDC claim to use as the user identifier for session matching.
	// This is a global default that can be overridden per-cluster in ClusterConfig.
	// Valid values: "email" (default), "preferred_username", "sub"
	// +optional
	UserIdentifierClaim string `yaml:"userIdentifierClaim"`
	// CircuitBreaker configures circuit breaker protection for spoke cluster communication.
	// When enabled, clusters that become unreachable are marked as degraded and requests
	// are rejected immediately instead of blocking on TCP timeout.
	// +optional
	CircuitBreaker CircuitBreaker `yaml:"circuitBreaker"`
}

// CircuitBreaker configures the circuit breaker for spoke cluster communication.
// Invalid or zero values are replaced with defaults by cluster.newClusterBreaker
// (which logs warnings via zap when it overrides a value).
type CircuitBreaker struct {
	// Enabled enables circuit breaker protection. Default: false (opt-in).
	Enabled bool `yaml:"enabled"`
	// FailureThreshold is consecutive failures before opening the circuit. Default: 3.
	// Validated by cluster.newClusterBreaker; falls back to 3 if <= 0.
	FailureThreshold int `yaml:"failureThreshold"`
	// SuccessThreshold is consecutive successes in half-open before closing. Default: 2.
	// Validated by cluster.newClusterBreaker; falls back to 2 if <= 0.
	SuccessThreshold int `yaml:"successThreshold"`
	// OpenDuration is how long to wait before probing a tripped circuit. Default: "30s".
	// Validated by cluster.newClusterBreaker; falls back to 30s if <= 0.
	OpenDuration string `yaml:"openDuration"`
	// HalfOpenMaxRequests is the max concurrent requests in half-open state. Default: 1.
	// Validated by cluster.newClusterBreaker; falls back to 1 if <= 0.
	HalfOpenMaxRequests int `yaml:"halfOpenMaxRequests"`
}

// GetOpenDuration parses OpenDuration and returns a time.Duration.
// Returns 30s as the default if the value is empty, invalid, or non-positive.
func (cb CircuitBreaker) GetOpenDuration() time.Duration {
	return parseDurationOrDefault(cb.OpenDuration, 30*time.Second)
}

type Config struct {
	Server     Server
	Frontend   Frontend
	Kubernetes Kubernetes
	Telemetry  Telemetry
	Artifacts  Artifacts
	StepUp     StepUp `yaml:"stepUp"`
}

// Telemetry configures OpenTelemetry tracing.
type Telemetry struct {
	Enabled      bool     `yaml:"enabled"`
	Exporter     string   `yaml:"exporter"`     // otlp, stdout, none
	Endpoint     string   `yaml:"endpoint"`     // OTLP collector address
	Insecure     bool     `yaml:"insecure"`     // disable TLS for OTLP
	SamplingRate *float64 `yaml:"samplingRate"` // 0.0-1.0; pointer to distinguish absent from explicit 0
}

// HardenedIDPHintsEnabled returns true when IDP hints should be hardened.
// If the setting is unset, it defaults to true to avoid IDP enumeration.
func (c Config) HardenedIDPHintsEnabled() bool {
	if c.Server.HardenedIDPHints == nil {
		return true
	}
	return *c.Server.HardenedIDPHints
}

// OIDCProxyRedirectsAllowed reports whether the OIDC proxy may follow upstream
// 30x responses. Unset defaults to false (secure default: refuse redirects).
func (c Config) OIDCProxyRedirectsAllowed() bool {
	if c.Server.AllowOIDCProxyRedirects == nil {
		return false
	}
	return *c.Server.AllowOIDCProxyRedirects
}

// Load loads the breakglass configuration from a file path.
// If configPath is empty, defaults to "./config.yaml".
// The config file path can also be overridden via the BREAKGLASS_CONFIG_PATH environment variable.
func Load(configPath ...string) (Config, error) {
	var path string

	// Use provided path or fall back to default
	if len(configPath) > 0 && configPath[0] != "" {
		path = configPath[0]
	} else {
		path = "./config.yaml"
	}

	var config Config

	content, err := os.ReadFile(path)
	if err != nil {
		return config, fmt.Errorf("trying to open breakglass config file %s: %w", configPath, err)
	}

	err = yaml.Unmarshal(content, &config)
	if err != nil {
		return config, fmt.Errorf("error unmarshaling YAML %s: %w", configPath, err)
	}
	return config, nil
}

// GetUserIdentifierClaim returns the configured user identifier claim. Any
// non-empty claim name is valid because kube-apiserver accepts arbitrary JWT
// claim names; email remains the compatibility default.
func (c Config) GetUserIdentifierClaim() breakglassv1alpha1.UserIdentifierClaimType {
	if strings.TrimSpace(c.Kubernetes.UserIdentifierClaim) == "" {
		return breakglassv1alpha1.UserIdentifierClaimEmail
	}
	return breakglassv1alpha1.UserIdentifierClaimType(c.Kubernetes.UserIdentifierClaim)
}
