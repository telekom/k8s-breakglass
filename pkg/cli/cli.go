package cli

import (
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/cert"
	"github.com/telekom/k8s-breakglass/pkg/logging"
	"go.uber.org/zap"
)

type Config struct {
	// Logging flags. Debug is the deprecated alias for Log.Level "debug";
	// use Logging for the effective level and format.
	Debug bool
	Log   logging.Options

	// Metrics server flags
	MetricsAddr     string
	MetricsSecure   bool
	MetricsCertPath string
	MetricsCertName string
	MetricsCertKey  string

	// Health probe flags
	ProbeAddr string

	// Leader election flags
	EnableLeaderElection bool
	LeaderElectNamespace string
	LeaderElectID        string
	EnableHTTP2          bool
	EnableWebhooks       bool
	PodNamespace         string

	// Component Enable flags (for splitting controller into multiple instances)
	EnableFrontend           bool
	EnableAPI                bool
	EnableCleanup            bool
	EnableValidatingWebhooks bool
	EnableControllers        bool

	// Configuration flags
	ConfigPath              string
	BreakglassNamespace     string
	DisableEmail            bool
	DisableSessionRateLimit bool
	DisableTrafficMirror    bool
	// RequireSyncedApproverGroups denies approval by approver groups that have
	// not been synced yet instead of falling back to token groups.
	RequireSyncedApproverGroups bool

	// Transitional opt-outs for DebugSession cleanup behaviour (#1663).
	DisableDebugSessionUnservedKindHandling bool
	DisableDebugSessionCleanupBackoff       bool
	// Opt-out: do not shorten pending deletions of a session's Pods at cleanup.
	DisableDebugSessionPodGraceEnforcement bool
	// Transitional opt-out: compare legacy approvals by approvedBy alone.
	AllowLegacyIdentityCleanupAcknowledgement bool

	// Interval flags
	ClusterConfigCheckInterval string
	EscalationStatusUpdateInt  string

	// OpenTelemetry tracing flags
	OTelEnabled      bool
	OTelExporter     string
	OTelEndpoint     string
	OTelInsecure     bool
	OTelSamplingRate float64
	OTelRequired     bool

	// Webhook-related config
	Webhook WebhookConfig
}

type WebhookConfig struct {
	// Webhook server flags
	BindAddr             string
	CertPath             string
	CertName             string
	CertKey              string
	CertGeneration       bool
	SvcName              string
	ValidatingConfigName string

	// Webhook Metrics server flags
	MetricsAddr     string
	MetricsSecure   bool
	MetricsCertPath string
	MetricsCertName string
	MetricsCertKey  string
}

func Parse() *Config {
	config := &Config{}
	// Define command-line flags with environment variable fallbacks.
	// The pattern: flag.XxxVar(&variable, "flag-name", defaultValueOrEnvValue, "help text")
	flag.BoolVar(&config.Debug, "debug", false,
		"Deprecated: use --log-level=debug. Without --log-format it also selects console output, as before")
	// Empty defaults: Logging resolves them, taking --debug into account.
	config.Log.AddFlags(flag.CommandLine, "", "")

	// Webhook server configuration
	flag.StringVar(&config.Webhook.BindAddr, "webhook-bind-address", getEnvString("WEBHOOK_BIND_ADDRESS", "0.0.0.0:9443"),
		"The address the webhook server binds to (host:port)")
	flag.StringVar(&config.Webhook.CertPath, "webhook-cert-path", getEnvString("WEBHOOK_CERT_PATH", cert.DefaultWebhookPath),
		"The directory that contains the webhook certificate")
	flag.StringVar(&config.Webhook.CertName, "webhook-cert-name", getEnvString("WEBHOOK_CERT_NAME", cert.DefaultTLSCertFile),
		"The name of the webhook certificate file")
	flag.StringVar(&config.Webhook.CertKey, "webhook-cert-key", getEnvString("WEBHOOK_CERT_KEY", cert.DefaultTLSKeyFile),
		"The name of the webhook key file")

	// Metrics server configuration
	flag.StringVar(&config.MetricsAddr, "metrics-bind-address", getEnvString("METRICS_BIND_ADDRESS", "0.0.0.0:8081"),
		"The address the metrics endpoint binds to. "+
			"Use :8443 for HTTPS or :8081 for HTTP, or leave as 0 to disable the metrics service")
	flag.BoolVar(&config.MetricsSecure, "metrics-secure", getEnvBool("METRICS_SECURE", false),
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead")
	flag.StringVar(&config.MetricsCertPath, "metrics-cert-path", getEnvString("METRICS_CERT_PATH", ""),
		"The directory that contains the metrics server certificate")
	flag.StringVar(&config.MetricsCertName, "metrics-cert-name", getEnvString("METRICS_CERT_NAME", "tls.crt"),
		"The name of the metrics server certificate file")
	flag.StringVar(&config.MetricsCertKey, "metrics-cert-key", getEnvString("METRICS_CERT_KEY", cert.DefaultTLSKeyFile),
		"The name of the metrics server key file")

	// Webhook metrics server configuration (separate from reconciler metrics)
	flag.StringVar(&config.Webhook.MetricsAddr, "webhooks-metrics-bind-address", getEnvString("WEBHOOKS_METRICS_BIND_ADDRESS", ""),
		"The address the webhook metrics endpoint binds to (separate from reconciler metrics). "+
			"If empty, webhook metrics will use the reconciler metrics address. "+
			"Use :8443 for HTTPS or :8083 for HTTP")
	flag.BoolVar(&config.Webhook.MetricsSecure, "webhooks-metrics-secure", getEnvBool("WEBHOOKS_METRICS_SECURE", false),
		"If set, the webhook metrics endpoint is served securely via HTTPS")
	flag.StringVar(&config.Webhook.MetricsCertPath, "webhooks-metrics-cert-path", getEnvString("WEBHOOKS_METRICS_CERT_PATH", ""),
		"The directory that contains the webhook metrics server certificate")
	flag.StringVar(&config.Webhook.MetricsCertName, "webhooks-metrics-cert-name", getEnvString("WEBHOOKS_METRICS_CERT_NAME", cert.DefaultTLSCertFile),
		"The name of the webhook metrics server certificate file")
	flag.StringVar(&config.Webhook.MetricsCertKey, "webhooks-metrics-cert-key", getEnvString("WEBHOOKS_METRICS_CERT_KEY", cert.DefaultTLSKeyFile),
		"The name of the webhook metrics server key file")
	flag.StringVar(&config.Webhook.SvcName, "webhook-service-name", getEnvString("WEBHOOK_SERVICE_NAME", "breakglass-webhook-service"), "Name of the deployed breakglass service")
	flag.StringVar(&config.Webhook.ValidatingConfigName, "webhook-validating-config-name", getEnvString("WEBHOOK_VALIDATING_CONFIG_NAME", ""),
		"Name of the ValidatingWebhookConfiguration object for the webhook")
	flag.BoolVar(&config.Webhook.CertGeneration, "webhook-cert-generation", getEnvBool("WEBHOOK_CERT_GENERATION", false), "Enable certificate generation for the webhook")

	// Health probe configuration
	flag.StringVar(&config.ProbeAddr, "health-probe-bind-address", getEnvString("PROBE_BIND_ADDRESS", ":8082"),
		"The address the probe endpoint binds to")

	// Leader election configuration
	flag.BoolVar(&config.EnableLeaderElection, "enable-leader-election", getEnvBool("ENABLE_LEADER_ELECTION", true),
		"Enable leader election for running multiple instances. Set to false when running a single instance")
	flag.StringVar(&config.LeaderElectNamespace, "leader-elect-namespace", getEnvString("LEADER_ELECT_NAMESPACE", ""),
		"The namespace where the leader election lease will be created. If empty, will default to the pod's namespace")
	flag.StringVar(&config.LeaderElectID, "leader-elect-id", getEnvString("LEADER_ELECT_ID", "breakglass.telekom.io"),
		"The ID used for leader election; ensures multiple instances coordinate properly")
	flag.BoolVar(&config.EnableHTTP2, "enable-http2", getEnvBool("ENABLE_HTTP2", false),
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.BoolVar(&config.EnableWebhooks, "enable-webhooks", getEnvBool("ENABLE_WEBHOOKS", true),
		"Enable webhook manager for BreakglassSession, BreakglassEscalation, ClusterConfig, IdentityProvider and MailProvider")
	flag.StringVar(&config.PodNamespace, "pod-namespace", getEnvString("POD_NAMESPACE", "default"),
		"The namespace where the pod is running (used for event recording)")

	// Component enable flags for multi-instance deployments
	// By default, all components are enabled for backwards compatibility
	flag.BoolVar(&config.EnableFrontend, "enable-frontend", getEnvBool("ENABLE_FRONTEND", true),
		"Enable the frontend API endpoints. Use false when deploying a webhook-only instance")
	flag.BoolVar(&config.EnableAPI, "enable-api", getEnvBool("ENABLE_API", true),
		"Enable the API controller for BreakglassSession and BreakglassEscalation endpoints. Use false when deploying a webhook-only instance")
	flag.BoolVar(&config.EnableCleanup, "enable-cleanup", getEnvBool("ENABLE_CLEANUP", true),
		"Enable the background cleanup routine for expired sessions. Use false when deploying a webhook-only instance")
	flag.BoolVar(&config.EnableControllers, "enable-controllers", getEnvBool("ENABLE_CONTROLLERS", true),
		"Enable Kubernetes reconcilers, ClusterConfig checker, and escalation status updater. Shared cache field indexes remain enabled; API replicas also keep cache invalidation and read-only AuditConfig watches")
	flag.BoolVar(&config.EnableValidatingWebhooks, "enable-validating-webhooks", getEnvBool("ENABLE_VALIDATING_WEBHOOKS", true),
		"Enable validating webhooks for breakglass CRDs. Disable when running a frontend/API-only instance")

	// Interval configuration flags
	flag.StringVar(&config.ClusterConfigCheckInterval, "cluster-config-check-interval", getEnvString("CLUSTER_CONFIG_CHECK_INTERVAL", "10m"),
		"Interval for checking cluster configuration validity (e.g., '10m', '5m')")
	flag.StringVar(&config.EscalationStatusUpdateInt, "escalation-status-update-interval", getEnvString("ESCALATION_STATUS_UPDATE_INTERVAL", "10m"),
		"Interval for updating escalation status from identity provider (e.g., '10m', '5m')")

	// OpenTelemetry tracing configuration
	flag.BoolVar(&config.OTelEnabled, "otel-enabled", getEnvBool("OTEL_ENABLED", false),
		"Enable OpenTelemetry tracing")
	flag.StringVar(&config.OTelExporter, "otel-exporter", getEnvString("OTEL_EXPORTER", ""),
		"OTel trace exporter: otlp, stdout, none (default: otlp)")
	flag.StringVar(&config.OTelEndpoint, "otel-endpoint", getEnvString("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		"OTLP collector gRPC endpoint (default: localhost:4317)")
	flag.BoolVar(&config.OTelInsecure, "otel-insecure", getEnvBool("OTEL_INSECURE", false),
		"Disable TLS for the OTLP gRPC connection")
	flag.Float64Var(&config.OTelSamplingRate, "otel-sampling-rate", getEnvFloat64("OTEL_SAMPLING_RATE", -1),
		"Trace sampling rate (0.0-1.0; -1 means use config-file value or default 1.0)")
	flag.BoolVar(&config.OTelRequired, "otel-required", getEnvBool("OTEL_REQUIRED", false),
		"Treat OpenTelemetry initialization failure as fatal instead of degrading gracefully")

	// Configuration flags
	flag.StringVar(&config.ConfigPath, "config-path", getEnvString("BREAKGLASS_CONFIG_PATH", "./config.yaml"),
		"Path to the breakglass configuration file")
	flag.StringVar(&config.BreakglassNamespace, "breakglass-namespace", getEnvString("BREAKGLASS_NAMESPACE", ""),
		"The Kubernetes namespace containing breakglass resources (e.g., IdentityProvider secrets)")
	flag.BoolVar(&config.DisableEmail, "disable-email", getEnvBool("BREAKGLASS_DISABLE_EMAIL", false),
		"Disable email notifications for breakglass session requests")
	flag.BoolVar(&config.DisableSessionRateLimit, "disable-session-rate-limit", getEnvBool("BREAKGLASS_DISABLE_SESSION_RATE_LIMIT", false),
		"Disable per-user session creation rate limiting (for testing and development only)")
	flag.BoolVar(&config.DisableTrafficMirror, "disable-traffic-mirror", getEnvBool("BREAKGLASS_DISABLE_TRAFFIC_MIRROR", false),
		"Refuse new trafficMirror debug sessions; existing mirrors are still removed")
	flag.BoolVar(&config.DisableDebugSessionUnservedKindHandling, "disable-debug-session-unserved-kind-handling",
		getEnvBool("BREAKGLASS_DISABLE_DEBUG_SESSION_UNSERVED_KIND_HANDLING", false),
		"Transitional escape hatch: skip the DebugSession activation preflight that fails a session early when a required auxiliary resource kind is not served by the target cluster")
	flag.BoolVar(&config.DisableDebugSessionCleanupBackoff, "disable-debug-session-cleanup-backoff",
		getEnvBool("BREAKGLASS_DISABLE_DEBUG_SESSION_CLEANUP_BACKOFF", false),
		"Transitional escape hatch: retry failed DebugSession cleanup every 5s and emit debug_session.cleanup_failed on every failed attempt")
	flag.BoolVar(&config.DisableDebugSessionPodGraceEnforcement, "disable-debug-session-pod-grace-enforcement",
		getEnvBool("BREAKGLASS_DISABLE_DEBUG_SESSION_POD_GRACE_ENFORCEMENT", false),
		"Opt-out: during DebugSession cleanup, do not shorten a pending deletion of the session's Pods (for example from an eviction or a delete with a long grace period) to their own terminationGracePeriodSeconds")
	flag.BoolVar(&config.AllowLegacyIdentityCleanupAcknowledgement, "allow-legacy-identity-cleanup-acknowledgement",
		getEnvBool("BREAKGLASS_ALLOW_LEGACY_IDENTITY_CLEANUP_ACKNOWLEDGEMENT", false),
		"Transitional escape hatch: accept DebugSessionCleanupAcknowledgements for sessions whose requester, participant or approver identities were recorded incompletely (for example before an upgrade), comparing only the recorded identities")
	flag.BoolVar(&config.RequireSyncedApproverGroups, "require-synced-approver-groups", getEnvBool("BREAKGLASS_REQUIRE_SYNCED_APPROVER_GROUPS", false),
		"Deny approval by an approver group until its members have been synced, instead of falling back to token groups")

	// Parse command-line flags and enable logging flag options
	flag.Parse()

	return config
}

// Logging returns the effective log level and format. An unset level or
// format defaults to info and json; the deprecated --debug flag changes these
// defaults to debug and console, which is the output --debug always produced.
func (c *Config) Logging() (level, format string) {
	level, format = c.Log.Level, c.Log.Format
	if level == "" {
		level = "info"
		if c.Debug {
			level = "debug"
		}
	}
	if format == "" {
		format = "json"
		if c.Debug {
			format = "console"
		}
	}
	return level, format
}

// Validate checks settings required by the enabled runtime roles.
func (c *Config) Validate() error {
	if c.Debug && c.Log.Level != "" && c.Log.Level != "debug" {
		return fmt.Errorf("--debug conflicts with --log-level=%s (LOG_LEVEL); drop the deprecated --debug", c.Log.Level)
	}
	if (c.EnableAPI || c.EnableControllers || c.EnableCleanup) && strings.TrimSpace(c.BreakglassNamespace) == "" {
		return fmt.Errorf("--breakglass-namespace (BREAKGLASS_NAMESPACE) is required when API, controllers, or cleanup is enabled")
	}
	return nil
}

func (c *Config) Print(log *zap.SugaredLogger) {
	// The effective values, after --debug and the defaults are applied.
	logLevel, logFormat := c.Logging()
	log.Infow("CLI Configuration",
		// Debug and logging
		"debug", c.Debug,
		"log_level", logLevel,
		"log_format", logFormat,
		// Webhook server configuration
		"webhook_bind_address", c.Webhook.BindAddr,
		"webhook_cert_path", c.Webhook.CertPath,
		"webhook_cert_name", c.Webhook.CertName,
		"webhook_cert_key", c.Webhook.CertKey,
		"webhook-service-name", c.Webhook.SvcName,
		"webhook-validating-config-name", c.Webhook.ValidatingConfigName,
		"webhook-cert-generation", c.Webhook.CertGeneration,
		// Metrics server configuration
		"metrics_bind_address", c.MetricsAddr,
		"metrics_secure", c.MetricsSecure,
		"metrics_cert_path", c.MetricsCertPath,
		// Webhook metrics server configuration
		"webhooks_metrics_bind_address", c.Webhook.MetricsAddr,
		"webhooks_metrics_secure", c.Webhook.MetricsSecure,
		// Health probe
		"health_probe_bind_address", c.ProbeAddr,
		// Leader election configuration
		"enable_leader_election", c.EnableLeaderElection,
		"leader_elect_namespace", c.LeaderElectNamespace,
		"leader_elect_id", c.LeaderElectID,
		"enable_http2", c.EnableHTTP2,
		"pod_namespace", c.PodNamespace,
		// Component enable flags
		"enable_frontend", c.EnableFrontend,
		"enable_api", c.EnableAPI,
		"enable_cleanup", c.EnableCleanup,
		"enable_controllers", c.EnableControllers,
		"enable_webhooks", c.EnableWebhooks,
		"enable_validating_webhooks", c.EnableValidatingWebhooks,
		// Intervals
		"cluster_config_check_interval", c.ClusterConfigCheckInterval,
		"escalation_status_update_interval", c.EscalationStatusUpdateInt,
		// Configuration paths
		"config_path", c.ConfigPath,
		"breakglass_namespace", c.BreakglassNamespace,
		"disable_email", c.DisableEmail,
		"disable_session_rate_limit", c.DisableSessionRateLimit,
		"disable_traffic_mirror", c.DisableTrafficMirror,
		"disable_debug_session_unserved_kind_handling", c.DisableDebugSessionUnservedKindHandling,
		"disable_debug_session_cleanup_backoff", c.DisableDebugSessionCleanupBackoff,
		"disable_debug_session_pod_grace_enforcement", c.DisableDebugSessionPodGraceEnforcement,
		"allow_legacy_identity_cleanup_acknowledgement", c.AllowLegacyIdentityCleanupAcknowledgement,
		"require_synced_approver_groups", c.RequireSyncedApproverGroups,
		// OpenTelemetry
		"otel_enabled", c.OTelEnabled,
		"otel_required", c.OTelRequired,
		"otel_exporter", c.OTelExporter,
		"otel_endpoint", c.OTelEndpoint,
		"otel_insecure", c.OTelInsecure,
		"otel_sampling_rate", c.OTelSamplingRate,
	)
}

// DisableHTTP2 is used to configure TLS options to disable HTTP/2.
// This is important because HTTP/2 has known vulnerabilities (CVE-2023-44487, CVE-2024-3156).
func DisableHTTP2(c *tls.Config) {
	c.NextProtos = []string{"http/1.1"}
}

func ParseEscalationStatusUpdateInterval(interval string, log *zap.SugaredLogger) time.Duration {
	// Determine escalation status update interval from CLI flag (fallback to 10m)
	escalationInterval, err := parseDuration("escalation-status-update-interval", interval, escalation.DefaultEscalationStatusUpdateInterval)
	if err != nil {
		log.Warn(err)
	}
	return escalationInterval
}

func ParseClusterConfigCheckInterval(interval string, log *zap.SugaredLogger) time.Duration {
	// Determine cluster config check interval from CLI flag (fallback to 10m)
	checkInterval, err := parseDuration("cluster-config-check-interval", interval, escalation.DefaultClusterConfigCheckInterval)
	if err != nil {
		log.Warn(err)
	}
	return checkInterval
}

func parseDuration(name, value string, def time.Duration) (time.Duration, error) {
	duration := def
	if value != "" {
		if d, err := time.ParseDuration(value); err == nil {
			duration = d
		} else {
			return duration, fmt.Errorf("invalid %s %q; using default %s: %w", name, value, def.String(), err)
		}
	}

	return duration, nil
}

// getEnvString returns the value of an environment variable, or the provided default if not set.
func getEnvString(key, defaultVal string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return defaultVal
}

// getEnvBool returns the value of an environment variable as a bool, or the provided default if not set.
// Valid true values are "true", "1", "yes" (case-insensitive).
func getEnvBool(key string, defaultVal bool) bool {
	if val, ok := os.LookupEnv(key); ok {
		switch strings.ToLower(val) {
		case "true", "1", "yes":
			return true
		case "false", "0", "no":
			return false
		}
	}
	return defaultVal
}

// getEnvFloat64 returns the value of an environment variable as a float64,
// or the provided default if not set or unparseable.
func getEnvFloat64(key string, defaultVal float64) float64 {
	if val, ok := os.LookupEnv(key); ok {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			return f
		}
	}
	return defaultVal
}
