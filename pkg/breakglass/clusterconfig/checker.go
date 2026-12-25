package clusterconfig

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/api/v1alpha1/applyconfiguration/ssa"
	webhookv1alpha1 "github.com/telekom/k8s-breakglass/internal/webhook/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/utils"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ClusterConfigChecker periodically validates that ClusterConfig resources reference
// a secret containing the expected `kubeconfig` key. It logs Info when configs are valid
// and Warn when a secret or the key is missing so operators can remediate.
type ClusterConfigChecker struct {
	Log           *zap.SugaredLogger
	Client        client.Client
	Interval      time.Duration
	Recorder      events.EventRecorder
	LeaderElected <-chan struct{} // Optional: signal when leadership acquired (nil = start immediately for backward compatibility)
}

const ClusterConfigCheckInterval = 10 * time.Minute

func (ccc ClusterConfigChecker) Start(ctx context.Context) {
	// Ensure we always have a logger to avoid nil deref
	lg := ccc.Log
	interval := ccc.Interval

	// Wait for leadership signal if provided (enables multi-replica scaling with leader election)
	if ccc.LeaderElected != nil {
		lg.Info("Cluster config checker waiting for leadership signal before starting...")
		select {
		case <-ctx.Done():
			lg.Info("Cluster config checker stopping before acquiring leadership (context cancelled)")
			return
		case <-ccc.LeaderElected:
			lg.Info("Leadership acquired - starting cluster config checker")
		}
	}

	if interval == 0 {
		interval = ClusterConfigCheckInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			lg.Info("ClusterConfigChecker stopping (context canceled)")
			return
		default:
		}
		ccc.runOnce(ctx, lg)
		select {
		case <-ctx.Done():
			lg.Info("ClusterConfigChecker stopping (context canceled)")
			return
		case <-ticker.C:
		}
	}
}

func (ccc ClusterConfigChecker) runOnce(ctx context.Context, lg *zap.SugaredLogger) {
	lg.Debug("Running ClusterConfig validation check")
	list := breakglassv1alpha1.ClusterConfigList{}
	if err := ccc.Client.List(ctx, &list); err != nil {
		lg.With("error", err).Error("Failed to list ClusterConfig resources for validation")
		return
	}
	for _, item := range list.Items {
		// take address of local copy to avoid pointer-to-loop-variable issue
		cc := item
		// metric: one check attempted (label by cluster name)
		metrics.ClusterConfigsChecked.WithLabelValues(cc.Name).Inc()

		// Perform structural validation using shared validation function.
		// This catches malformed resources that somehow bypassed the admission webhook.
		validationResult := webhookv1alpha1.ValidateClusterConfig(&cc)
		if !validationResult.IsValid() {
			msg := "ClusterConfig failed structural validation: " + validationResult.ErrorMessage()
			lg.Warnw(msg, "cluster", cc.Name)
			if err2 := ccc.setStatusAndEvent(ctx, &cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err2 != nil {
				lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
			}
			metrics.ClusterConfigsFailed.WithLabelValues(cc.Name).Inc()
			continue
		}

		// Determine auth type and validate accordingly
		authType := cc.Spec.AuthType
		if authType == "" {
			// Default to kubeconfig for backward compatibility
			authType = breakglassv1alpha1.ClusterAuthTypeKubeconfig
		}

		var restCfg *rest.Config
		var authValidationErr error
		var successMsg string

		switch authType {
		case breakglassv1alpha1.ClusterAuthTypeOIDC:
			restCfg, authValidationErr = ccc.validateOIDCAuth(ctx, &cc, lg)
			successMsg = "OIDC auth validated and cluster reachable"
		default:
			restCfg, authValidationErr = ccc.validateKubeconfigAuth(ctx, &cc, lg)
			successMsg = "Kubeconfig validated and cluster reachable"
		}

		if authValidationErr != nil {
			// Error already logged and status updated in validation function
			metrics.ClusterConfigsFailed.WithLabelValues(cc.Name).Inc()
			continue
		}

		// discovery client to attempt server version call
		if err := CheckClusterReachable(ctx, restCfg); err != nil {
			msg := "cluster unreachable: " + err.Error()
			lg.Warnw(msg, "cluster", cc.Name)
			if err2 := ccc.setStatusAndEvent(ctx, &cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err2 != nil {
				lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
			}
			metrics.ClusterConfigsFailed.WithLabelValues(cc.Name).Inc()
			continue
		}

		// Success: update status Ready and emit Normal event
		if err2 := ccc.setStatusAndEvent(ctx, &cc, breakglassv1alpha1.ConditionTypeReady, successMsg, corev1.EventTypeNormal, lg); err2 != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
	}
	lg.Debug("ClusterConfig validation check completed")
}

// validateKubeconfigAuth validates kubeconfig-based authentication and returns a rest.Config
func (ccc ClusterConfigChecker) validateKubeconfigAuth(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, lg *zap.SugaredLogger) (*rest.Config, error) {
	ref := cc.Spec.KubeconfigSecretRef
	if ref == nil || ref.Name == "" || ref.Namespace == "" {
		msg := "ClusterConfig has no kubeconfigSecretRef configured"
		lg.Warnw(msg,
			"cluster", cc.Name,
			"namespace", cc.Namespace)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}
	// fetch secret
	key := client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}
	sec := corev1.Secret{}
	if err := ccc.Client.Get(ctx, key, &sec); err != nil {
		msg := "Referenced kubeconfig secret missing or unreadable"
		lg.Warnw(msg,
			"cluster", cc.Name,
			"secret", ref.Name,
			"secretNamespace", ref.Namespace,
			"error", err)
		// update status and emit event
		if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg+": "+err.Error(), corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
		return nil, err
	}
	// check for kubeconfig key (cluster-api provides key 'value')
	keyName := "value"
	if ref.Key != "" {
		keyName = ref.Key
	}
	if _, ok := sec.Data[keyName]; !ok {
		// If secret exists but missing key, warn with metadata
		msg := "Referenced kubeconfig secret missing key: " + keyName
		lg.Warnw(msg,
			"cluster", cc.Name,
			"secret", ref.Name,
			"secretNamespace", ref.Namespace,
			"secretCreation", sec.CreationTimestamp.Time.Format(time.RFC3339))
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}
	// Good: secret exists and has key
	lg.Debugw("ClusterConfig kubeconfig validated",
		"cluster", cc.Name,
		"secret", ref.Name,
		"secretNamespace", ref.Namespace)

	// Try to parse kubeconfig and attempt a simple discovery to verify reachability
	kubecfgBytes := sec.Data[keyName]
	// Build rest.Config from kubeconfig bytes via overridable function for testing
	restCfg, err := RestConfigFromKubeConfig(kubecfgBytes)
	if err != nil {
		msg := "kubeconfig parse failed: " + err.Error()
		lg.Warnw(msg, "cluster", cc.Name)
		if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
		return nil, err
	}
	return restCfg, nil
}

// validateOIDCAuth validates OIDC-based authentication and returns a rest.Config.
// It supports both direct oidcAuth configuration and oidcFromIdentityProvider references.
func (ccc ClusterConfigChecker) validateOIDCAuth(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, lg *zap.SugaredLogger) (*rest.Config, error) {
	// Check if we have either oidcAuth or oidcFromIdentityProvider
	hasOIDCAuth := cc.Spec.OIDCAuth != nil
	hasOIDCFromIDP := cc.Spec.OIDCFromIdentityProvider != nil

	if !hasOIDCAuth && !hasOIDCFromIDP {
		msg := "ClusterConfig has authType=oidc but neither oidcAuth nor oidcFromIdentityProvider configured"
		lg.Warnw(msg,
			"cluster", cc.Name,
			"namespace", cc.Namespace)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}

	// Validate based on which config type is used
	if hasOIDCFromIDP {
		return ccc.validateOIDCFromIdentityProvider(ctx, cc, lg)
	}

	return ccc.validateDirectOIDCAuth(ctx, cc, lg)
}

// validateOIDCFromIdentityProvider validates OIDC config that references an IdentityProvider
func (ccc ClusterConfigChecker) validateOIDCFromIdentityProvider(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, lg *zap.SugaredLogger) (*rest.Config, error) {
	ref := cc.Spec.OIDCFromIdentityProvider

	// Validate required fields
	if ref.Name == "" || ref.Server == "" {
		msg := "oidcFromIdentityProvider missing required fields (name or server)"
		lg.Warnw(msg,
			"cluster", cc.Name,
			"identityProviderRef", ref.Name,
			"server", ref.Server)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}

	// Fetch and validate the referenced IdentityProvider
	idp := &breakglassv1alpha1.IdentityProvider{}
	if err := ccc.Client.Get(ctx, client.ObjectKey{Name: ref.Name}, idp); err != nil {
		msg := fmt.Sprintf("Referenced IdentityProvider %q not found or unreadable", ref.Name)
		lg.Warnw(msg,
			"cluster", cc.Name,
			"identityProvider", ref.Name,
			"error", err)
		if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
		return nil, err
	}

	// Check if IdentityProvider is disabled
	if idp.Spec.Disabled {
		msg := fmt.Sprintf("Referenced IdentityProvider %q is disabled", ref.Name)
		lg.Warnw(msg, "cluster", cc.Name, "identityProvider", ref.Name)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}

	// Validate refresh token secret if configured
	if ref.RefreshTokenSecretRef != nil {
		if err := ccc.validateSecretExists(ctx, cc, ref.RefreshTokenSecretRef, "refresh token", lg); err != nil {
			return nil, err
		}
	}

	// Validate token exchange subject token secret if configured
	if ref.TokenExchange != nil && ref.TokenExchange.Enabled && ref.TokenExchange.SubjectTokenSecretRef != nil {
		if err := ccc.validateSecretExists(ctx, cc, ref.TokenExchange.SubjectTokenSecretRef, "subject token", lg); err != nil {
			return nil, err
		}
	}

	// Determine which client secret to use
	// With refresh token mode, client secret is optional (used only for fallback)
	if ref.RefreshTokenSecretRef == nil {
		secretRef := ref.ClientSecretRef
		if secretRef == nil && idp.Spec.Keycloak != nil {
			// Use Keycloak service account credentials if no explicit secret provided
			secretRef = &idp.Spec.Keycloak.ClientSecretRef
		}
		// Client secret is required when not using refresh token or token exchange mode
		if secretRef == nil && (ref.TokenExchange == nil || !ref.TokenExchange.Enabled) {
			msg := "oidcFromIdentityProvider requires clientSecretRef, refreshTokenSecretRef, or tokenExchange; alternatively, the IdentityProvider must have Keycloak service account configured"
			lg.Warnw(msg, "cluster", cc.Name, "identityProvider", ref.Name)
			if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
				lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
			}
			return nil, errors.New(msg)
		}
		// Validate client secret exists
		if secretRef != nil {
			if err := ccc.validateSecretExists(ctx, cc, secretRef, "OIDC client", lg); err != nil {
				return nil, err
			}
		}
	}

	// Check cluster CA secret exists if configured
	// NOTE: We don't fail if the CA key is missing - the OIDCTokenProvider supports TOFU
	// (Trust On First Use) which will auto-discover the CA and persist it to the secret
	if ref.CASecretRef != nil {
		caKey := client.ObjectKey{Namespace: ref.CASecretRef.Namespace, Name: ref.CASecretRef.Name}
		caSec := corev1.Secret{}
		if err := ccc.Client.Get(ctx, caKey, &caSec); err != nil {
			// Secret doesn't exist at all - this is an error (we need a place to persist TOFU CA)
			msg := "Referenced cluster CA secret missing or unreadable"
			lg.Warnw(msg,
				"cluster", cc.Name,
				"secret", ref.CASecretRef.Name,
				"secretNamespace", ref.CASecretRef.Namespace,
				"error", err)
			if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg+": "+err.Error(), corev1.EventTypeWarning, lg); err2 != nil {
				lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
			}
			return nil, err
		}
		ccc.reportCASecretKeyState(cc, ref.CASecretRef, &caSec, lg)
	}

	lg.Debugw("ClusterConfig OIDC from IdentityProvider validated",
		"cluster", cc.Name,
		"identityProvider", ref.Name,
		"server", ref.Server,
		"hasRefreshToken", ref.RefreshTokenSecretRef != nil,
		"hasTokenExchange", ref.TokenExchange != nil && ref.TokenExchange.Enabled,
		"fallbackPolicy", string(ref.FallbackPolicy))

	// Use the OIDCTokenProvider to get a rest.Config - it handles resolving the IdentityProvider
	tokenProvider := cluster.NewOIDCTokenProvider(ccc.Client, lg)
	restCfg, err := tokenProvider.GetRESTConfig(ctx, cc)
	if err != nil {
		// Handle typed errors for more specific conditions
		return ccc.handleOIDCAuthError(ctx, cc, restCfg, err, lg)
	}

	// Auth succeeded without degradation — clear any stale DegradedAuth/RefreshTokenExpired
	// conditions from previous check cycles so operators see recovery.
	ccc.clearOIDCDegradedConditions(ctx, cc, lg)

	return restCfg, nil
}

// validateSecretExists checks that a referenced Secret exists and contains the expected key.
func (ccc ClusterConfigChecker) validateSecretExists(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, secretRef *breakglassv1alpha1.SecretKeyReference, description string, lg *zap.SugaredLogger) error {
	key := client.ObjectKey{Namespace: secretRef.Namespace, Name: secretRef.Name}
	sec := corev1.Secret{}
	if err := ccc.Client.Get(ctx, key, &sec); err != nil {
		msg := fmt.Sprintf("Referenced %s secret missing or unreadable", description)
		lg.Warnw(msg,
			"cluster", cc.Name,
			"secret", secretRef.Name,
			"secretNamespace", secretRef.Namespace,
			"error", err)
		if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg+": "+err.Error(), corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
		return err
	}

	keyName := secretRef.Key
	if keyName == "" {
		// Default to "value" to match SecretKeyReference.key default in CRD/OpenAPI.
		// This avoids inconsistencies between checker, token provider, and docs.
		keyName = "value"
	}
	if _, ok := sec.Data[keyName]; !ok {
		msg := fmt.Sprintf("Referenced %s secret missing key: %s", description, keyName)
		lg.Warnw(msg,
			"cluster", cc.Name,
			"secret", secretRef.Name,
			"secretNamespace", secretRef.Namespace)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return errors.New(msg)
	}

	return nil
}

// handleOIDCAuthError handles errors from OIDCTokenProvider.GetRESTConfig,
// checking for typed errors to set more specific conditions.
// When ErrDegradedAuth is returned, the caller must pass the restCfg which is
// still valid (fallback auth succeeded). handleOIDCAuthError returns it as-is.
func (ccc ClusterConfigChecker) handleOIDCAuthError(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, restCfg *rest.Config, err error, lg *zap.SugaredLogger) (*rest.Config, error) {
	if errors.Is(err, cluster.ErrDegradedAuth) {
		// Degraded auth: primary refresh token failed but fallback succeeded.
		// Set DegradedAuth condition but don't fail — the cluster is still reachable.
		baseMsg := "Primary auth degraded, using fallback credentials"
		msg := baseMsg
		if cause := errors.Unwrap(err); cause != nil {
			msg = fmt.Sprintf("%s: %v", baseMsg, cause)
		}
		lg.Warnw(baseMsg, "cluster", cc.Name, "error", err)
		if err2 := ccc.setCondition(ctx, cc,
			breakglassv1alpha1.ClusterConfigConditionDegradedAuth,
			metav1.ConditionTrue,
			breakglassv1alpha1.ClusterConfigReasonDegradedAuth,
			msg, corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to set DegradedAuth condition", "cluster", cc.Name, "error", err2)
		}
		return restCfg, nil
	}

	if errors.Is(err, cluster.ErrRefreshTokenExpired) {
		// Refresh token expired/revoked and fallback policy is None
		msg := "Refresh token expired or revoked: " + err.Error()
		lg.Warnw(msg, "cluster", cc.Name)
		if err2 := ccc.setCondition(ctx, cc,
			breakglassv1alpha1.ClusterConfigConditionRefreshTokenExpired,
			metav1.ConditionTrue,
			breakglassv1alpha1.ClusterConfigReasonRefreshTokenExpired,
			msg, corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
		// Also set Ready=False
		if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err2 != nil {
			lg.Warnw("failed to persist Ready=False for ClusterConfig", "cluster", cc.Name, "error", err2)
		}
		return nil, err
	}

	// Default: generic failure
	msg := "Failed to build OIDC rest config: " + err.Error()
	lg.Warnw(msg, "cluster", cc.Name)
	if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err2 != nil {
		lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
	}
	return nil, err
}

// clearOIDCDegradedConditions clears DegradedAuth and RefreshTokenExpired
// conditions when OIDC auth succeeds without degradation. This prevents stale
// conditions from persisting after recovery (e.g., refresh token rotation).
func (ccc ClusterConfigChecker) clearOIDCDegradedConditions(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, lg *zap.SugaredLogger) {
	// Re-fetch latest to check current condition state
	var latest breakglassv1alpha1.ClusterConfig
	if err := ccc.Client.Get(ctx, client.ObjectKeyFromObject(cc), &latest); err != nil {
		lg.Warnw("failed to fetch ClusterConfig for condition clearing", "cluster", cc.Name, "error", err)
		return
	}

	for _, condType := range []breakglassv1alpha1.ClusterConfigConditionType{
		breakglassv1alpha1.ClusterConfigConditionDegradedAuth,
		breakglassv1alpha1.ClusterConfigConditionRefreshTokenExpired,
	} {
		// Only clear if the condition is currently True (actual transition)
		existing := apimeta.FindStatusCondition(latest.Status.Conditions, string(condType))
		if existing == nil || existing.Status == metav1.ConditionFalse {
			continue
		}
		if err := ccc.setCondition(ctx, cc,
			condType,
			metav1.ConditionFalse,
			breakglassv1alpha1.ClusterConfigReasonAuthRecovered,
			"OIDC auth recovered; primary credentials are healthy",
			corev1.EventTypeNormal, lg); err != nil {
			lg.Warnw("failed to clear condition on recovery", "cluster", cc.Name, "condition", condType, "error", err)
		}
	}
}

// setCondition sets a specific (non-Ready) condition on the ClusterConfig.
func (ccc ClusterConfigChecker) setCondition(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig,
	condType breakglassv1alpha1.ClusterConfigConditionType,
	status metav1.ConditionStatus,
	reason breakglassv1alpha1.ClusterConfigConditionReason,
	message string, eventType string, lg *zap.SugaredLogger) error {
	// Re-fetch latest
	var latest breakglassv1alpha1.ClusterConfig
	if err := ccc.Client.Get(ctx, client.ObjectKeyFromObject(cc), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}

	now := metav1.Now()
	condition := metav1.Condition{
		Type:               string(condType),
		Status:             status,
		ObservedGeneration: latest.Generation,
		Reason:             string(reason),
		Message:            message,
		LastTransitionTime: now,
	}
	apimeta.SetStatusCondition(&latest.Status.Conditions, condition)

	if err := ccc.applyStatus(ctx, &latest); err != nil {
		if apierrors.IsConflict(err) {
			return nil
		}
		return err
	}

	if ccc.Recorder != nil {
		eventReason := string(reason)
		ccc.Recorder.Eventf(&latest, nil, eventType, eventReason, eventReason, "%s", message)
	}

	return nil
}

// validateDirectOIDCAuth validates direct oidcAuth configuration
func (ccc ClusterConfigChecker) validateDirectOIDCAuth(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, lg *zap.SugaredLogger) (*rest.Config, error) {
	oidcConfig := cc.Spec.OIDCAuth

	// Validate required fields
	if oidcConfig.IssuerURL == "" || oidcConfig.ClientID == "" || oidcConfig.Server == "" {
		msg := "OIDC config missing required fields (issuerURL, clientID, or server)"
		lg.Warnw(msg,
			"cluster", cc.Name,
			"issuerURL", oidcConfig.IssuerURL,
			"clientID", oidcConfig.ClientID,
			"server", oidcConfig.Server)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}

	// Validate refresh token secret if configured
	if oidcConfig.RefreshTokenSecretRef != nil {
		if err := ccc.validateSecretExists(ctx, cc, oidcConfig.RefreshTokenSecretRef, "refresh token", lg); err != nil {
			return nil, err
		}
	}

	// Client secret is required unless refresh token or token exchange is configured
	if oidcConfig.ClientSecretRef == nil && oidcConfig.RefreshTokenSecretRef == nil && (oidcConfig.TokenExchange == nil || !oidcConfig.TokenExchange.Enabled) {
		msg := "OIDC config missing clientSecretRef (required unless refreshTokenSecretRef or tokenExchange is configured)"
		lg.Warnw(msg, "cluster", cc.Name)
		if err := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg, corev1.EventTypeWarning, lg); err != nil {
			lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err)
		}
		return nil, errors.New(msg)
	}

	// Validate client secret if provided
	if oidcConfig.ClientSecretRef != nil {
		if err := ccc.validateSecretExists(ctx, cc, oidcConfig.ClientSecretRef, "OIDC client", lg); err != nil {
			return nil, err
		}
	}

	// Validate token exchange subject token secret if configured
	if oidcConfig.TokenExchange != nil && oidcConfig.TokenExchange.Enabled && oidcConfig.TokenExchange.SubjectTokenSecretRef != nil {
		if err := ccc.validateSecretExists(ctx, cc, oidcConfig.TokenExchange.SubjectTokenSecretRef, "subject token", lg); err != nil {
			return nil, err
		}
	}

	// Check CA certificate secret exists if configured
	if oidcConfig.CASecretRef != nil {
		caKey := client.ObjectKey{Namespace: oidcConfig.CASecretRef.Namespace, Name: oidcConfig.CASecretRef.Name}
		caSec := corev1.Secret{}
		if err := ccc.Client.Get(ctx, caKey, &caSec); err != nil {
			msg := "Referenced cluster CA secret missing or unreadable"
			lg.Warnw(msg,
				"cluster", cc.Name,
				"secret", oidcConfig.CASecretRef.Name,
				"secretNamespace", oidcConfig.CASecretRef.Namespace,
				"error", err)
			if err2 := ccc.setStatusAndEvent(ctx, cc, breakglassv1alpha1.ConditionTypeFailed, msg+": "+err.Error(), corev1.EventTypeWarning, lg); err2 != nil {
				lg.Warnw("failed to persist status/event for ClusterConfig", "cluster", cc.Name, "error", err2)
			}
			return nil, err
		}
		ccc.reportCASecretKeyState(cc, oidcConfig.CASecretRef, &caSec, lg)
	}

	lg.Debugw("ClusterConfig OIDC config validated",
		"cluster", cc.Name,
		"issuerURL", oidcConfig.IssuerURL,
		"clientID", oidcConfig.ClientID,
		"server", oidcConfig.Server,
		"hasRefreshToken", oidcConfig.RefreshTokenSecretRef != nil,
		"hasTokenExchange", oidcConfig.TokenExchange != nil && oidcConfig.TokenExchange.Enabled,
		"fallbackPolicy", string(oidcConfig.FallbackPolicy))

	// Use the OIDCTokenProvider to get a rest.Config and validate we can get a token
	tokenProvider := cluster.NewOIDCTokenProvider(ccc.Client, lg)
	restCfg, err := tokenProvider.GetRESTConfig(ctx, cc)
	if err != nil {
		// Handle typed errors for more specific conditions
		return ccc.handleOIDCAuthError(ctx, cc, restCfg, err, lg)
	}

	// Auth succeeded without degradation — clear any stale DegradedAuth/RefreshTokenExpired
	// conditions from previous check cycles so operators see recovery.
	ccc.clearOIDCDegradedConditions(ctx, cc, lg)

	return restCfg, nil
}

// reportCASecretKeyState inspects a caSecretRef target Secret and surfaces the
// three states an operator needs to distinguish. It never fails the check: this
// is an emergency-access tool and a CA that is merely stored under an
// unexpected key must not block spoke access during an incident.
//
//  1. Pin present under the canonical key (or an explicitly configured key) —
//     debug log only, nothing to do.
//  2. Pin present only under the legacy read key ("value") while caSecretRef.key
//     is omitted — the historical write/read key mismatch. Warn and emit an
//     event; the runtime still reads it and migrates it on the next TOFU write.
//  3. No pin under any key a read resolves to — TOFU will bootstrap and persist.
func (ccc ClusterConfigChecker) reportCASecretKeyState(
	cc *breakglassv1alpha1.ClusterConfig,
	secretRef *breakglassv1alpha1.SecretKeyReference,
	caSec *corev1.Secret,
	lg *zap.SugaredLogger,
) {
	ca, key, legacy := cluster.ReadPinnedCA(caSec, secretRef)
	switch {
	case len(ca) == 0:
		lg.Infow("CA key not found in secret, TOFU will attempt to discover and persist",
			"cluster", cc.Name,
			"secret", secretRef.Name,
			"secretNamespace", secretRef.Namespace,
			"key", breakglassv1alpha1.ResolveSecretKey(secretRef, breakglassv1alpha1.DefaultCASecretKey))
	case legacy:
		msg := fmt.Sprintf("Cluster CA secret %s/%s stores the pinned CA under the legacy key %q "+
			"while caSecretRef.key is unset; the canonical key is %q. The CA is still honoured and will be "+
			"migrated on the next TOFU write. Set caSecretRef.key explicitly to pin it permanently.",
			secretRef.Namespace, secretRef.Name, key, breakglassv1alpha1.DefaultCASecretKey)
		lg.Warnw(msg, "cluster", cc.Name, "legacyKey", key,
			"canonicalKey", breakglassv1alpha1.DefaultCASecretKey)
		if ccc.Recorder != nil {
			ccc.Recorder.Eventf(cc, nil, corev1.EventTypeWarning,
				"ClusterCASecretLegacyKey", "ClusterCASecretLegacyKey", "%s", msg)
		}
	default:
		lg.Debugw("Cluster CA pin present in secret",
			"cluster", cc.Name, "secret", secretRef.Name,
			"secretNamespace", secretRef.Namespace, "key", key)
	}
}

func (ccc ClusterConfigChecker) setStatusAndEvent(ctx context.Context, cc *breakglassv1alpha1.ClusterConfig, phase, message, eventType string, lg *zap.SugaredLogger) error {
	// Determine condition status and reason first for skip check
	isSuccess := phase == breakglassv1alpha1.ConditionTypeReady
	failureType := ""
	if !isSuccess {
		failureType = determineClusterConfigFailureType(message)
	}

	// Determine if this is OIDC auth
	authType := cc.Spec.AuthType
	isOIDC := authType == breakglassv1alpha1.ClusterAuthTypeOIDC

	// Determine condition status and reason
	var conditionStatus metav1.ConditionStatus
	var conditionReason breakglassv1alpha1.ClusterConfigConditionReason

	if isSuccess {
		conditionStatus = metav1.ConditionTrue
		if isOIDC {
			conditionReason = breakglassv1alpha1.ClusterConfigReasonOIDCValidated
		} else {
			conditionReason = breakglassv1alpha1.ClusterConfigReasonKubeconfigValidated
		}
	} else {
		conditionStatus = metav1.ConditionFalse
		switch failureType {
		// OIDC-specific reasons
		case "oidc_discovery":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonOIDCDiscoveryFailed
		case "oidc_token":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonOIDCTokenFailed
		case "oidc_refresh":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonOIDCRefreshFailed
		case "oidc_config":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonOIDCConfigMissing
		case "oidc_ca_missing":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonOIDCCAMissing
		case "tofu":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonTOFUFailed
		// Kubeconfig-specific reasons
		case "secret_missing":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonSecretMissing
		case "secret_key_missing":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonSecretKeyMissing
		case "parse":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonKubeconfigInvalid
		case "connection":
			conditionReason = breakglassv1alpha1.ClusterConfigReasonClusterUnreachable
		default:
			conditionReason = breakglassv1alpha1.ClusterConfigReasonValidationFailed
		}
	}

	// Re-fetch the object to get the latest version and check if we should skip
	var latest breakglassv1alpha1.ClusterConfig
	if err := ccc.Client.Get(ctx, client.ObjectKeyFromObject(cc), &latest); err != nil {
		if apierrors.IsNotFound(err) {
			lg.Debugw("ClusterConfig deleted before status update, skipping", "cluster", cc.Name)
			return nil
		}
		lg.Warnw("Failed to re-fetch ClusterConfig for status update", "cluster", cc.Name, "error", err)
		return err
	}

	// Use StatusCoordinator to check if we should skip the status update
	coordinator := utils.NewStatusCoordinator()
	skipInfo := coordinator.ShouldSkipStatusUpdateDetailed(
		latest.Status.Conditions,
		string(breakglassv1alpha1.ClusterConfigConditionReady),
		conditionStatus,
		string(conditionReason),
	)
	if skipInfo.Skipped {
		lg.Debugw("ClusterConfig status recently updated, skipping",
			"cluster", cc.Name,
			"skipReason", skipInfo.Reason,
			"lastUpdateAge", skipInfo.LastUpdateAge,
		)
		if ccc.Recorder != nil {
			ccc.Recorder.Eventf(&latest, nil, corev1.EventTypeNormal, "StatusUpdateSkipped", "StatusUpdateSkipped",
				"Skipped status update: %s (last update %v ago)", skipInfo.Reason, skipInfo.LastUpdateAge.Truncate(time.Second))
		}
		return nil
	}

	// update status with conditions
	now := metav1.Now()

	// Update condition with typed constant
	condition := metav1.Condition{
		Type:               string(breakglassv1alpha1.ClusterConfigConditionReady),
		Status:             conditionStatus,
		ObservedGeneration: latest.Generation,
		Reason:             string(conditionReason),
		Message:            message,
		LastTransitionTime: now,
	}
	apimeta.SetStatusCondition(&latest.Status.Conditions, condition)
	latest.Status.ObservedGeneration = latest.Generation

	// Persist status using SSA against the status subresource.
	if err := ccc.applyStatus(ctx, &latest); err != nil {
		if apierrors.IsConflict(err) {
			lg.Debugw("Conflict updating ClusterConfig status, another controller likely handled it", "cluster", cc.Name)
			return nil
		}
		lg.Warnw("failed to update ClusterConfig status", "cluster", cc.Name, "error", err)
		return err
	}
	lg.Debugw("ClusterConfig status updated successfully", "cluster", cc.Name, "ready", isSuccess)
	// emit event if recorder present
	if ccc.Recorder != nil {
		eventReason := "ClusterConfigValidationFailed"
		if isSuccess {
			eventReason = "ClusterConfigValidationSucceeded"
			lg.Debugw("Emitting Normal event for ClusterConfig", "cluster", cc.Name, "message", message)
		} else {
			lg.Debugw("Emitting Warning event for ClusterConfig", "cluster", cc.Name, "message", message)
		}
		ccc.Recorder.Eventf(&latest, nil, eventType, eventReason, eventReason, "%s", message)
	} else {
		lg.Warnw("No Event recorder configured; skipping Kubernetes Event emission", "cluster", cc.Name)
	}
	return nil
}

func (ccc *ClusterConfigChecker) applyStatus(ctx context.Context, config *breakglassv1alpha1.ClusterConfig) error {
	return ssa.ApplyClusterConfigStatus(ctx, ccc.Client, config)
}

// checkClusterReachable tries to perform a simple discovery (server version) to ensure the cluster is reachable
func checkClusterReachable(ctx context.Context, cfg *rest.Config) error {
	d, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return err
	}
	timeoutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err = d.RESTClient().Get().AbsPath("/version").Do(timeoutCtx).Raw()
	return err
}

// StatusUpdateHelper provides methods to update ClusterConfig status with complete state exposure
type StatusUpdateHelper struct {
	message   string
	eventType string // "Normal" or "Warning"
	phase     string // "Ready" or "Failed"
}

// NewStatusUpdateHelper creates a new helper for standardized status updates
func NewStatusUpdateHelper(phase, message, eventType string) *StatusUpdateHelper {
	return &StatusUpdateHelper{
		phase:     phase,
		message:   message,
		eventType: eventType,
	}
}

// DescribeFailure provides a human-readable description of what failed and why
func DescribeFailure(failureType, message string) (failureCategory, advice string) {
	switch failureType {
	// Refresh token / fallback failures
	case "refresh_token_expired":
		return "refresh_token_expired", fmt.Sprintf("Offline refresh token has expired or been revoked. Obtain a new token and update the secret. Error: %s", message)
	case "degraded_auth":
		return "degraded_auth", fmt.Sprintf("Primary auth (refresh token) failed; operating with fallback credentials. Re-provision the refresh token to restore preferred auth flow. Error: %s", message)
	case "refresh_token_secret_missing":
		return "refresh_token_secret_missing", "Referenced refresh token secret doesn't exist, is inaccessible, or missing the expected key. Check refreshTokenSecretRef."
	// OIDC-specific failures
	case "oidc_discovery":
		return "oidc_discovery_failed", fmt.Sprintf("OIDC discovery failed. Check issuer URL is correct and reachable. Error: %s", message)
	case "oidc_token":
		return "oidc_token_failed", fmt.Sprintf("Failed to obtain OIDC token. Check client ID/secret and issuer configuration. Error: %s", message)
	case "oidc_refresh":
		return "oidc_refresh_failed", fmt.Sprintf("Failed to refresh OIDC token. Token may have been revoked. Error: %s", message)
	case "oidc_config":
		return "oidc_config_missing", "OIDC configuration is incomplete. Ensure issuerURL, clientID, and server are set."
	case "oidc_ca_missing":
		return "oidc_ca_secret_missing", "Referenced cluster CA secret doesn't exist or is inaccessible. Check caSecretRef."
	case "tofu":
		return "tofu_failed", fmt.Sprintf("TOFU (Trust On First Use) failed. Could not fetch API server certificate. Error: %s", message)
	// Kubeconfig-specific failures
	case "connection":
		return "connection_failed", fmt.Sprintf("Cluster is unreachable. Check network connectivity and cluster status. Error: %s", message)
	case "parse":
		return "kubeconfig_parse_error", fmt.Sprintf("Kubeconfig is invalid or malformed. Verify the secret data. Error: %s", message)
	case "secret_missing":
		return "secret_not_found", "Referenced kubeconfig secret doesn't exist or is inaccessible. Check secret name and namespace."
	case "secret_key_missing":
		return "secret_key_missing", "Kubeconfig secret exists but is missing the required key. Check secret data keys."
	case "not_configured":
		return "not_configured", "ClusterConfig.spec.kubeconfigSecretRef is not configured. Configure the secret reference."
	default:
		return "validation_failed", fmt.Sprintf("Configuration validation failed: %s", message)
	}
}

// determineClusterConfigFailureType categorizes the failure message to populate appropriate status fields
func determineClusterConfigFailureType(message string) string {
	lowerMsg := strings.ToLower(message)
	switch {
	// Refresh token / fallback failures
	case strings.Contains(lowerMsg, "refresh token expired") || strings.Contains(lowerMsg, "refresh token revoked"):
		return "refresh_token_expired"
	case strings.Contains(lowerMsg, "degraded auth") || strings.Contains(lowerMsg, "fallback credentials"):
		return "degraded_auth"
	case strings.Contains(lowerMsg, "refresh token secret"):
		return "refresh_token_secret_missing"
	// OIDC-specific failures
	case strings.Contains(lowerMsg, "oidc") && strings.Contains(lowerMsg, "discovery"):
		return "oidc_discovery"
	case strings.Contains(lowerMsg, "oidc") && strings.Contains(lowerMsg, "token"):
		return "oidc_token"
	case strings.Contains(lowerMsg, "refresh"):
		return "oidc_refresh"
	case strings.Contains(lowerMsg, "tofu"):
		return "tofu"
	case strings.Contains(lowerMsg, "oidc") && strings.Contains(lowerMsg, "config"):
		return "oidc_config"
	case strings.Contains(lowerMsg, "ca secret") || (strings.Contains(lowerMsg, "ca") && strings.Contains(lowerMsg, "missing")):
		return "oidc_ca_missing"
	// Kubeconfig-specific failures
	case strings.Contains(message, "secret missing") || strings.Contains(message, "not found"):
		return "secret_missing"
	case strings.Contains(message, "missing key"):
		return "secret_key_missing"
	case strings.Contains(message, "parse failed"):
		return "parse"
	case strings.Contains(message, "unreachable") || strings.Contains(message, "dial"):
		return "connection"
	default:
		return "validation"
	}
}

// overridable function variables for unit testing
var RestConfigFromKubeConfig = embeddedRESTConfigFromKubeConfig
var CheckClusterReachable = func(ctx context.Context, cfg *rest.Config) error { return checkClusterReachable(ctx, cfg) }

func embeddedRESTConfigFromKubeConfig(data []byte) (*rest.Config, error) {
	registry, err := remoteclient.New(remoteclient.Options{})
	if err != nil {
		return nil, err
	}
	key := types.NamespacedName{Namespace: "readiness", Name: "kubeconfig"}
	defer registry.Remove(key)
	if err := registry.Refresh(context.Background(), key, data); err != nil {
		return nil, err
	}
	config, _ := registry.Config(key)
	return config, nil
}
