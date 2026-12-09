// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"go.uber.org/zap"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// validateRotatedRefreshTokenKey rejects a rotatedRefreshTokenKey that aliases
// any key the seed token may be read from. Returns nil when the key is safe.
func validateRotatedRefreshTokenKey(rotatedKey string, ref *breakglassv1alpha1.SecretKeyReference, fieldPath *field.Path) *field.Error {
	reserved := breakglassv1alpha1.ReservedRefreshTokenKeys(ref)
	if !slices.Contains(reserved, rotatedKey) {
		return nil
	}
	return field.Invalid(fieldPath.Child("rotatedRefreshTokenKey"), rotatedKey,
		fmt.Sprintf("must differ from the key in refreshTokenSecretRef to avoid overwriting the original token "+
			"(reserved seed-token keys: %s)", strings.Join(reserved, ", ")))
}

// getWebhookReader returns the preferred client.Reader for webhook validations.
// It prioritizes the shared cache when available to minimize API calls.
func getWebhookReader() client.Reader {
	if webhookCache != nil {
		return webhookCache
	}
	return webhookClient
}

// ensureClusterWideUniqueName enforces cluster-wide name uniqueness by checking
// whether another object with the same name exists in a different namespace.
// list should be an empty typed list (e.g., &BreakglassSessionList{}).
func ensureClusterWideUniqueName(
	ctx context.Context,
	list client.ObjectList,
	namespace, name string,
	path *field.Path,
) field.ErrorList {
	reader := getWebhookReader()
	if reader == nil || list == nil || path == nil || name == "" {
		return nil
	}

	if ctx == nil {
		zap.S().Warnw("ensureClusterWideUniqueName called without context, using fallback")
		ctx = context.Background()
	}

	if err := listObjectsByName(ctx, reader, list, name); err != nil {
		return field.ErrorList{field.InternalError(path, err)}
	}

	var errs field.ErrorList
	stopErr := errors.New("cluster name conflict detected")
	if err := meta.EachListItem(list, func(obj runtime.Object) error {
		accessor, err := meta.Accessor(obj)
		if err != nil {
			return err
		}
		if accessor.GetName() != name {
			return nil
		}
		if accessor.GetNamespace() == namespace {
			return nil
		}
		msg := fmt.Sprintf("name must be unique cluster-wide; conflicting namespace=%s", accessor.GetNamespace())
		errs = append(errs, field.Duplicate(path, msg))
		return stopErr
	}); err != nil && !errors.Is(err, stopErr) {
		errs = append(errs, field.InternalError(path, err))
	}

	return errs
}

// listObjectsByName attempts to narrow the query using a metadata.name field
// selector. When the underlying cache does not have the index, it falls back to
// a full list.
func listObjectsByName(ctx context.Context, reader client.Reader, list client.ObjectList, name string) error {
	if name == "" {
		return nil
	}

	if err := reader.List(ctx, list, client.MatchingFields{"metadata.name": name}); err != nil {
		if fallbackErr := reader.List(ctx, list); fallbackErr != nil {
			return fmt.Errorf("list by name for %T failed: %w; fallback list failed: %w", list, err, fallbackErr)
		}
	}

	return nil
}

// ensureClusterWideUniqueIssuer enforces cluster-wide issuer uniqueness for IdentityProviders.
// It validates that the Issuer field is unique and no other IdentityProvider uses the same issuer.
func ensureClusterWideUniqueIssuer(
	ctx context.Context,
	issuer string,
	currentName string,
	path *field.Path,
) field.ErrorList {
	issuer = strings.TrimRight(issuer, "/")
	if issuer == "" {
		return nil
	}

	// Validate issuer is a valid HTTPS URL
	if errs := validateHTTPSURL(issuer, path); len(errs) > 0 {
		return errs
	}

	reader := getWebhookReader()
	if reader == nil || path == nil {
		return nil
	}

	// Use provided context with timeout boundary for webhook operations
	// Webhooks must respond within 10 seconds per Kubernetes admission webhook requirements
	if ctx == nil {
		zap.S().Errorw("CRITICAL: ensureClusterWideUniqueIssuer called without context - creating timeout-bounded fallback")
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}

	// List all IdentityProviders and check for issuer conflicts
	list := &breakglassv1alpha1.IdentityProviderList{}
	if err := reader.List(ctx, list); err != nil {
		return field.ErrorList{field.InternalError(path, err)}
	}

	var errs field.ErrorList
	if err := meta.EachListItem(list, func(obj runtime.Object) error {
		idp, ok := obj.(*breakglassv1alpha1.IdentityProvider)
		if !ok {
			return nil
		}
		// Skip self
		if idp.Name == currentName {
			return nil
		}
		// Check for issuer conflict
		effectiveIssuer := idp.Spec.Issuer
		if effectiveIssuer == "" {
			effectiveIssuer = idp.Spec.OIDC.Authority
		}
		if strings.TrimRight(effectiveIssuer, "/") == issuer {
			msg := fmt.Sprintf("issuer must be unique cluster-wide; conflicting IdentityProvider=%s", idp.Name)
			errs = append(errs, field.Duplicate(path, msg))
			return errors.New("issuer conflict detected")
		}
		return nil
	}); err != nil && err.Error() != "issuer conflict detected" {
		errs = append(errs, field.InternalError(path, err))
	}

	return errs
}

// validateIdentityProviderRefs ensures that all referenced IdentityProviders exist and are enabled.
// Empty refs list is valid (means accept all enabled IDPs).
func validateIdentityProviderRefs(
	ctx context.Context,
	refs []string,
	path *field.Path,
) field.ErrorList {
	if len(refs) == 0 {
		// Empty refs is valid - means accept all enabled IDPs
		return nil
	}

	var errs field.ErrorList
	errs = append(errs, breakglassv1alpha1.ValidateStringListNoDuplicates(refs, path)...)

	for i, ref := range refs {
		if ref == "" {
			errs = append(errs, field.Required(path.Index(i), "identity provider reference cannot be empty"))
		}
	}

	reader := getWebhookReader()
	if reader == nil || path == nil {
		return errs
	}

	if ctx == nil {
		zap.S().Warnw("validateIdentityProviderRefs called without context, using fallback")
		ctx = context.Background()
	}

	// List all IdentityProviders
	idpList := &breakglassv1alpha1.IdentityProviderList{}
	if err := reader.List(ctx, idpList); err != nil {
		errs = append(errs, field.InternalError(path, err))
		return errs
	}

	// Build map of available enabled providers
	enabledProviders := make(map[string]bool)
	for i := range idpList.Items {
		idp := &idpList.Items[i]
		if !idp.Spec.Disabled {
			enabledProviders[idp.Name] = true
		}
	}

	// Check that all refs point to valid, enabled providers
	for i, ref := range refs {
		if ref == "" {
			continue
		}
		if !enabledProviders[ref] {
			errs = append(errs, field.NotFound(path.Index(i), ref))
		}
	}

	return errs
}

// validateMailProviderReference currently no-ops during admission. Runtime reconcilers surface
// missing/disabled MailProviders via conditions and events to avoid blocking CR creation.
func validateMailProviderReference(ctx context.Context, mailProvider string, path *field.Path) field.ErrorList {
	if mailProvider == "" || path == nil {
		return nil
	}

	reader := getWebhookReader()
	if reader == nil {
		return nil
	}

	if ctx == nil {
		zap.S().Warnw("validateMailProviderReference called without context, using fallback")
		ctx = context.Background()
	}

	mailProviderObj := &breakglassv1alpha1.MailProvider{}
	if err := reader.Get(ctx, client.ObjectKey{Name: mailProvider}, mailProviderObj); err != nil {
		if apierrors.IsNotFound(err) {
			return field.ErrorList{field.NotFound(path, mailProvider)}
		}
		return field.ErrorList{field.InternalError(path, err)}
	}

	if mailProviderObj.Spec.Disabled {
		return field.ErrorList{field.Invalid(path, mailProvider, "referenced MailProvider is disabled")}
	}

	return nil
}

// validateIdentityProviderFields ensures that IDP tracking fields (Name and Issuer) are consistent if both are set.
// These fields are typically populated during session creation and are optional for manual creation.
// Note: namePath and issuerPath must be non-nil field paths (typically provided by the webhook framework).
func validateIdentityProviderFields(
	ctx context.Context,
	idpName string,
	idpIssuer string,
	namePath *field.Path,
	issuerPath *field.Path,
) field.ErrorList {
	// If both fields are empty, that's valid (IDP not yet set during session lifecycle)
	if idpName == "" && idpIssuer == "" {
		return nil
	}

	// Validate that field paths are provided (required precondition)
	if namePath == nil || issuerPath == nil {
		return nil
	}

	reader := getWebhookReader()
	if reader == nil {
		return nil
	}

	if ctx == nil {
		zap.S().Warnw("validateIdentityProviderFields called without context, using fallback")
		ctx = context.Background()
	}

	var errs field.ErrorList

	// If name is set, verify the IDP exists and is enabled
	if idpName != "" {
		idp := &breakglassv1alpha1.IdentityProvider{}
		if err := reader.Get(ctx, client.ObjectKey{Name: idpName}, idp); err != nil {
			errs = append(errs, field.NotFound(namePath, idpName))
		} else if idp.Spec.Disabled {
			errs = append(errs, field.Invalid(namePath, idpName, "referenced IdentityProvider is disabled"))
		} else if idpIssuer != "" {
			// Use the same effective issuer as authentication: authority is only
			// a fallback when the provider has no explicit issuer.
			expectedIssuer := idp.Spec.Issuer
			if expectedIssuer == "" {
				expectedIssuer = idp.Spec.OIDC.Authority
			}
			if strings.TrimRight(idpIssuer, "/") != strings.TrimRight(expectedIssuer, "/") {
				errs = append(errs, field.Invalid(issuerPath, idpIssuer, fmt.Sprintf("issuer does not match IdentityProvider %s (expected %s)", idpName, expectedIssuer)))
			}
		}
	}

	return errs
}

func clusterMatchesValidationPattern(cluster string, pattern string) bool {
	if !strings.ContainsAny(pattern, "*?[") {
		return pattern == cluster
	}
	matched, err := path.Match(pattern, cluster)
	if err != nil {
		// Existing malformed escalations should not make new BreakglassSession
		// admission fail. BreakglassEscalation admission rejects invalid globs.
		return false
	}
	return matched
}

func escalationMatchesSessionClusterForValidation(escalation *breakglassv1alpha1.BreakglassEscalation, cluster string) bool {
	if escalation == nil {
		return false
	}
	for _, allowedCluster := range escalation.Spec.Allowed.Clusters {
		if clusterMatchesValidationPattern(cluster, allowedCluster) {
			return true
		}
	}
	for _, clusterConfigRef := range escalation.Spec.ClusterConfigRefs {
		if clusterMatchesValidationPattern(cluster, clusterConfigRef) {
			return true
		}
	}
	return false
}

// the session is allowed by the associated escalation rule.
// This is Session Authorization Webhook validation.
//
// Rules:
// - If session.identityProviderName is not set, authorization passes (single-IDP or manual creation)
// - Finds all escalations that match the session's cluster and grantedGroup
// - Resolves the effective allowed-IDP list per escalation:
//   - Uses AllowedIdentityProviders if set (legacy unified field)
//   - Falls back to AllowedIdentityProvidersForRequests if AllowedIdentityProviders is empty (new per-role field)
//   - The two fields are mutually exclusive per CRD validation, so at most one is set
//
// - If any matching escalation's effective list is non-empty, verifies session's IDP is in it
// - If all matching escalations have empty effective allowed-IDP lists, authorization passes (all IDPs allowed)
//
// This prevents users from using escalations that don't allow their IDP and provides
// defense-in-depth against IDP spoofing attempts.
func validateSessionIdentityProviderAuthorization(
	ctx context.Context,
	sessionCluster string,
	sessionGrantedGroup string,
	sessionIDPName string,
	path *field.Path,
) field.ErrorList {
	// If no IDP name is set, skip authorization check
	// (either single-IDP mode or manually created session)
	if sessionIDPName == "" {
		return nil
	}

	reader := getWebhookReader()
	if reader == nil || path == nil {
		return nil
	}

	if ctx == nil {
		zap.S().Warnw("validateSessionIdentityProviderAuthorization called without context, using fallback")
		ctx = context.Background()
	}

	// Load all escalations to find those matching this session's cluster and group
	escalationList := &breakglassv1alpha1.BreakglassEscalationList{}
	if err := reader.List(ctx, escalationList); err != nil {
		// Fail closed: if we can't load escalations, deny the request for security
		// This prevents potential authorization bypass during transient API errors
		return field.ErrorList{field.InternalError(path, fmt.Errorf("failed to list escalations for IDP authorization: %w", err))}
	}

	// Find escalations that match this session's cluster and grantedGroup
	var relevantEscalations []*breakglassv1alpha1.BreakglassEscalation
	for i := range escalationList.Items {
		esc := &escalationList.Items[i]

		// Check if escalation's escalatedGroup matches session's grantedGroup
		if esc.Spec.EscalatedGroup != sessionGrantedGroup {
			continue
		}

		if escalationMatchesSessionClusterForValidation(esc, sessionCluster) {
			relevantEscalations = append(relevantEscalations, esc)
		}
	}

	// If no escalations match this session, that's an error but should be caught elsewhere
	// We're only validating IDP authorization here
	if len(relevantEscalations) == 0 {
		return nil
	}

	// Multiple provider-specific escalations may intentionally share one
	// escalated group. A session is valid when at least one matching
	// escalation authorizes its authenticated provider; a sibling escalation
	// for another provider must not veto it.
	for _, esc := range relevantEscalations {
		// Resolve the effective allowed IDPs list:
		// - Prefer AllowedIdentityProviders (legacy unified field)
		// - Fall back to AllowedIdentityProvidersForRequests (new per-role field)
		// These fields are mutually exclusive per CRD validation, so at most one is set.
		allowedIDPs := esc.Spec.AllowedIdentityProviders
		if len(allowedIDPs) == 0 {
			allowedIDPs = esc.Spec.AllowedIdentityProvidersForRequests
		}

		// If escalation has no allowed IDPs in either field, all enabled IDPs are allowed
		if len(allowedIDPs) == 0 {
			return nil
		}

		// Check if session's IDP is in escalation's effective allowed list
		found := false
		for _, allowedIDP := range allowedIDPs {
			if allowedIDP == sessionIDPName {
				found = true
				break
			}
		}

		if !found {
			continue
		}
		return nil
	}

	esc := relevantEscalations[0]
	allowedIDPs := esc.Spec.AllowedIdentityProviders
	if len(allowedIDPs) == 0 {
		allowedIDPs = esc.Spec.AllowedIdentityProvidersForRequests
	}
	return field.ErrorList{field.Forbidden(
		path,
		fmt.Sprintf("IdentityProvider %q is not allowed by any matching escalation for group %q (example %q allows: %v)",
			sessionIDPName, sessionGrantedGroup, esc.Name, allowedIDPs),
	)}
}

// validateURLFormat validates that a string is a valid URL
func validateURLFormat(urlStr string, fieldPath *field.Path) field.ErrorList {
	if urlStr == "" {
		return nil
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, urlStr, fmt.Sprintf("invalid URL format: %v", err))}
	}

	var errs field.ErrorList

	// Require scheme
	if u.Scheme == "" {
		errs = append(errs, field.Invalid(fieldPath, urlStr, "URL must include scheme (http or https)"))
	}

	// Only allow http and https
	if u.Scheme != "http" && u.Scheme != "https" {
		errs = append(errs, field.Invalid(fieldPath, urlStr, "only http and https schemes are allowed"))
	}

	// Require host
	if u.Host == "" {
		errs = append(errs, field.Invalid(fieldPath, urlStr, "URL must include a host"))
	}

	return errs
}

// validateHTTPSURL ensures a URL is valid and uses HTTPS scheme
func validateHTTPSURL(urlStr string, fieldPath *field.Path) field.ErrorList {
	if urlStr == "" {
		return nil
	}

	if errs := validateURLFormat(urlStr, fieldPath); len(errs) > 0 {
		return errs
	}

	u, err := url.Parse(urlStr)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, urlStr, fmt.Sprintf("invalid URL format: %v", err))}
	}

	var errs field.ErrorList
	if u.Scheme != "https" {
		errs = append(errs, field.Invalid(fieldPath, urlStr, "only https scheme is allowed"))
	}

	return errs
}

// validateClusterAuthConfig validates that exactly one authentication method is configured
// for a ClusterConfig. Either kubeconfigSecretRef OR oidcAuth/oidcFromIdentityProvider must be specified, but not both.
func validateClusterAuthConfig(spec breakglassv1alpha1.ClusterConfigSpec, specPath *field.Path) field.ErrorList {
	var errs field.ErrorList

	hasKubeconfig := spec.KubeconfigSecretRef != nil
	hasOIDC := spec.OIDCAuth != nil
	hasOIDCFromIDP := spec.OIDCFromIdentityProvider != nil

	// Check that at least one auth method is specified
	if !hasKubeconfig && !hasOIDC && !hasOIDCFromIDP {
		errs = append(errs, field.Required(specPath,
			"either kubeconfigSecretRef, oidcAuth, or oidcFromIdentityProvider must be specified for cluster authentication"))
		return errs
	}

	// Check that only one auth method is specified (mutually exclusive)
	if hasKubeconfig && (hasOIDC || hasOIDCFromIDP) {
		errs = append(errs, field.Invalid(specPath, nil,
			"kubeconfigSecretRef is mutually exclusive with oidcAuth and oidcFromIdentityProvider"))
		return errs
	}

	// oidcAuth and oidcFromIdentityProvider are mutually exclusive
	if hasOIDC && hasOIDCFromIDP {
		errs = append(errs, field.Invalid(specPath, nil,
			"oidcAuth and oidcFromIdentityProvider are mutually exclusive"))
		return errs
	}

	// Validate authType matches the provided auth configuration
	if hasKubeconfig {
		if spec.AuthType != "" && spec.AuthType != breakglassv1alpha1.ClusterAuthTypeKubeconfig {
			errs = append(errs, field.Invalid(specPath.Child("authType"), spec.AuthType,
				"authType must be 'Kubeconfig' when kubeconfigSecretRef is specified"))
		}
		// Validate kubeconfigSecretRef fields
		if spec.KubeconfigSecretRef.Name == "" {
			errs = append(errs, field.Required(specPath.Child("kubeconfigSecretRef", "name"),
				"secret name is required"))
		}
		if spec.KubeconfigSecretRef.Namespace == "" {
			errs = append(errs, field.Required(specPath.Child("kubeconfigSecretRef", "namespace"),
				"secret namespace is required"))
		}
	}

	if hasOIDC || hasOIDCFromIDP {
		if spec.AuthType != "" && spec.AuthType != breakglassv1alpha1.ClusterAuthTypeOIDC {
			errs = append(errs, field.Invalid(specPath.Child("authType"), spec.AuthType,
				"authType must be 'OIDC' when oidcAuth or oidcFromIdentityProvider is specified"))
		}
		if hasOIDC {
			errs = append(errs, validateOIDCAuthConfig(spec.OIDCAuth, specPath.Child("oidcAuth"))...)
		}
		if hasOIDCFromIDP {
			errs = append(errs, validateOIDCFromIdentityProviderConfig(spec.OIDCFromIdentityProvider, specPath.Child("oidcFromIdentityProvider"))...)
		}
	}

	return errs
}

// validateOIDCFromIdentityProviderConfig validates the OIDC-from-IDP configuration.
func validateOIDCFromIdentityProviderConfig(cfg *breakglassv1alpha1.OIDCFromIdentityProviderConfig, fieldPath *field.Path) field.ErrorList {
	if cfg == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate required fields
	if cfg.Name == "" {
		errs = append(errs, field.Required(fieldPath.Child("name"), "IdentityProvider name is required"))
	}

	if cfg.Server == "" {
		errs = append(errs, field.Required(fieldPath.Child("server"), "cluster API server URL is required"))
	} else {
		errs = append(errs, validateHTTPSURL(cfg.Server, fieldPath.Child("server"))...)
	}

	// refreshTokenSecretRef and clientSecretRef are mutually exclusive
	if cfg.RefreshTokenSecretRef != nil && cfg.ClientSecretRef != nil {
		errs = append(errs, field.Invalid(fieldPath, nil,
			"refreshTokenSecretRef and clientSecretRef are mutually exclusive"))
	}

	// Validate clientSecretRef if provided
	if cfg.ClientSecretRef != nil {
		if cfg.ClientSecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("clientSecretRef", "name"), "secret name is required"))
		}
		if cfg.ClientSecretRef.Namespace == "" {
			errs = append(errs, field.Required(fieldPath.Child("clientSecretRef", "namespace"), "secret namespace is required"))
		}
	}

	// Validate refreshTokenSecretRef if provided
	if cfg.RefreshTokenSecretRef != nil {
		if cfg.RefreshTokenSecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("refreshTokenSecretRef", "name"), "secret name is required"))
		}
		if cfg.RefreshTokenSecretRef.Namespace == "" {
			errs = append(errs, field.Required(fieldPath.Child("refreshTokenSecretRef", "namespace"), "secret namespace is required"))
		}
	}

	// Validate rotatedRefreshTokenKey
	if cfg.RotatedRefreshTokenKey != "" {
		if cfg.RefreshTokenSecretRef == nil {
			errs = append(errs, field.Required(fieldPath.Child("refreshTokenSecretRef"),
				"refreshTokenSecretRef is required when rotatedRefreshTokenKey is set"))
		} else if err := validateRotatedRefreshTokenKey(cfg.RotatedRefreshTokenKey,
			cfg.RefreshTokenSecretRef, fieldPath); err != nil {
			errs = append(errs, err)
		}
	}

	// Validate caSecretRef if provided
	if cfg.CASecretRef != nil {
		if cfg.CASecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("caSecretRef", "name"), "secret name is required"))
		}
		if cfg.CASecretRef.Namespace == "" {
			errs = append(errs, field.Required(fieldPath.Child("caSecretRef", "namespace"), "secret namespace is required"))
		}
	}

	// Validate token exchange config if provided
	if cfg.TokenExchange != nil && cfg.TokenExchange.Enabled {
		// Token exchange requires a subject token secret reference
		if cfg.TokenExchange.SubjectTokenSecretRef == nil {
			errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "subjectTokenSecretRef"),
				"subjectTokenSecretRef is required when token exchange is enabled"))
		} else {
			if cfg.TokenExchange.SubjectTokenSecretRef.Name == "" {
				errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "subjectTokenSecretRef", "name"),
					"secret name is required"))
			}
			if cfg.TokenExchange.SubjectTokenSecretRef.Namespace == "" {
				errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "subjectTokenSecretRef", "namespace"),
					"secret namespace is required"))
			}
		}

		// Validate actor token secret reference if provided
		if cfg.TokenExchange.ActorTokenSecretRef != nil {
			if cfg.TokenExchange.ActorTokenSecretRef.Name == "" {
				errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "actorTokenSecretRef", "name"),
					"secret name is required"))
			}
			if cfg.TokenExchange.ActorTokenSecretRef.Namespace == "" {
				errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "actorTokenSecretRef", "namespace"),
					"secret namespace is required"))
			}
		}
	}

	// Validate scopes - check for duplicates
	if len(cfg.Scopes) > 0 {
		errs = append(errs, breakglassv1alpha1.ValidateStringListNoDuplicates(cfg.Scopes, fieldPath.Child("scopes"))...)
	}

	// fallbackPolicy is only valid when refreshTokenSecretRef is set
	if cfg.FallbackPolicy != "" && cfg.FallbackPolicy != breakglassv1alpha1.FallbackPolicyNone && cfg.RefreshTokenSecretRef == nil {
		errs = append(errs, field.Invalid(fieldPath.Child("fallbackPolicy"), cfg.FallbackPolicy,
			"fallbackPolicy is only valid when refreshTokenSecretRef is set"))
	}

	return errs
}

// validateOIDCAuthConfig validates the OIDC authentication configuration for a cluster.
func validateOIDCAuthConfig(oidc *breakglassv1alpha1.OIDCAuthConfig, fieldPath *field.Path) field.ErrorList {
	if oidc == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate required fields
	if oidc.IssuerURL == "" {
		errs = append(errs, field.Required(fieldPath.Child("issuerURL"), "OIDC issuer URL is required"))
	} else {
		errs = append(errs, validateHTTPSURL(oidc.IssuerURL, fieldPath.Child("issuerURL"))...)
	}

	if oidc.ClientID == "" {
		errs = append(errs, field.Required(fieldPath.Child("clientID"), "OIDC client ID is required"))
	}

	if oidc.Server == "" {
		errs = append(errs, field.Required(fieldPath.Child("server"), "cluster API server URL is required"))
	} else {
		errs = append(errs, validateHTTPSURL(oidc.Server, fieldPath.Child("server"))...)
	}

	// clientSecretRef is required unless refreshTokenSecretRef is set (refresh token mode
	// doesn't need a client secret — it uses the IDP's existing client)
	if oidc.ClientSecretRef == nil && oidc.RefreshTokenSecretRef == nil && (oidc.TokenExchange == nil || !oidc.TokenExchange.Enabled) {
		errs = append(errs, field.Required(fieldPath.Child("clientSecretRef"),
			"clientSecretRef is required (unless refreshTokenSecretRef or tokenExchange is configured)"))
	}

	// Validate clientSecretRef if provided
	if oidc.ClientSecretRef != nil {
		if oidc.ClientSecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("clientSecretRef", "name"), "secret name is required"))
		}
		if oidc.ClientSecretRef.Namespace == "" {
			errs = append(errs, field.Required(fieldPath.Child("clientSecretRef", "namespace"), "secret namespace is required"))
		}
	}

	// Validate refreshTokenSecretRef if provided
	if oidc.RefreshTokenSecretRef != nil {
		if oidc.RefreshTokenSecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("refreshTokenSecretRef", "name"), "secret name is required"))
		}
		if oidc.RefreshTokenSecretRef.Namespace == "" {
			errs = append(errs, field.Required(fieldPath.Child("refreshTokenSecretRef", "namespace"), "secret namespace is required"))
		}
	}

	// Validate rotatedRefreshTokenKey
	if oidc.RotatedRefreshTokenKey != "" {
		if oidc.RefreshTokenSecretRef == nil {
			errs = append(errs, field.Required(fieldPath.Child("refreshTokenSecretRef"),
				"refreshTokenSecretRef is required when rotatedRefreshTokenKey is set"))
		} else if err := validateRotatedRefreshTokenKey(oidc.RotatedRefreshTokenKey,
			oidc.RefreshTokenSecretRef, fieldPath); err != nil {
			errs = append(errs, err)
		}
	}

	// Validate caSecretRef if provided
	if oidc.CASecretRef != nil {
		if oidc.CASecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("caSecretRef", "name"), "secret name is required"))
		}
		if oidc.CASecretRef.Namespace == "" {
			errs = append(errs, field.Required(fieldPath.Child("caSecretRef", "namespace"), "secret namespace is required"))
		}
	}

	// Validate token exchange config if provided
	if oidc.TokenExchange != nil && oidc.TokenExchange.Enabled {
		// Token exchange requires client secret for authentication
		if oidc.ClientSecretRef == nil {
			errs = append(errs, field.Required(fieldPath.Child("clientSecretRef"),
				"clientSecretRef is required when token exchange is enabled"))
		}

		// Token exchange requires a subject token secret reference
		if oidc.TokenExchange.SubjectTokenSecretRef == nil {
			errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "subjectTokenSecretRef"),
				"subjectTokenSecretRef is required when token exchange is enabled"))
		} else {
			// Validate the subject token secret reference
			if oidc.TokenExchange.SubjectTokenSecretRef.Name == "" {
				errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "subjectTokenSecretRef", "name"),
					"secret name is required"))
			}
		}

		// Validate actor token secret reference if provided
		if oidc.TokenExchange.ActorTokenSecretRef != nil && oidc.TokenExchange.ActorTokenSecretRef.Name == "" {
			errs = append(errs, field.Required(fieldPath.Child("tokenExchange", "actorTokenSecretRef", "name"),
				"secret name is required"))
		}
	}

	// Validate scopes - check for duplicates
	if len(oidc.Scopes) > 0 {
		errs = append(errs, breakglassv1alpha1.ValidateStringListNoDuplicates(oidc.Scopes, fieldPath.Child("scopes"))...)
	}

	// fallbackPolicy is only valid when refreshTokenSecretRef is set
	if oidc.FallbackPolicy != "" && oidc.FallbackPolicy != breakglassv1alpha1.FallbackPolicyNone && oidc.RefreshTokenSecretRef == nil {
		errs = append(errs, field.Invalid(fieldPath.Child("fallbackPolicy"), oidc.FallbackPolicy,
			"fallbackPolicy is only valid when refreshTokenSecretRef is set"))
	}

	return errs
}
