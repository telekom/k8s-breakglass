// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"fmt"
	"strings"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"
)

// ValidateBreakglassSessionWithContext performs validation that requires a k8s client.
// This includes IDP field validation and session authorization checks.
func ValidateBreakglassSessionWithContext(ctx context.Context, session *breakglassv1alpha1.BreakglassSession) *breakglassv1alpha1.ValidationResult {
	// Start with basic validation
	result := breakglassv1alpha1.ValidateBreakglassSession(session)
	if session == nil {
		return result
	}

	specPath := field.NewPath("spec")

	// Validate IDP tracking fields
	result.Errors = append(result.Errors, validateIdentityProviderFields(
		ctx,
		session.Spec.IdentityProviderName,
		session.Spec.IdentityProviderIssuer,
		specPath.Child("identityProviderName"),
		specPath.Child("identityProviderIssuer"),
	)...)

	// Validate IDP is allowed by matching escalation
	result.Errors = append(result.Errors, validateSessionIdentityProviderAuthorization(
		ctx,
		session.Spec.Cluster,
		session.Spec.GrantedGroup,
		session.Spec.IdentityProviderName,
		specPath.Child("identityProviderName"),
	)...)

	return result
}

// ValidateIdentityProvider performs comprehensive validation on an IdentityProvider.
// This function is used by both webhooks and reconcilers to ensure consistent validation.
func ValidateIdentityProvider(idp *breakglassv1alpha1.IdentityProvider) *breakglassv1alpha1.ValidationResult {
	result := &breakglassv1alpha1.ValidationResult{
		Errors:   field.ErrorList{},
		Warnings: []string{},
	}

	if idp == nil {
		result.Errors = append(result.Errors, field.Required(field.NewPath(""), "identityProvider cannot be nil"))
		return result
	}

	specPath := field.NewPath("spec")
	oidcPath := specPath.Child("oidc")

	// Validate required OIDC fields
	if idp.Spec.OIDC.Authority == "" {
		result.Errors = append(result.Errors, field.Required(oidcPath.Child("authority"), "OIDC authority is required"))
	} else {
		result.Errors = append(result.Errors, validateURLFormat(idp.Spec.OIDC.Authority, oidcPath.Child("authority"))...)
		result.Errors = append(result.Errors, validateHTTPSURL(idp.Spec.OIDC.Authority, oidcPath.Child("authority"))...)
	}

	if idp.Spec.OIDC.ClientID == "" {
		result.Errors = append(result.Errors, field.Required(oidcPath.Child("clientID"), "OIDC clientID is required"))
	} else {
		// Validate clientID format (should not contain spaces or special chars)
		result.Errors = append(result.Errors, breakglassv1alpha1.ValidateIdentifierFormat(idp.Spec.OIDC.ClientID, oidcPath.Child("clientID"))...)
	}

	if idp.Spec.OIDC.ExpectedAudience == "" {
		result.Errors = append(result.Errors, field.Required(oidcPath.Child("expectedAudience"), "OIDC expectedAudience is required"))
	}
	result.Errors = append(result.Errors, validateOIDCOptions(&idp.Spec.OIDC, oidcPath)...)

	issuer := idp.Spec.Issuer
	if issuer == "" {
		issuer = idp.Spec.OIDC.Authority
	}
	if idp.Spec.KubernetesIdentity != nil {
		if idp.Spec.UserIdentifierClaim != "" {
			result.Errors = append(result.Errors, field.Forbidden(specPath.Child("userIdentifierClaim"), "cannot be combined with kubernetesIdentity"))
		}
		if idp.Spec.UserIdentifierPrefix != "" {
			result.Errors = append(result.Errors, field.Forbidden(specPath.Child("userIdentifierPrefix"), "cannot be combined with kubernetesIdentity"))
		}
		result.Errors = append(result.Errors, prefixFieldErrors(validateKubernetesIdentity(idp.Spec.KubernetesIdentity, issuer, effectiveOIDCAudiences(idp.Spec.OIDC), idp.Spec.OIDC.DiscoveryURL), specPath.Child("kubernetesIdentity"))...)
	} else {
		// Discovery and issuer restrictions are part of kube-apiserver's OIDC
		// contract even when the legacy shorthand mapping is used. Validate those
		// fields through the upstream validator rather than maintaining a second
		// URL policy here.
		legacyClaim := string(idp.Spec.UserIdentifierClaim)
		if legacyClaim == "" {
			legacyClaim = "sub"
		}
		legacyPrefix := idp.Spec.UserIdentifierPrefix
		legacyPolicy := &breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
			Username: apiserverv1.PrefixedClaimOrExpression{Claim: legacyClaim, Prefix: &legacyPrefix},
		}}
		result.Errors = append(result.Errors, prefixFieldErrors(validateKubernetesIdentity(legacyPolicy, issuer, effectiveOIDCAudiences(idp.Spec.OIDC), idp.Spec.OIDC.DiscoveryURL), oidcPath)...)
	}

	if idp.Spec.OIDC.InsecureSkipVerify {
		result.Errors = append(result.Errors, field.Forbidden(oidcPath.Child("insecureSkipVerify"),
			"insecureSkipVerify is not supported for IdentityProvider OIDC/JWKS authentication; configure certificateAuthority"))
	}

	// Validate JWKS endpoint if provided
	if idp.Spec.OIDC.JWKSEndpoint != "" {
		jwksPath := oidcPath.Child("jwksEndpoint")
		result.Errors = append(result.Errors, validateURLFormat(idp.Spec.OIDC.JWKSEndpoint, jwksPath)...)
		result.Errors = append(result.Errors, validateHTTPSURL(idp.Spec.OIDC.JWKSEndpoint, jwksPath)...)
	}

	// Validate optional issuer field
	if idp.Spec.Issuer != "" {
		issuerPath := specPath.Child("issuer")
		result.Errors = append(result.Errors, validateURLFormat(idp.Spec.Issuer, issuerPath)...)
		result.Errors = append(result.Errors, validateHTTPSURL(idp.Spec.Issuer, issuerPath)...)
	}

	// Validate Keycloak config if groupSyncProvider is Keycloak
	if idp.Spec.GroupSyncProvider == breakglassv1alpha1.GroupSyncProviderKeycloak {
		if idp.Spec.Keycloak == nil {
			result.Errors = append(result.Errors, field.Required(specPath.Child("keycloak"), "keycloak configuration is required when groupSyncProvider is Keycloak"))
		} else {
			keycloakPath := specPath.Child("keycloak")
			if idp.Spec.Keycloak.InsecureSkipVerify {
				result.Errors = append(result.Errors, field.Forbidden(keycloakPath.Child("insecureSkipVerify"),
					"insecureSkipVerify is not supported for IdentityProvider Keycloak group synchronization; configure certificateAuthority"))
			}
			if idp.Spec.Keycloak.BaseURL == "" {
				result.Errors = append(result.Errors, field.Required(keycloakPath.Child("baseURL"), "keycloak baseURL is required"))
			} else {
				result.Errors = append(result.Errors, validateURLFormat(idp.Spec.Keycloak.BaseURL, keycloakPath.Child("baseURL"))...)
				result.Errors = append(result.Errors, validateHTTPSURL(idp.Spec.Keycloak.BaseURL, keycloakPath.Child("baseURL"))...)
			}
			if idp.Spec.Keycloak.Realm == "" {
				result.Errors = append(result.Errors, field.Required(keycloakPath.Child("realm"), "keycloak realm is required"))
			} else {
				result.Errors = append(result.Errors, breakglassv1alpha1.ValidateIdentifierFormat(idp.Spec.Keycloak.Realm, keycloakPath.Child("realm"))...)
			}
			if idp.Spec.Keycloak.ClientID == "" {
				result.Errors = append(result.Errors, field.Required(keycloakPath.Child("clientID"), "keycloak clientID is required"))
			} else {
				result.Errors = append(result.Errors, breakglassv1alpha1.ValidateIdentifierFormat(idp.Spec.Keycloak.ClientID, keycloakPath.Child("clientID"))...)
			}
			// Validate clientSecretRef is complete when Keycloak is configured
			secretRefPath := keycloakPath.Child("clientSecretRef")
			if idp.Spec.Keycloak.ClientSecretRef.Name == "" {
				result.Errors = append(result.Errors, field.Required(secretRefPath.Child("name"), "secret name is required"))
			}
			if idp.Spec.Keycloak.ClientSecretRef.Namespace == "" {
				result.Errors = append(result.Errors, field.Required(secretRefPath.Child("namespace"), "secret namespace is required"))
			}
			// Validate cacheTTL duration if provided (supports day units like "7d")
			if idp.Spec.Keycloak.CacheTTL != "" {
				if _, err := breakglassv1alpha1.ParseDuration(idp.Spec.Keycloak.CacheTTL); err != nil {
					result.Errors = append(result.Errors, field.Invalid(keycloakPath.Child("cacheTTL"), idp.Spec.Keycloak.CacheTTL, fmt.Sprintf("invalid duration: %v", err)))
				}
			}
			// Validate requestTimeout duration if provided (supports day units like "7d")
			if idp.Spec.Keycloak.RequestTimeout != "" {
				if _, err := breakglassv1alpha1.ParseDuration(idp.Spec.Keycloak.RequestTimeout); err != nil {
					result.Errors = append(result.Errors, field.Invalid(keycloakPath.Child("requestTimeout"), idp.Spec.Keycloak.RequestTimeout, fmt.Sprintf("invalid duration: %v", err)))
				}
			}
		}
	} else if idp.Spec.Keycloak != nil {
		result.Errors = append(result.Errors, field.Invalid(specPath.Child("keycloak"), idp.Spec.Keycloak, "groupSyncProvider must be set to 'Keycloak' when keycloak configuration is provided"))
	}

	return result
}

// ValidateClusterConfig performs comprehensive validation on a ClusterConfig.
// This function is used by both webhooks and reconcilers to ensure consistent validation.
func ValidateClusterConfig(cc *breakglassv1alpha1.ClusterConfig) *breakglassv1alpha1.ValidationResult {
	result := &breakglassv1alpha1.ValidationResult{
		Errors:   field.ErrorList{},
		Warnings: []string{},
	}

	if cc == nil {
		result.Errors = append(result.Errors, field.Required(field.NewPath(""), "clusterConfig cannot be nil"))
		return result
	}

	specPath := field.NewPath("spec")

	// Validate auth config (includes kubeconfigSecretRef or OIDC)
	result.Errors = append(result.Errors, validateClusterAuthConfig(cc.Spec, specPath)...)

	// Validate QPS/Burst if specified
	if cc.Spec.QPS != nil && *cc.Spec.QPS < 1 {
		result.Errors = append(result.Errors, field.Invalid(specPath.Child("qps"), *cc.Spec.QPS, "qps must be at least 1"))
	}
	if cc.Spec.Burst != nil && *cc.Spec.Burst < 1 {
		result.Errors = append(result.Errors, field.Invalid(specPath.Child("burst"), *cc.Spec.Burst, "burst must be at least 1"))
	}

	// Validate IdentityProviderRefs format
	result.Errors = append(result.Errors, breakglassv1alpha1.ValidateIdentityProviderRefsFormat(cc.Spec.IdentityProviderRefs, specPath.Child("identityProviderRefs"))...)
	if cc.Spec.KubernetesIdentity != nil {
		if cc.Spec.UserIdentifierClaim != "" {
			result.Errors = append(result.Errors, field.Forbidden(specPath.Child("userIdentifierClaim"), "cannot be combined with kubernetesIdentity"))
		}
		if cc.Spec.UserIdentifierPrefix != nil {
			result.Errors = append(result.Errors, field.Forbidden(specPath.Child("userIdentifierPrefix"), "cannot be combined with kubernetesIdentity"))
		}
		// ClusterConfig does not own the target API server's issuer/audience;
		// validate policy shape against syntactically valid placeholders.
		result.Errors = append(result.Errors, prefixFieldErrors(validateKubernetesIdentity(cc.Spec.KubernetesIdentity, "https://issuer.invalid", []string{"audience.invalid"}, ""), specPath.Child("kubernetesIdentity"))...)
	}

	// Validate approver domains format and duplicates
	result.Errors = append(result.Errors, breakglassv1alpha1.ValidateEmailDomainList(cc.Spec.AllowedApproverDomains, specPath.Child("allowedApproverDomains"))...)

	// Validate optional mail provider reference format
	result.Errors = append(result.Errors, breakglassv1alpha1.ValidateIdentifierFormat(cc.Spec.MailProvider, specPath.Child("mailProvider"))...)

	return result
}

func effectiveOIDCAudiences(config breakglassv1alpha1.OIDCConfig) []string {
	audiences := make([]string, 0, len(config.Audiences)+1)
	if config.ExpectedAudience != "" {
		audiences = append(audiences, config.ExpectedAudience)
	}
	for _, audience := range config.Audiences {
		if audience == "" {
			continue
		}
		seen := false
		for _, existing := range audiences {
			if existing == audience {
				seen = true
				break
			}
		}
		if !seen {
			audiences = append(audiences, audience)
		}
	}
	return audiences
}

func validateOIDCOptions(config *breakglassv1alpha1.OIDCConfig, path *field.Path) field.ErrorList {
	var errs field.ErrorList
	seenAudiences := map[string]struct{}{}
	if config.ExpectedAudience != "" {
		seenAudiences[config.ExpectedAudience] = struct{}{}
	}
	for i, audience := range config.Audiences {
		itemPath := path.Child("audiences").Index(i)
		if strings.TrimSpace(audience) == "" {
			errs = append(errs, field.Required(itemPath, "audience must not be empty"))
		}
		if _, exists := seenAudiences[audience]; exists {
			errs = append(errs, field.Duplicate(itemPath, audience))
		}
		seenAudiences[audience] = struct{}{}
	}
	for i, alg := range config.SupportedSigningAlgs {
		itemPath := path.Child("supportedSigningAlgs").Index(i)
		if strings.TrimSpace(alg) == "" {
			errs = append(errs, field.Required(itemPath, "signing algorithm must not be empty"))
		}
	}
	if config.DiscoveryURL != "" {
		errs = append(errs, validateURLFormat(config.DiscoveryURL, path.Child("discoveryURL"))...)
		errs = append(errs, validateHTTPSURL(config.DiscoveryURL, path.Child("discoveryURL"))...)
	}
	return errs
}

func prefixFieldErrors(errs field.ErrorList, prefix *field.Path) field.ErrorList {
	for _, err := range errs {
		if err.Field == "" {
			err.Field = prefix.String()
		} else {
			err.Field = prefix.Child(err.Field).String()
		}
	}
	return errs
}
