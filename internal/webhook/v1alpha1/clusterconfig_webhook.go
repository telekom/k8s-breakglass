// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupClusterConfigWebhookWithManager registers the ClusterConfig validating webhook with the manager.
func SetupClusterConfigWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.ClusterConfig{}).
		WithValidator(&ClusterConfigCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-clusterconfig,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=clusterconfigs,verbs=create;update,versions=v1alpha1,name=clusterconfig.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// ClusterConfigCustomValidator validates ClusterConfig resources on admission.
type ClusterConfigCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.ClusterConfig] = &ClusterConfigCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (cc *ClusterConfigCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.ClusterConfig) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := ValidateClusterConfig(obj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)

	// Additional webhook-only validations (require k8s client)
	specPath := field.NewPath("spec")

	// Validate auth configuration - either kubeconfigSecretRef OR oidcAuth is required
	allErrs = append(allErrs, validateClusterAuthConfig(obj.Spec, specPath)...)
	allErrs = append(allErrs, ensureClusterWideUniqueName(ctx, &breakglassv1alpha1.ClusterConfigList{}, obj.Namespace, obj.Name, field.NewPath("metadata").Child("name"))...)

	// Multi-IDP: Validate IdentityProviderRefs existence (requires k8s client)
	allErrs = append(allErrs, validateIdentityProviderRefs(ctx, obj.Spec.IdentityProviderRefs, specPath.Child("identityProviderRefs"))...)

	// Validate mail provider reference exists (requires k8s client)
	allErrs = append(allErrs, validateMailProviderReference(ctx, obj.Spec.MailProvider, specPath.Child("mailProvider"))...)

	// Collect warnings for insecure settings
	var warnings admission.Warnings
	if obj.Spec.OIDCAuth != nil && obj.Spec.OIDCAuth.InsecureSkipTLSVerify {
		warnings = append(warnings, "OIDCAuth insecureSkipTLSVerify is enabled - TLS certificate validation is disabled. This should only be used for testing and MUST NOT be used in production!")
	}
	if obj.Spec.OIDCFromIdentityProvider != nil && obj.Spec.OIDCFromIdentityProvider.InsecureSkipTLSVerify {
		warnings = append(warnings, "OIDCFromIdentityProvider insecureSkipTLSVerify is enabled - TLS certificate validation is disabled. This should only be used for testing and MUST NOT be used in production!")
	}

	// Warnings for refresh token auth mode
	if obj.Spec.OIDCAuth != nil && obj.Spec.OIDCAuth.RefreshTokenSecretRef != nil {
		warnings = append(warnings, "OIDCAuth refreshTokenSecretRef: offline refresh tokens don't expire unless explicitly revoked; ensure your IDP is configured for offline access")
		if obj.Spec.OIDCAuth.FallbackPolicy == breakglassv1alpha1.FallbackPolicyNone {
			warnings = append(warnings, "OIDCAuth fallbackPolicy=None: no fallback configured — cluster will become unreachable if the refresh token expires or is revoked")
		}
	}
	if obj.Spec.OIDCFromIdentityProvider != nil && obj.Spec.OIDCFromIdentityProvider.RefreshTokenSecretRef != nil {
		warnings = append(warnings, "OIDCFromIdentityProvider refreshTokenSecretRef: offline refresh tokens don't expire unless explicitly revoked; ensure your IDP is configured for offline access")
		if obj.Spec.OIDCFromIdentityProvider.FallbackPolicy == breakglassv1alpha1.FallbackPolicyNone {
			warnings = append(warnings, "OIDCFromIdentityProvider fallbackPolicy=None: no fallback configured — cluster will become unreachable if the refresh token expires or is revoked")
		}
	}

	if len(allErrs) == 0 {
		return warnings, nil
	}
	return warnings, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "ClusterConfig"}, obj.Name, allErrs)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (cc *ClusterConfigCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.ClusterConfig) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := ValidateClusterConfig(newObj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)

	// Additional webhook-only validations (require k8s client)
	specPath := field.NewPath("spec")

	// Validate auth configuration - either kubeconfigSecretRef OR oidcAuth is required
	allErrs = append(allErrs, validateClusterAuthConfig(newObj.Spec, specPath)...)

	// no immutability enforcement for ClusterConfig
	// still ensure the name is unique across the cluster
	allErrs = append(allErrs, ensureClusterWideUniqueName(ctx, &breakglassv1alpha1.ClusterConfigList{}, newObj.Namespace, newObj.Name, field.NewPath("metadata").Child("name"))...)

	// Multi-IDP: Validate IdentityProviderRefs existence (requires k8s client)
	allErrs = append(allErrs, validateIdentityProviderRefs(ctx, newObj.Spec.IdentityProviderRefs, specPath.Child("identityProviderRefs"))...)

	// Validate mail provider reference exists (requires k8s client)
	allErrs = append(allErrs, validateMailProviderReference(ctx, newObj.Spec.MailProvider, specPath.Child("mailProvider"))...)

	// Collect warnings for insecure settings
	var warnings admission.Warnings
	if newObj.Spec.OIDCAuth != nil && newObj.Spec.OIDCAuth.InsecureSkipTLSVerify {
		warnings = append(warnings, "OIDCAuth insecureSkipTLSVerify is enabled - TLS certificate validation is disabled. This should only be used for testing and MUST NOT be used in production!")
	}
	if newObj.Spec.OIDCFromIdentityProvider != nil && newObj.Spec.OIDCFromIdentityProvider.InsecureSkipTLSVerify {
		warnings = append(warnings, "OIDCFromIdentityProvider insecureSkipTLSVerify is enabled - TLS certificate validation is disabled. This should only be used for testing and MUST NOT be used in production!")
	}

	// Warnings for refresh token auth mode
	if newObj.Spec.OIDCAuth != nil && newObj.Spec.OIDCAuth.RefreshTokenSecretRef != nil {
		warnings = append(warnings, "OIDCAuth refreshTokenSecretRef: offline refresh tokens don't expire unless explicitly revoked; ensure your IDP is configured for offline access")
		if newObj.Spec.OIDCAuth.FallbackPolicy == breakglassv1alpha1.FallbackPolicyNone {
			warnings = append(warnings, "OIDCAuth fallbackPolicy=None: no fallback configured — cluster will become unreachable if the refresh token expires or is revoked")
		}
	}
	if newObj.Spec.OIDCFromIdentityProvider != nil && newObj.Spec.OIDCFromIdentityProvider.RefreshTokenSecretRef != nil {
		warnings = append(warnings, "OIDCFromIdentityProvider refreshTokenSecretRef: offline refresh tokens don't expire unless explicitly revoked; ensure your IDP is configured for offline access")
		if newObj.Spec.OIDCFromIdentityProvider.FallbackPolicy == breakglassv1alpha1.FallbackPolicyNone {
			warnings = append(warnings, "OIDCFromIdentityProvider fallbackPolicy=None: no fallback configured — cluster will become unreachable if the refresh token expires or is revoked")
		}
	}

	if len(allErrs) == 0 {
		return warnings, nil
	}
	return warnings, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "ClusterConfig"}, newObj.Name, allErrs)
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (cc *ClusterConfigCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.ClusterConfig) (admission.Warnings, error) {
	// allow deletes
	return nil, nil
}
