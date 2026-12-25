// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"fmt"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupMailProviderWebhookWithManager registers the MailProvider validating webhook with the manager.
func SetupMailProviderWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.MailProvider{}).
		WithValidator(&MailProviderCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-mailprovider,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=mailproviders,verbs=create;update,versions=v1alpha1,name=mailprovider.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// MailProviderCustomValidator validates MailProvider resources on admission.
type MailProviderCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.MailProvider] = &MailProviderCustomValidator{}

// ValidateCreate implements webhook.CustomValidator
func (mp *MailProviderCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.MailProvider) (admission.Warnings, error) {
	// Check for multiple default providers
	if obj.Spec.Default {
		if err := validateMailProviderDefaultUniqueness(ctx, obj.Name, ""); err != nil {
			return nil, err
		}
	}

	return validateMailProvider(obj)
}

// ValidateUpdate implements webhook.CustomValidator
func (mp *MailProviderCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.MailProvider) (admission.Warnings, error) {
	// Check for multiple default providers (excluding self if updating)
	if newObj.Spec.Default && (!oldObj.Spec.Default || newObj.Name != oldObj.Name) {
		if err := validateMailProviderDefaultUniqueness(ctx, newObj.Name, newObj.Name); err != nil {
			return nil, err
		}
	}

	return validateMailProvider(newObj)
}

// ValidateDelete implements webhook.CustomValidator
func (mp *MailProviderCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.MailProvider) (admission.Warnings, error) {
	return nil, nil
}

// validateMailProvider performs validation on MailProvider
func validateMailProvider(mp *breakglassv1alpha1.MailProvider) (admission.Warnings, error) {
	warnings := admission.Warnings{}

	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateMailProvider(mp)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)

	// Additional webhook-specific validations (SMTP auth consistency)
	smtpPath := field.NewPath("spec", "smtp")

	// Validate username/password consistency
	if mp.Spec.SMTP.Username != "" && mp.Spec.SMTP.PasswordRef == nil {
		allErrs = append(allErrs, field.Invalid(smtpPath.Child("passwordRef"), nil, "passwordRef must be specified when username is provided"))
	}
	if mp.Spec.SMTP.PasswordRef != nil && mp.Spec.SMTP.Username == "" {
		allErrs = append(allErrs, field.Invalid(smtpPath.Child("username"), "", "username must be specified when passwordRef is provided"))
	}

	// Validate passwordRef structure if present
	if mp.Spec.SMTP.PasswordRef != nil {
		if mp.Spec.SMTP.PasswordRef.Name == "" {
			allErrs = append(allErrs, field.Required(smtpPath.Child("passwordRef", "name"), "secret name is required"))
		}
		if mp.Spec.SMTP.PasswordRef.Namespace == "" {
			allErrs = append(allErrs, field.Required(smtpPath.Child("passwordRef", "namespace"), "secret namespace is required"))
		}
		if mp.Spec.SMTP.PasswordRef.Key == "" {
			allErrs = append(allErrs, field.Required(smtpPath.Child("passwordRef", "key"), "secret key is required"))
		}
	}

	// Warn if insecureSkipVerify is enabled
	if mp.Spec.SMTP.InsecureSkipVerify {
		warnings = append(warnings, "insecureSkipVerify is enabled - TLS certificate validation is disabled. This should only be used for testing!")
	}

	// Warn if authentication is not configured
	if mp.Spec.SMTP.Username == "" && mp.Spec.SMTP.PasswordRef == nil {
		warnings = append(warnings, "No SMTP authentication configured - ensure your SMTP server allows unauthenticated connections")
	}

	if len(allErrs) > 0 {
		return warnings, apierrors.NewInvalid(
			schema.GroupKind{Group: breakglassv1alpha1.GroupVersion.Group, Kind: "MailProvider"},
			mp.Name,
			allErrs,
		)
	}

	return warnings, nil
}

// validateMailProviderDefaultUniqueness ensures only one MailProvider is marked
// as default. name is the admitted provider, excludeName the provider to skip.
func validateMailProviderDefaultUniqueness(ctx context.Context, name, excludeName string) error {
	reader := getWebhookReader()
	if reader == nil {
		// No reader available, skip validation (will be caught in reconciler)
		return nil
	}

	var providerList breakglassv1alpha1.MailProviderList
	if err := reader.List(ctx, &providerList); err != nil {
		// Unable to list providers, skip validation
		return nil
	}

	var defaultProviders []string
	for _, provider := range providerList.Items {
		if provider.Spec.Default && provider.Name != excludeName {
			defaultProviders = append(defaultProviders, provider.Name)
		}
	}

	if len(defaultProviders) > 0 {
		return apierrors.NewInvalid(
			schema.GroupKind{Group: breakglassv1alpha1.GroupVersion.Group, Kind: "MailProvider"},
			name,
			field.ErrorList{
				field.Forbidden(
					field.NewPath("spec", "default"),
					fmt.Sprintf("only one MailProvider can be marked as default, but the following providers are already marked as default: %v", defaultProviders),
				),
			},
		)
	}

	return nil
}
