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

// SetupIdentityProviderWebhookWithManager registers the IdentityProvider validating webhook with the manager.
func SetupIdentityProviderWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.IdentityProvider{}).
		WithValidator(&IdentityProviderCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-identityprovider,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=identityproviders,verbs=create;update,versions=v1alpha1,name=identityprovider.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// IdentityProviderCustomValidator validates IdentityProvider resources on admission.
type IdentityProviderCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.IdentityProvider] = &IdentityProviderCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (idp *IdentityProviderCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.IdentityProvider) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := ValidateIdentityProvider(obj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)

	// Multi-IDP: Validate Issuer field for multi-IDP mode (must be unique - requires k8s client)
	issuer := obj.Spec.Issuer
	issuerPath := field.NewPath("spec", "issuer")
	if issuer == "" {
		issuer = obj.Spec.OIDC.Authority
		issuerPath = field.NewPath("spec", "oidc", "authority")
	}
	allErrs = append(allErrs, ensureClusterWideUniqueIssuer(ctx, issuer, obj.Name, issuerPath)...)

	var warnings admission.Warnings
	if len(allErrs) == 0 {
		return warnings, nil
	}
	return warnings, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "IdentityProvider"}, obj.Name, allErrs)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (idp *IdentityProviderCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.IdentityProvider) (admission.Warnings, error) {
	// For updates, perform same validations as create
	return idp.ValidateCreate(ctx, newObj)
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (idp *IdentityProviderCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.IdentityProvider) (admission.Warnings, error) {
	// allow deletes
	return nil, nil
}
