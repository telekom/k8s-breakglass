// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupAuditConfigWebhookWithManager registers the AuditConfig validating webhook with the manager.
func SetupAuditConfigWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.AuditConfig{}).
		WithValidator(&AuditConfigCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-auditconfig,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=auditconfigs,verbs=create;update,versions=v1alpha1,name=auditconfig.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// AuditConfigCustomValidator validates AuditConfig resources on admission.
type AuditConfigCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.AuditConfig] = &AuditConfigCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (ac *AuditConfigCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.AuditConfig) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateAuditConfig(obj)
	if len(result.Errors) == 0 {
		return result.Warnings, nil
	}
	return result.Warnings, apierrors.NewInvalid(
		schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "AuditConfig"},
		obj.Name,
		result.Errors,
	)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (ac *AuditConfigCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.AuditConfig) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateAuditConfig(newObj)
	if len(result.Errors) == 0 {
		return result.Warnings, nil
	}
	return result.Warnings, apierrors.NewInvalid(
		schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "AuditConfig"},
		newObj.Name,
		result.Errors,
	)
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (ac *AuditConfigCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.AuditConfig) (admission.Warnings, error) {
	// No validation needed for delete
	return nil, nil
}
