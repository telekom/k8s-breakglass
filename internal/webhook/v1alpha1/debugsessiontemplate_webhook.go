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

// SetupDebugSessionTemplateWebhookWithManager registers the DebugSessionTemplate validating webhook with the manager.
func SetupDebugSessionTemplateWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.DebugSessionTemplate{}).
		WithValidator(&DebugSessionTemplateCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-debugsessiontemplate,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=debugsessiontemplates,verbs=create;update,versions=v1alpha1,name=debugsessiontemplate.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// DebugSessionTemplateCustomValidator validates DebugSessionTemplate resources on admission.
type DebugSessionTemplateCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.DebugSessionTemplate] = &DebugSessionTemplateCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (dst *DebugSessionTemplateCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.DebugSessionTemplate) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateDebugSessionTemplate(obj)
	if result.IsValid() {
		return result.Warnings, nil
	}
	return result.Warnings, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSessionTemplate"}, obj.Name, result.Errors)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (dst *DebugSessionTemplateCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.DebugSessionTemplate) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateDebugSessionTemplate(newObj)
	if result.IsValid() {
		return result.Warnings, nil
	}
	return result.Warnings, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSessionTemplate"}, newObj.Name, result.Errors)
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (dst *DebugSessionTemplateCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.DebugSessionTemplate) (admission.Warnings, error) {
	return nil, nil
}
