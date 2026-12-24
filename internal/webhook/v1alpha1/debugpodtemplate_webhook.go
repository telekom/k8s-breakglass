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

// SetupDebugPodTemplateWebhookWithManager registers the DebugPodTemplate validating webhook with the manager.
func SetupDebugPodTemplateWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.DebugPodTemplate{}).
		WithValidator(&DebugPodTemplateCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-debugpodtemplate,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=debugpodtemplates,verbs=create;update,versions=v1alpha1,name=debugpodtemplate.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// DebugPodTemplateCustomValidator validates DebugPodTemplate resources on admission.
type DebugPodTemplateCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.DebugPodTemplate] = &DebugPodTemplateCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (dpt *DebugPodTemplateCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.DebugPodTemplate) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateDebugPodTemplate(obj)
	if result.IsValid() {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugPodTemplate"}, obj.Name, result.Errors)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (dpt *DebugPodTemplateCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.DebugPodTemplate) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateDebugPodTemplate(newObj)
	if result.IsValid() {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugPodTemplate"}, newObj.Name, result.Errors)
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (dpt *DebugPodTemplateCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.DebugPodTemplate) (admission.Warnings, error) {
	return nil, nil
}
