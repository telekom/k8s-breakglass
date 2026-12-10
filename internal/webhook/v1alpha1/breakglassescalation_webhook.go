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

// SetupBreakglassEscalationWebhookWithManager registers the BreakglassEscalation validating webhook with the manager.
func SetupBreakglassEscalationWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.BreakglassEscalation{}).
		WithValidator(&BreakglassEscalationCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-breakglassescalation,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=breakglassescalations,verbs=create;update,versions=v1alpha1,name=breakglassescalation.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// BreakglassEscalationCustomValidator validates BreakglassEscalation resources on admission.
type BreakglassEscalationCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.BreakglassEscalation] = &BreakglassEscalationCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (be *BreakglassEscalationCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.BreakglassEscalation) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateBreakglassEscalation(obj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)

	// Additional webhook-only validations (require client access)
	allErrs = append(allErrs, ensureClusterWideUniqueName(ctx, &breakglassv1alpha1.BreakglassEscalationList{}, obj.Namespace, obj.Name, field.NewPath("metadata").Child("name"))...)

	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "BreakglassEscalation"}, obj.Name, allErrs)
}

func (be *BreakglassEscalationCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.BreakglassEscalation) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateBreakglassEscalation(newObj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)

	// Additional webhook-only validations (require client access)
	allErrs = append(allErrs, ensureClusterWideUniqueName(ctx, &breakglassv1alpha1.BreakglassEscalationList{}, newObj.Namespace, newObj.Name, field.NewPath("metadata").Child("name"))...)

	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "BreakglassEscalation"}, newObj.Name, allErrs)
}

func (be *BreakglassEscalationCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.BreakglassEscalation) (admission.Warnings, error) {
	return nil, nil
}
