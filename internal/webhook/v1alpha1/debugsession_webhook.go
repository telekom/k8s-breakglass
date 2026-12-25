// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupDebugSessionWebhookWithManager registers the DebugSession validating webhook with the manager.
func SetupDebugSessionWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.DebugSession{}).
		WithValidator(&DebugSessionCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-debugsession,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=debugsessions;debugsessions/status,verbs=create;update,versions=v1alpha1,name=debugsession.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// DebugSessionCustomValidator validates DebugSession resources on admission.
type DebugSessionCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.DebugSession] = &DebugSessionCustomValidator{}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (ds *DebugSessionCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.DebugSession) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateDebugSession(obj)
	result.Errors = append(result.Errors, validateSessionCreator(ctx)...)
	if obj.Status.State == breakglassv1alpha1.DebugSessionStateActive &&
		(obj.Status.ExpiresAt == nil || obj.Status.ExpiresAt.IsZero() || !time.Now().Before(obj.Status.ExpiresAt.Time)) {
		result.Errors = append(result.Errors, field.Invalid(field.NewPath("status").Child("expiresAt"),
			obj.Status.ExpiresAt, "an active debug session must have a future expiry"))
	}
	if result.IsValid() {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSession"}, obj.Name, result.Errors)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (ds *DebugSessionCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.DebugSession) (admission.Warnings, error) {
	allErrs := breakglassv1alpha1.ValidateDebugSessionUpdate(oldObj, newObj)
	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSession"}, newObj.Name, allErrs)
}

func (ds *DebugSessionCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.DebugSession) (admission.Warnings, error) {
	return nil, nil
}
