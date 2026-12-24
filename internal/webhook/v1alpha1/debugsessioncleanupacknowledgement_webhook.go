// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"fmt"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupDebugSessionCleanupAcknowledgementWebhookWithManager registers the DebugSessionCleanupAcknowledgement validating webhook with the manager.
func SetupDebugSessionCleanupAcknowledgementWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.DebugSessionCleanupAcknowledgement{}).WithValidator(&DebugSessionCleanupAcknowledgementCustomValidator{}).Complete()
}

// +kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-debugsessioncleanupacknowledgement,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=debugsessioncleanupacknowledgements,verbs=create;update,versions=v1alpha1,name=debugsessioncleanupacknowledgement.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// DebugSessionCleanupAcknowledgementCustomValidator validates DebugSessionCleanupAcknowledgement resources on admission.
type DebugSessionCleanupAcknowledgementCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.DebugSessionCleanupAcknowledgement] = &DebugSessionCleanupAcknowledgementCustomValidator{}

// ValidateCreate requires acknowledgedBy to equal the requesting user.
func (a *DebugSessionCleanupAcknowledgementCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.DebugSessionCleanupAcknowledgement) (admission.Warnings, error) {
	path := field.NewPath("spec").Child("acknowledgedBy")
	req, err := admission.RequestFromContext(ctx)
	var errs field.ErrorList
	switch {
	case err != nil || req.UserInfo.Username == "":
		errs = append(errs, field.Forbidden(path, "an authenticated admission request is required"))
	case obj.Spec.AcknowledgedBy != req.UserInfo.Username:
		errs = append(errs, field.Invalid(path, obj.Spec.AcknowledgedBy, fmt.Sprintf("must equal the requesting user %q", req.UserInfo.Username)))
	}
	if len(errs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: breakglassv1alpha1.GroupVersion.Group, Kind: "DebugSessionCleanupAcknowledgement"}, obj.Name, errs)
}

// ValidateUpdate rejects any spec change. The CRD rule self == oldSelf
// enforces the same, but CEL validation is not enabled on every supported
// hub (Kubernetes 1.24), and a changed acknowledgedBy would keep the
// creation timestamp the controller trusts.
func (a *DebugSessionCleanupAcknowledgementCustomValidator) ValidateUpdate(_ context.Context, oldObj, newObj *breakglassv1alpha1.DebugSessionCleanupAcknowledgement) (admission.Warnings, error) {
	if equality.Semantic.DeepEqual(oldObj.Spec, newObj.Spec) {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: breakglassv1alpha1.GroupVersion.Group, Kind: "DebugSessionCleanupAcknowledgement"}, newObj.Name,
		field.ErrorList{field.Forbidden(field.NewPath("spec"), "is immutable; create a new acknowledgement instead")})
}

// ValidateDelete allows deletion; processed outcomes stay in session status.
func (a *DebugSessionCleanupAcknowledgementCustomValidator) ValidateDelete(context.Context, *breakglassv1alpha1.DebugSessionCleanupAcknowledgement) (admission.Warnings, error) {
	return nil, nil
}
