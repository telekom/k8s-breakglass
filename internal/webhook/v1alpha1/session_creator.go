// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"slices"
	"sync/atomic"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	authorizationv1client "k8s.io/client-go/kubernetes/typed/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

var sessionCreatorReviews atomic.Pointer[authorizationv1client.SubjectAccessReviewInterface]

// SetSessionCreatorReviews sets the client used to check SessionCreatorVerb for
// direct session creation. Without it only system:masters pass.
func SetSessionCreatorReviews(reviews authorizationv1client.SubjectAccessReviewInterface) {
	if reviews == nil {
		sessionCreatorReviews.Store(nil)
		return
	}
	sessionCreatorReviews.Store(&reviews)
}

// validateSessionCreator rejects direct session creation by callers not granted
// SessionCreatorVerb. The requester, email and group fields in a session spec
// are trustworthy only when the creator has explicit RBAC permission to set them.
func validateSessionCreator(ctx context.Context) field.ErrorList {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		// Not an admission request (internal validation or unit tests).
		return nil
	}
	user := req.UserInfo
	if slices.Contains(user.Groups, "system:masters") {
		return nil
	}
	if reviews := sessionCreatorReviews.Load(); reviews != nil {
		extra := make(map[string]authorizationv1.ExtraValue, len(user.Extra))
		for k, v := range user.Extra {
			extra[k] = authorizationv1.ExtraValue(v)
		}
		review, err := (*reviews).Create(ctx, &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
			User: user.Username, UID: user.UID, Groups: user.Groups, Extra: extra,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Group: breakglassv1alpha1.GroupVersion.Group, Resource: req.Resource.Resource, Namespace: req.Namespace, Verb: breakglassv1alpha1.SessionCreatorVerb,
			},
		}}, metav1.CreateOptions{})
		if err != nil {
			return field.ErrorList{field.InternalError(field.NewPath("metadata"), err)}
		}
		if review.Status.Allowed {
			return nil
		}
	}
	return field.ErrorList{field.Forbidden(field.NewPath("metadata"),
		"sessions must be requested through the breakglass API; direct creation requires the "+breakglassv1alpha1.SessionCreatorVerb+" verb on the session resource")}
}
