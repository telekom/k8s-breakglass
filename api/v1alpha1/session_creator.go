// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"slices"
	"sync/atomic"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	authorizationv1client "k8s.io/client-go/kubernetes/typed/authorization/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SessionCreatorVerb is the RBAC verb on breakglasssessions or debugsessions
// that allows a principal other than the breakglass service to create sessions
// directly and so set their requester fields. Ordinary create is not enough.
const SessionCreatorVerb = "set-requester"

// trustedSessionCreator is the username of the breakglass service itself. Only
// it derives session requester identity from an authenticated request.
var trustedSessionCreator atomic.Pointer[string]

var sessionCreatorReviews atomic.Pointer[authorizationv1client.SubjectAccessReviewInterface]

// SetTrustedSessionCreator records the username the breakglass service uses to
// create sessions. The webhook manager resolves it with a SelfSubjectReview.
func SetTrustedSessionCreator(username string) {
	trustedSessionCreator.Store(&username)
}

// SetSessionCreatorReviews sets the client used to check SessionCreatorVerb for
// direct session creation. Without it only the service and system:masters pass.
func SetSessionCreatorReviews(reviews authorizationv1client.SubjectAccessReviewInterface) {
	if reviews == nil {
		sessionCreatorReviews.Store(nil)
		return
	}
	sessionCreatorReviews.Store(&reviews)
}

// validateSessionCreator rejects direct session creation by any caller other
// than the breakglass service, system:masters, or a principal granted
// SessionCreatorVerb. The requester, email and group fields in a session spec
// are only trustworthy when the breakglass API derived them from an
// authenticated request.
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
	if trusted := trustedSessionCreator.Load(); trusted != nil && *trusted != "" && user.Username == *trusted {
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
				Group: GroupVersion.Group, Resource: req.Resource.Resource, Namespace: req.Namespace, Verb: SessionCreatorVerb,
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
		"sessions must be requested through the breakglass API; direct creation requires the "+SessionCreatorVerb+" verb on the session resource")}
}
