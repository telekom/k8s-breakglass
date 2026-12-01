// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"slices"
	"sync/atomic"

	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// trustedSessionCreator is the username of the breakglass service itself. Only
// it derives session requester identity from an authenticated request.
var trustedSessionCreator atomic.Pointer[string]

// SetTrustedSessionCreator records the username the breakglass service uses to
// create sessions. The webhook manager resolves it with a SelfSubjectReview.
func SetTrustedSessionCreator(username string) {
	trustedSessionCreator.Store(&username)
}

// validateSessionCreator rejects direct session creation by any caller other
// than the breakglass service or a cluster administrator (system:masters). The
// requester, email and group fields in a session spec are only trustworthy when
// the breakglass API derived them from an authenticated request.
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
	return field.ErrorList{field.Forbidden(field.NewPath("metadata"),
		"sessions must be requested through the breakglass API; direct creation is limited to the breakglass service and cluster administrators")}
}
