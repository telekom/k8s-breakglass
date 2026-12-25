// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"fmt"
	"reflect"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupBreakglassSessionWebhookWithManager registers the BreakglassSession validating webhook with the manager.
func SetupBreakglassSessionWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.BreakglassSession{}).
		WithValidator(&BreakglassSessionCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-breakglasssession,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=breakglasssessions;breakglasssessions/status,verbs=create;update;delete,versions=v1alpha1,name=breakglasssession.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// BreakglassSessionCustomValidator validates BreakglassSession resources on admission.
type BreakglassSessionCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.BreakglassSession] = &BreakglassSessionCustomValidator{}

// ValidateCreate implements webhook.Validator so a webhook will be registered for the type
func (bs *BreakglassSessionCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.BreakglassSession) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := breakglassv1alpha1.ValidateBreakglassSession(obj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)
	allErrs = append(allErrs, validateExpiryNotificationIntent(&breakglassv1alpha1.BreakglassSession{}, obj)...)
	allErrs = append(allErrs, validateSessionCreator(ctx)...)

	// Validate scheduledStartTime if provided (webhook-specific as it's time-sensitive)
	if obj.Spec.ScheduledStartTime != nil && !obj.Spec.ScheduledStartTime.IsZero() {
		now := metav1.Now()
		if obj.Spec.ScheduledStartTime.Time.Before(now.Time) {
			allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("scheduledStartTime"), obj.Spec.ScheduledStartTime.Time, "scheduledStartTime must be in the future"))
		}
		minLeadTime := now.Add(5 * 60 * 1e9) // 5 minutes
		if obj.Spec.ScheduledStartTime.Time.Before(minLeadTime) {
			allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("scheduledStartTime"), obj.Spec.ScheduledStartTime.Time, "scheduledStartTime must be at least 5 minutes in the future"))
		}
	}

	// Multi-IDP: Validate IDP tracking fields if set (requires k8s client)
	allErrs = append(allErrs, validateIdentityProviderFields(ctx, obj.Spec.IdentityProviderName, obj.Spec.IdentityProviderIssuer, field.NewPath("spec").Child("identityProviderName"), field.NewPath("spec").Child("identityProviderIssuer"))...)

	// Session Authorization - Validate IDP is allowed by matching escalation (requires k8s client)
	allErrs = append(allErrs, validateSessionIdentityProviderAuthorization(ctx, obj.Spec.Cluster, obj.Spec.GrantedGroup, obj.Spec.IdentityProviderName, field.NewPath("spec").Child("identityProviderName"))...)

	// Uniqueness check (requires k8s client)
	nameErrs := ensureClusterWideUniqueName(ctx, &breakglassv1alpha1.BreakglassSessionList{}, obj.Namespace, obj.Name, field.NewPath("metadata").Child("name"))
	allErrs = append(allErrs, nameErrs...)
	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "BreakglassSession"}, obj.Name, allErrs)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (bs *BreakglassSessionCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.BreakglassSession) (admission.Warnings, error) {
	var allErrs field.ErrorList
	// Enforce immutability of Spec (kubebuilder marker also exists), ensure spec == old.spec
	if !reflect.DeepEqual(newObj.Spec, oldObj.Spec) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec"), newObj.Spec, "spec is immutable"))
	}
	if !isValidBreakglassSessionStateTransition(oldObj.Status.State, newObj.Status.State) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("state"), newObj.Status.State,
			fmt.Sprintf("invalid state transition from %q to %q", oldObj.Status.State, newObj.Status.State)))
	}

	// Monotonic enforcement: status counters and timestamps must never go backwards.
	// This prevents buggy controllers or concurrent writers from corrupting activity data.
	allErrs = append(allErrs, validateMonotonicStatusFields(oldObj, newObj)...)
	allErrs = append(allErrs, validateExpiryUpdate(oldObj, newObj)...)
	allErrs = append(allErrs, validateDuplicateCleanupAuditIntent(oldObj, newObj)...)
	allErrs = append(allErrs, validateExpiryNotificationIntent(oldObj, newObj)...)

	allErrs = append(allErrs, ensureClusterWideUniqueName(ctx, &breakglassv1alpha1.BreakglassSessionList{}, newObj.Namespace, newObj.Name, field.NewPath("metadata").Child("name"))...)
	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "BreakglassSession"}, newObj.Name, allErrs)
}

func validateExpiryNotificationIntent(oldObj, newObj *breakglassv1alpha1.BreakglassSession) field.ErrorList {
	conditionType := string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent)
	oldCondition := oldObj.GetCondition(conditionType)
	newCondition := newObj.GetCondition(conditionType)
	conditionPath := field.NewPath("status").Child("conditions").Key(conditionType)

	if oldCondition == nil {
		if newCondition == nil {
			return nil
		}
		expiredCondition := newObj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpired))
		validState := (oldObj.Status.State == breakglassv1alpha1.SessionStateApproved && newObj.Status.State == breakglassv1alpha1.SessionStateExpired) ||
			(oldObj.Status.State == breakglassv1alpha1.SessionStatePending && newObj.Status.State == breakglassv1alpha1.SessionStateTimeout)
		if newCondition.Status != metav1.ConditionFalse || newCondition.Reason != "PendingEnqueue" ||
			newCondition.LastTransitionTime.IsZero() || !validState || expiredCondition == nil ||
			expiredCondition.Status != metav1.ConditionTrue ||
			!expiredCondition.LastTransitionTime.Equal(&newCondition.LastTransitionTime) {
			return field.ErrorList{field.Forbidden(conditionPath,
				"expiry notification intent must be created as PendingEnqueue with the terminal expiry transition timestamp")}
		}
		return nil
	}
	if newCondition == nil {
		return field.ErrorList{field.Forbidden(conditionPath, "expiry notification intent cannot be removed")}
	}
	oldPending := oldCondition.Status == metav1.ConditionFalse && oldCondition.Reason == "PendingEnqueue"
	oldAcknowledged := oldCondition.Status == metav1.ConditionTrue &&
		(oldCondition.Reason == "QueueAccepted" || oldCondition.Reason == "NotificationsDisabled")
	if oldCondition.LastTransitionTime.IsZero() || (!oldPending && !oldAcknowledged) {
		return field.ErrorList{field.Forbidden(conditionPath, "existing expiry notification condition is invalid")}
	}
	if !newCondition.LastTransitionTime.Equal(&oldCondition.LastTransitionTime) {
		return field.ErrorList{field.Forbidden(conditionPath, "expiry notification intent timestamp is immutable")}
	}
	if oldAcknowledged {
		if !reflect.DeepEqual(oldCondition, newCondition) {
			return field.ErrorList{field.Forbidden(conditionPath, "acknowledged expiry notification intent cannot be changed or reopened")}
		}
		return nil
	}
	validPending := newCondition.Status == metav1.ConditionFalse && newCondition.Reason == "PendingEnqueue"
	validAcknowledgement := newCondition.Status == metav1.ConditionTrue &&
		(newCondition.Reason == "QueueAccepted" || newCondition.Reason == "NotificationsDisabled")
	if !validPending && !validAcknowledgement {
		return field.ErrorList{field.Forbidden(conditionPath,
			"PendingEnqueue may only remain pending or change to QueueAccepted or NotificationsDisabled")}
	}
	if validPending && !reflect.DeepEqual(oldCondition, newCondition) {
		return field.ErrorList{field.Forbidden(conditionPath, "pending expiry notification intent is immutable until acknowledgement")}
	}
	return nil
}

func isPendingExpiryNotificationIntent(obj *breakglassv1alpha1.BreakglassSession) bool {
	condition := obj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent))
	expiredCondition := obj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpired))
	terminalExpiryState := obj.Status.State == breakglassv1alpha1.SessionStateExpired || obj.Status.State == breakglassv1alpha1.SessionStateTimeout
	return condition != nil && condition.Status == metav1.ConditionFalse &&
		condition.Reason == "PendingEnqueue" && !condition.LastTransitionTime.IsZero() &&
		terminalExpiryState && expiredCondition != nil && expiredCondition.Status == metav1.ConditionTrue &&
		expiredCondition.LastTransitionTime.Equal(&condition.LastTransitionTime)
}

func validateDuplicateCleanupAuditIntent(oldObj, newObj *breakglassv1alpha1.BreakglassSession) field.ErrorList {
	conditionType := string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete)
	oldCondition := oldObj.GetCondition(conditionType)
	newCondition := newObj.GetCondition(conditionType)
	path := field.NewPath("status").Child("conditions").Key(conditionType)
	if oldCondition == nil {
		if newCondition == nil {
			return nil
		}
		if newCondition.Status == metav1.ConditionTrue && newCondition.Reason == "AuditingDisabledAtCommit" &&
			!newCondition.LastTransitionTime.IsZero() {
			validCommit := (oldObj.Status.State == breakglassv1alpha1.SessionStateApproved && newObj.Status.State == breakglassv1alpha1.SessionStateExpired) ||
				((oldObj.Status.State == breakglassv1alpha1.SessionStatePending || oldObj.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime) &&
					newObj.Status.State == breakglassv1alpha1.SessionStateWithdrawn)
			if validCommit {
				return nil
			}
		}
		validIntent := newCondition.Status == metav1.ConditionFalse && !newCondition.LastTransitionTime.IsZero() &&
			((newCondition.Reason == "ExpireDecision" && oldObj.Status.State == breakglassv1alpha1.SessionStateApproved && newObj.Status.State == breakglassv1alpha1.SessionStateExpired) ||
				(newCondition.Reason == "WithdrawDecision" &&
					(oldObj.Status.State == breakglassv1alpha1.SessionStatePending || oldObj.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime) &&
					newObj.Status.State == breakglassv1alpha1.SessionStateWithdrawn))
		if !validIntent {
			return field.ErrorList{field.Forbidden(path, "duplicate cleanup must atomically persist a pending audit intent and its matching terminal state")}
		}
		return nil
	}
	if newCondition == nil {
		return field.ErrorList{field.Forbidden(path, "duplicate cleanup audit status cannot be removed")}
	}
	if oldCondition.Status == metav1.ConditionFalse && oldCondition.Reason == "PendingDelivery" {
		if newObj.Status.State != oldObj.Status.State || !isTerminalBreakglassSessionState(oldObj.Status.State) {
			return field.ErrorList{field.Forbidden(field.NewPath("status").Child("state"), "legacy duplicate cleanup delivery must remain in its terminal state")}
		}
		if !newCondition.LastTransitionTime.Equal(&oldCondition.LastTransitionTime) ||
			!((newCondition.Status == metav1.ConditionFalse && newCondition.Reason == "PendingDelivery") ||
				(newCondition.Status == metav1.ConditionTrue &&
					(newCondition.Reason == "EmissionAccepted" || newCondition.Reason == "AuditingDisabledAtCommit"))) {
			return field.ErrorList{field.Forbidden(path, "legacy duplicate cleanup delivery may only be acknowledged")}
		}
		return nil
	}
	if oldCondition.Status == metav1.ConditionFalse && newCondition.Status == metav1.ConditionTrue &&
		newCondition.Reason == "AuditingDisabledAtCommit" &&
		newCondition.LastTransitionTime.Equal(&oldCondition.LastTransitionTime) {
		validCommit := (oldCondition.Reason == "ExpireDecision" && oldObj.Status.State == breakglassv1alpha1.SessionStateExpired && newObj.Status.State == breakglassv1alpha1.SessionStateExpired) ||
			(oldCondition.Reason == "WithdrawDecision" && oldObj.Status.State == breakglassv1alpha1.SessionStateWithdrawn && newObj.Status.State == breakglassv1alpha1.SessionStateWithdrawn)
		if validCommit {
			return nil
		}
		return field.ErrorList{field.Forbidden(path, "disabled audit acknowledgement must commit the persisted terminal decision")}
	}
	if newCondition.Reason != oldCondition.Reason || !newCondition.LastTransitionTime.Equal(&oldCondition.LastTransitionTime) {
		return field.ErrorList{field.Forbidden(path, "duplicate cleanup audit intent tuple is immutable")}
	}
	if oldCondition.Status == metav1.ConditionTrue {
		if newCondition.Status != metav1.ConditionTrue {
			return field.ErrorList{field.Forbidden(path, "completed duplicate cleanup audit cannot be reopened")}
		}
		return nil
	}
	if oldCondition.Status != metav1.ConditionFalse ||
		(newCondition.Status != metav1.ConditionFalse && newCondition.Status != metav1.ConditionTrue) {
		return field.ErrorList{field.Forbidden(path, "duplicate cleanup audit status must transition from pending to complete")}
	}
	if newCondition.Status == metav1.ConditionFalse && newObj.Status.State != oldObj.Status.State {
		validLegacyRevocation := (oldCondition.Reason == "ExpireDecision" && oldObj.Status.State == breakglassv1alpha1.SessionStateApproved && newObj.Status.State == breakglassv1alpha1.SessionStateExpired) ||
			(oldCondition.Reason == "WithdrawDecision" &&
				(oldObj.Status.State == breakglassv1alpha1.SessionStatePending || oldObj.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime) &&
				newObj.Status.State == breakglassv1alpha1.SessionStateWithdrawn)
		if validLegacyRevocation {
			return nil
		}
		return field.ErrorList{field.Forbidden(field.NewPath("status").Child("state"), "state cannot change while duplicate cleanup audit delivery is pending")}
	}
	if newCondition.Status == metav1.ConditionFalse && !reflect.DeepEqual(newObj.Status, oldObj.Status) {
		return field.ErrorList{field.Forbidden(field.NewPath("status"), "only the duplicate cleanup audit acknowledgement may change status while delivery is pending")}
	}
	if newCondition.Status == metav1.ConditionTrue {
		validCommit := (oldCondition.Reason == "ExpireDecision" && newObj.Status.State == breakglassv1alpha1.SessionStateExpired) ||
			(oldCondition.Reason == "WithdrawDecision" && newObj.Status.State == breakglassv1alpha1.SessionStateWithdrawn)
		if !validCommit {
			return field.ErrorList{field.Forbidden(field.NewPath("status").Child("state"), "duplicate cleanup acknowledgement must commit its persisted terminal decision")}
		}
	}
	return nil
}

func isTerminalBreakglassSessionState(state breakglassv1alpha1.BreakglassSessionState) bool {
	switch state {
	case breakglassv1alpha1.SessionStateRejected, breakglassv1alpha1.SessionStateWithdrawn, breakglassv1alpha1.SessionStateExpired, breakglassv1alpha1.SessionStateIdleExpired, breakglassv1alpha1.SessionStateTimeout:
		return true
	default:
		return false
	}
}

// validateExpiryUpdate keeps active and scheduled session leases monotonic. A
// terminal transition may shorten the timestamp (for example, an explicit drop
// or cleanup expiry), but no update may extend a lease. In particular, a status
// writer cannot move an already-reached expiry into the future and resurrect
// access, or activate an already-expired scheduled session. This is enforced
// for both ordinary updates and updates to the status subresource by the
// registered BreakglassSession validation webhook.
func validateExpiryUpdate(oldObj, newObj *breakglassv1alpha1.BreakglassSession) field.ErrorList {
	decisionNow := time.Now()
	oldExpiry := oldObj.Status.ExpiresAt
	newExpiry := newObj.Status.ExpiresAt
	oldState := oldObj.Status.State
	newState := newObj.Status.State
	activeOrScheduled := func(state breakglassv1alpha1.BreakglassSessionState) bool {
		return state == breakglassv1alpha1.SessionStateApproved || state == breakglassv1alpha1.SessionStateWaitingForScheduledTime
	}
	terminal := func(state breakglassv1alpha1.BreakglassSessionState) bool {
		switch state {
		case breakglassv1alpha1.SessionStateRejected, breakglassv1alpha1.SessionStateWithdrawn, breakglassv1alpha1.SessionStateExpired, breakglassv1alpha1.SessionStateIdleExpired, breakglassv1alpha1.SessionStateTimeout:
			return true
		default:
			return false
		}
	}
	invalid := func(message string) field.ErrorList {
		return field.ErrorList{field.Invalid(field.NewPath("status").Child("expiresAt"), newExpiry, message)}
	}

	// A non-zero lease can never be extended, regardless of its current state.
	// The one exception is entering a terminal state while the old lease is
	// still live: a controller may shorten that lease to the current time.
	// Once the old boundary has elapsed, even terminal metadata must retain the
	// old timestamp. Pending sessions normally have no expiry until approval, so
	// assigning their initial expiry remains valid.
	if !oldExpiry.IsZero() && newExpiry.Time.After(oldExpiry.Time) &&
		!(terminal(newState) && !terminal(oldState) && oldExpiry.Time.After(decisionNow) && !newExpiry.Time.After(decisionNow)) {
		return invalid("expiry cannot be extended; regular session renewal is not supported")
	}
	if terminal(oldState) && oldExpiry.IsZero() && !newExpiry.IsZero() {
		return invalid("terminal session expiry cannot be set after terminal transition")
	}

	// WaitingForScheduledTime and Approved are lease-bearing states. A malformed
	// zero-expiry lease may remain non-active, but it must not be changed into an
	// active/scheduled lease by a later status write.
	if activeOrScheduled(oldState) && oldExpiry.IsZero() && activeOrScheduled(newState) && !newExpiry.IsZero() {
		return invalid("an active or scheduled session with a missing expiry cannot be assigned a future expiry")
	}
	// Every transition into an access-bearing or scheduled state must establish
	// a live lease. This also prevents a malformed Pending object with an
	// already-elapsed deadline from being approved or scheduled after the fact.
	if activeOrScheduled(newState) && oldState != newState &&
		(newExpiry.IsZero() || !decisionNow.Before(newExpiry.Time)) {
		return invalid("an active or scheduled session must have an expiry in the future when activated")
	}
	// A Pending session may only be promoted while its approval window is
	// provably open. Missing TimeoutAt is fail-closed: a writer cannot prove
	// that the request has not already timed out. The same inclusive boundary
	// applies to a deadline reached at exactly decisionNow.
	if oldState == breakglassv1alpha1.SessionStatePending && oldState != newState && activeOrScheduled(newState) &&
		(oldObj.Status.TimeoutAt.IsZero() || !decisionNow.Before(oldObj.Status.TimeoutAt.Time)) {
		return field.ErrorList{field.Invalid(field.NewPath("status").Child("timeoutAt"), oldObj.Status.TimeoutAt,
			"a pending session cannot be activated or scheduled without a live approval timeout")}
	}
	if oldState == breakglassv1alpha1.SessionStateWaitingForScheduledTime && newState == breakglassv1alpha1.SessionStateApproved && oldExpiry.IsZero() {
		return invalid("a scheduled session with a missing expiry cannot be activated")
	}

	// Once an existing lease has reached its boundary, no update may move the
	// object into an access-bearing state, even if the old state was malformed
	// Pending or the new timestamp is equal or shorter. A status writer must not
	// turn an elapsed lease into a fresh approval/scheduled activation.
	if !oldExpiry.IsZero() && !decisionNow.Before(oldExpiry.Time) && activeOrScheduled(newState) && oldState != newState {
		return invalid("an expired session cannot be activated or rescheduled")
	}
	return nil
}

// validateMonotonicStatusFields ensures activity-tracking status fields never
// regress. ActivityCount must be non-decreasing, and LastActivity must not
// move backwards (it may stay the same during idempotent reconciliation).
//
// SCOPE NOTE: This validation fires on full-object updates only. Internal
// controllers use the status subresource (client.Status().Patch), which
// bypasses admission webhooks. The primary monotonic guarantee for those
// writes is the in-code merge logic in ActivityTracker.updateSessionActivity.
// This webhook validation acts as defense-in-depth for non-standard callers
// (e.g., kubectl edit, manual API calls).
func validateMonotonicStatusFields(oldObj, newObj *breakglassv1alpha1.BreakglassSession) field.ErrorList {
	var errs field.ErrorList
	statusPath := field.NewPath("status")

	// ActivityCount must never decrease
	if newObj.Status.ActivityCount < oldObj.Status.ActivityCount {
		errs = append(errs, field.Invalid(
			statusPath.Child("activityCount"),
			newObj.Status.ActivityCount,
			fmt.Sprintf("activityCount must be monotonically non-decreasing (was %d)", oldObj.Status.ActivityCount),
		))
	}

	// LastActivity must not move backwards or be cleared once set
	if oldObj.Status.LastActivity != nil && !oldObj.Status.LastActivity.IsZero() {
		if newObj.Status.LastActivity == nil || newObj.Status.LastActivity.IsZero() {
			errs = append(errs, field.Invalid(
				statusPath.Child("lastActivity"),
				nil,
				"lastActivity must not be cleared once set (prevents discarding activity history)",
			))
		} else if newObj.Status.LastActivity.Time.Before(oldObj.Status.LastActivity.Time) {
			errs = append(errs, field.Invalid(
				statusPath.Child("lastActivity"),
				newObj.Status.LastActivity.Time,
				fmt.Sprintf("lastActivity must not move backwards (was %s)", oldObj.Status.LastActivity.Time.Format("2006-01-02T15:04:05Z")),
			))
		}
	}

	return errs
}

// isValidBreakglassSessionStateTransition validates state transitions for BreakglassSession.
// The state machine follows this flow:
//
//	(initial) --> Pending --> Approved --> Expired
//	                  |          |
//	                  |          +--> IdleExpired (terminal)
//	                  |          |
//	                  |          └--> (terminal)
//	                  |
//	                  +--> WaitingForScheduledTime --> Approved --> Expired
//	                  |                    |
//	                  |                    +--> Expired (terminal, e.g. missing schedule)
//	                  |                    |
//	                  |                    └--> Withdrawn (terminal)
//	                  |
//	                  +--> Rejected (terminal)
//	                  +--> Withdrawn (terminal)
//	                  +--> Timeout (terminal)
//
// Terminal states (Rejected, Withdrawn, Expired, IdleExpired, Timeout) cannot transition to any other state.
// Same-state transitions are allowed for idempotent reconciliation.
func isValidBreakglassSessionStateTransition(from, to breakglassv1alpha1.BreakglassSessionState) bool {
	if from == to {
		return true
	}
	if from == "" {
		return to == breakglassv1alpha1.SessionStatePending
	}
	switch from {
	case breakglassv1alpha1.SessionStatePending:
		return to == breakglassv1alpha1.SessionStateApproved ||
			to == breakglassv1alpha1.SessionStateWaitingForScheduledTime ||
			to == breakglassv1alpha1.SessionStateRejected ||
			to == breakglassv1alpha1.SessionStateWithdrawn ||
			to == breakglassv1alpha1.SessionStateTimeout
	case breakglassv1alpha1.SessionStateWaitingForScheduledTime:
		return to == breakglassv1alpha1.SessionStateApproved || to == breakglassv1alpha1.SessionStateWithdrawn || to == breakglassv1alpha1.SessionStateExpired
	case breakglassv1alpha1.SessionStateApproved:
		return to == breakglassv1alpha1.SessionStateExpired || to == breakglassv1alpha1.SessionStateIdleExpired
	case breakglassv1alpha1.SessionStateRejected, breakglassv1alpha1.SessionStateWithdrawn, breakglassv1alpha1.SessionStateExpired, breakglassv1alpha1.SessionStateIdleExpired, breakglassv1alpha1.SessionStateTimeout:
		return false
	default:
		return false
	}
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (bs *BreakglassSessionCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.BreakglassSession) (admission.Warnings, error) {
	// controller-runtime passes the decoded old object, so the guard reads
	// the argument rather than the validator.
	if obj == nil {
		return nil, nil
	}
	if isPendingDuplicateCleanupAudit(obj) {
		return nil, fmt.Errorf("duplicate cleanup audit delivery is pending; deletion is not allowed")
	}
	if isPendingExpiryNotificationIntent(obj) {
		return nil, fmt.Errorf("expiry notification enqueue intent is pending; deletion is not allowed")
	}
	return nil, nil
}

func isPendingDuplicateCleanupAudit(obj *breakglassv1alpha1.BreakglassSession) bool {
	condition := obj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete))
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.LastTransitionTime.IsZero() {
		return false
	}
	switch condition.Reason {
	case "ExpireDecision":
		return obj.Status.State == breakglassv1alpha1.SessionStateExpired
	case "WithdrawDecision":
		return obj.Status.State == breakglassv1alpha1.SessionStateWithdrawn
	case "PendingDelivery":
		return isTerminalBreakglassSessionState(obj.Status.State)
	default:
		return false
	}
}
