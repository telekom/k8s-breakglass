/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"context"
	"fmt"
	"reflect"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

type (
	BreakglassSessionConditionType   string
	BreakglassSessionConditionReason string
	BreakglassSessionState           string
)

const (
	// SessionConditionTypeIdle indicates the session has been idle (no authorization requests)
	// for longer than the configured idle timeout.
	SessionConditionTypeIdle     BreakglassSessionConditionType = "Idle"
	SessionConditionTypeApproved BreakglassSessionConditionType = "Approved"
	SessionConditionTypeRejected BreakglassSessionConditionType = "Rejected"
	SessionConditionTypeExpired  BreakglassSessionConditionType = "Expired"
	SessionConditionTypeCanceled BreakglassSessionConditionType = "Canceled"
	// Active indicates the session is currently active and usable for access
	SessionConditionTypeActive BreakglassSessionConditionType = "Active"
	// DuplicateCleanupAuditComplete records durable duplicate-cleanup audit
	// delivery. A false value is a pending outbox entry and blocks deletion.
	SessionConditionTypeDuplicateCleanupAuditComplete BreakglassSessionConditionType = "DuplicateCleanupAuditComplete"
	// ExpiryNotificationIntent records durable intent to enqueue an expiry email.
	// False means enqueue is pending; True means the in-memory queue accepted the
	// email or notifications were intentionally disabled. It is not a delivery receipt.
	SessionConditionTypeExpiryNotificationIntent BreakglassSessionConditionType = "ExpiryNotificationIntent"
	// SessionExpired tracks when a session's validity window has ended
	SessionConditionTypeSessionExpired     BreakglassSessionConditionType   = "SessionExpired"
	SessionConditionReasonEditedByApprover BreakglassSessionConditionReason = "EditedByApprover"

	SessionStatePending  BreakglassSessionState = "Pending"
	SessionStateApproved BreakglassSessionState = "Approved"
	SessionStateRejected BreakglassSessionState = "Rejected"
	SessionStateExpired  BreakglassSessionState = "Expired"
	// SessionStateIdleExpired indicates the session was automatically expired due to
	// exceeding its configured idle timeout (no webhook activity for the specified duration).
	// This is a terminal state — the user must create a new request.
	SessionStateIdleExpired             BreakglassSessionState = "IdleExpired"
	SessionStateWithdrawn               BreakglassSessionState = "Withdrawn"
	SessionStateTimeout                 BreakglassSessionState = "ApprovalTimeout"
	SessionStateWaitingForScheduledTime BreakglassSessionState = "WaitingForScheduledTime"
)

// MaxTicketSystemIDLength is the maximum number of characters accepted in
// BreakglassSessionSpec.TicketSystemID. Keep in sync with its MaxLength marker.
const MaxTicketSystemIDLength = 256

// BreakglassSessionSpec defines the desired state of BreakglassSession.
type BreakglassSessionSpec struct {
	// cluster is the name of the cluster the session is valid for.
	// +required
	Cluster string `json:"cluster"`

	// user is the name of the user the session is valid for.
	// +required
	User string `json:"user"`

	// requesterSubject snapshots the verified OIDC subject used for requester ownership.
	// It is matched only together with the originating identity provider.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	RequesterSubject string `json:"requesterSubject,omitempty"`

	// requesterUsername snapshots the mapped Kubernetes API principal for tokens
	// without a usable OIDC subject (for example custom username claims).
	// +optional
	// +kubebuilder:validation:MaxLength=256
	RequesterUsername string `json:"requesterUsername,omitempty"`

	// requesterEmail snapshots the verified email for notifications and display.
	// +optional
	// +kubebuilder:validation:MaxLength=320
	RequesterEmail string `json:"requesterEmail,omitempty"`

	// grantedGroup is the group granted by the session.
	// +required
	GrantedGroup string `json:"grantedGroup"`

	// maxValidFor is the maximum amount of time the session will be active for after it is approved.
	// +default="1h"
	// +kubebuilder:validation:Pattern="^((([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+|([0-9]+([.][0-9]+)?(ns|us|µs|ms|s|m|h)|[0-9]+(d|w|y))+)$"
	MaxValidFor string `json:"maxValidFor,omitempty"`

	// idleTimeout is the duration of inactivity (no authorization requests) after which the session
	// is automatically expired with state IdleExpired. If not set, idle timeout is not enforced.
	// Parsed by ParseDuration; supports day units (e.g., "15m", "1h", "1d").
	// Must be at least 1m and must be less than or equal to maxValidFor; when maxValidFor is omitted, admission validates against the default 1h.
	// API requests with a custom duration copy the smaller of the escalation idleTimeout and requested duration.
	// +optional
	// +kubebuilder:validation:Pattern="^((([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+|([0-9]+([.][0-9]+)?(ns|us|µs|ms|s|m|h)|[0-9]+(d|w|y))+)$"
	IdleTimeout string `json:"idleTimeout,omitempty"`

	// retainFor is the amount of time to wait before removing the session object after it was expired.
	// +default="720h"
	// +kubebuilder:validation:Pattern="^((([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+|([0-9]+([.][0-9]+)?(ns|us|µs|ms|s|m|h)|[0-9]+(d|w|y))+)$"
	RetainFor string `json:"retainFor,omitempty"`

	// clusterConfigRef references the ClusterConfig object associated with this session (if different from spec.cluster parsing result).
	// +optional
	ClusterConfigRef string `json:"clusterConfigRef,omitempty"`

	// denyPolicyRefs are names of DenyPolicy objects bound to this session.
	// +optional
	DenyPolicyRefs []string `json:"denyPolicyRefs,omitempty"`

	// requestReason stores the free-text reason supplied by the requester when creating the session.
	// This field is optional and may be populated depending on escalation configuration.
	// +optional
	RequestReason string `json:"requestReason,omitempty"`

	// ticketSystemID is an optional, freeform ticket reference supplied by the
	// requester for correlation and audit. Apart from the length limit of
	// MaxTicketSystemIDLength (256) characters it has no format validation. It is
	// not an authorization credential and does not replace requestReason or
	// approval requirements.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	TicketSystemID string `json:"ticketSystemID,omitempty"`

	// scheduledStartTime optionally specifies when this session should become active.
	// If not set or zero, session activates immediately upon approval.
	// Must be set to a future time if provided (validated by admission webhook).
	// Sessions in WaitingForScheduledTime state are not considered valid/active until this time is reached.
	// +optional
	ScheduledStartTime *metav1.Time `json:"scheduledStartTime,omitempty"`

	// identityProviderName is the name of the IdentityProvider CR that authenticated the user.
	// Set during session creation based on the JWT issuer claim.
	// Used for auditing which IDP authenticated the user and for webhook authorization validation.
	// +optional
	IdentityProviderName string `json:"identityProviderName,omitempty"`

	// identityProviderIssuer is the OIDC issuer URL (from JWT 'iss' claim) of the IDP that authenticated the user.
	// Set during session creation for validation and audit purposes.
	// Must match the IdentityProvider.spec.issuer of the provider that authenticated the user.
	// Used by webhook handler to validate the user's token is from the same IDP the session was created with.
	// +optional
	IdentityProviderIssuer string `json:"identityProviderIssuer,omitempty"`

	// allowIDPMismatch indicates that this session should accept authorization requests from any IDP.
	// Set to true when both the cluster and escalation do NOT specify IDP requirements.
	// When false (default), the webhook will enforce that the requesting user's IDP matches
	// the IDP that created the session (via identityProviderIssuer matching).
	// This allows gradual migration to multi-IDP mode: sessions created before IDP tracking
	// can continue to work with any IDP until explicitly migrated.
	// +optional
	AllowIDPMismatch bool `json:"allowIDPMismatch,omitempty"`

	// requestReasonConfig is a snapshot of the escalation's requestReason configuration at session creation time.
	// This stores whether a request reason was mandatory and its description.
	// Stored as a snapshot so the session remains self-contained and doesn't require escalation lookups.
	// +optional
	RequestReasonConfig *ReasonConfig `json:"requestReasonConfig,omitempty"`

	// approvalReasonConfig is a snapshot of the escalation's approvalReason configuration at session creation time.
	// This stores whether an approval/rejection reason is mandatory and its description.
	// Stored as a snapshot so the session remains self-contained and doesn't require escalation lookups.
	// +optional
	ApprovalReasonConfig *ReasonConfig `json:"approvalReasonConfig,omitempty"`
}

// BreakglassSessionStatus defines the observed state of BreakglassSessionStatus.
type BreakglassSessionStatus struct {
	// Important: Run "make" to regenerate code after modifying this file

	// ObservedGeneration reflects the generation of the most recently observed BreakglassSession.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// conditions is an array of current observed BreakglassSession conditions.
	// Tracks conditions like Idle, Approved, Rejected, Expired, Canceled, Active, and SessionExpired
	// Active condition: Set to True when session is approved and within validity window, False otherwise
	// SessionExpired condition: Set to True when session validity period has ended, False while active
	// +optional
	// +patchMergeKey=type
	// +patchStrategy=merge
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// approvedAt is the time when the session was approved.
	// +omitempty
	ApprovedAt metav1.Time `json:"approvedAt,omitempty"`

	// actualStartTime records when the session actually became active.
	// For immediate sessions (no scheduledStartTime): equals ApprovedAt.
	// For scheduled sessions: set when ScheduledStartTime is reached and session transitions to Approved.
	// +omitempty
	ActualStartTime metav1.Time `json:"actualStartTime,omitempty"`

	// rejectedAt is the time when the session was rejected by an approver.
	// Only set for SessionStateRejected.
	// +omitempty
	RejectedAt metav1.Time `json:"rejectedAt,omitempty"`

	// withdrawnAt is the time when the session was withdrawn by the user.
	// Only set for SessionStateWithdrawn.
	// +omitempty
	WithdrawnAt metav1.Time `json:"withdrawnAt,omitempty"`

	// ExpiresAt is the time when the session will expire.
	// This value is set based on spec.MaxValidFor when the session is approved.
	// +omitempty
	ExpiresAt metav1.Time `json:"expiresAt,omitempty"`

	// TimeoutAt is the time when the session approval times out if not approved.
	// This value is set when the session is created and only applies while pending approval.
	TimeoutAt metav1.Time `json:"timeoutAt,omitempty"`

	// retainedUntil is the time when the session object will be removed from the cluster.
	// This value is set based on spec.retainFor when the session enters a terminal state.
	// +omitempty
	RetainedUntil metav1.Time `json:"retainedUntil,omitempty"`

	// State represents the current state of the Breakglass session.
	// +optional
	State BreakglassSessionState `json:"state,omitempty"`

	// approver is the identity (email) of the last approver who changed the session state.
	// +optional
	Approver string `json:"approver,omitempty"`
	// approverIdentityProvider is the provider that authenticated the last approver.
	// +optional
	ApproverIdentityProvider string `json:"approverIdentityProvider,omitempty"`

	// approvers is a list of identities (emails) who have approved this session.
	// This is useful when multiple approvers are involved.
	// +optional
	Approvers []string `json:"approvers,omitempty"`
	// approverIdentityProviders aligns with approvers by index.
	// +optional
	ApproverIdentityProviders []string `json:"approverIdentityProviders,omitempty"`

	// approvalReason stores the free-text reason supplied by the approver when approving/rejecting the session.
	// +optional
	ApprovalReason string `json:"approvalReason,omitempty"`
	// reasonEnded stores a short reason for why the session ended or entered a terminal state.
	// Possible values: "timeExpired", "approvalTimeout", "canceled", "dropped", "withdrawn", "rejected", "duplicateCleanup", "idleTimeout", "missingScheduledStartTime"
	// +optional
	ReasonEnded string `json:"reasonEnded,omitempty"`

	// lastActivity is the time of the most recent authorization request associated with this session.
	// Updated by the authorization webhook when a SubjectAccessReview matches this session.
	// Used by idle timeout detection (#312) and usage analytics.
	// +optional
	LastActivity *metav1.Time `json:"lastActivity,omitempty"`

	// activityCount is the total number of authorization requests that matched this session.
	// Incremented by the authorization webhook on each matching SubjectAccessReview.
	// +optional
	ActivityCount int64 `json:"activityCount,omitempty"`
}

// +kubebuilder:resource:scope=Namespaced,shortName=bgs
// +kubebuilder:object:root=true
// +kubebuilder:printcolumn:name="State",type=string,JSONPath=".status.state",description="The current state of the session"
// +kubebuilder:printcolumn:name="User",type=string,JSONPath=".spec.user",description="The user associated with the session"
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=".spec.cluster",description="The cluster associated with the session"
// +kubebuilder:printcolumn:name="Granted Group",type=string,JSONPath=".spec.grantedGroup",description="The granted group for the session"
// +kubebuilder:printcolumn:name="Expires At",type=string,JSONPath=".status.expiresAt",description="The expiration time of the session"
// +kubebuilder:printcolumn:name="Scheduled Start",type=string,JSONPath=".spec.scheduledStartTime",description="The scheduled start time of the session"
// +kubebuilder:printcolumn:name="Retained Until",type=string,JSONPath=".status.retainedUntil",description="When the session object will be removed"
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=".metadata.creationTimestamp",description="The age of the session"
// +kubebuilder:subresource:status
// +kubebuilder:selectablefield:JSONPath=`.spec.cluster`
// +kubebuilder:selectablefield:JSONPath=`.spec.user`
// +kubebuilder:selectablefield:JSONPath=`.spec.grantedGroup`
// +kubebuilder:selectablefield:JSONPath=`.status.state`

// BreakglassSession is the Schema for the breakglasssessions API.
// Session unique identifier is a triple - cluster name, username, RBAC group.
type BreakglassSession struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec   BreakglassSessionSpec   `json:"spec"`
	Status BreakglassSessionStatus `json:"status,omitempty"`
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-breakglasssession,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=breakglasssessions;breakglasssessions/status,verbs=create;update;delete,versions=v1alpha1,name=breakglasssession.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// ValidateCreate implements webhook.Validator so a webhook will be registered for the type
func (bs *BreakglassSession) ValidateCreate(ctx context.Context, obj *BreakglassSession) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := ValidateBreakglassSession(obj)
	var allErrs field.ErrorList
	allErrs = append(allErrs, result.Errors...)
	allErrs = append(allErrs, validateExpiryNotificationIntent(&BreakglassSession{}, obj)...)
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
	nameErrs := ensureClusterWideUniqueName(ctx, &BreakglassSessionList{}, obj.Namespace, obj.Name, field.NewPath("metadata").Child("name"))
	allErrs = append(allErrs, nameErrs...)
	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "BreakglassSession"}, obj.Name, allErrs)
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (bs *BreakglassSession) ValidateUpdate(ctx context.Context, oldObj, newObj *BreakglassSession) (admission.Warnings, error) {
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

	allErrs = append(allErrs, ensureClusterWideUniqueName(ctx, &BreakglassSessionList{}, newObj.Namespace, newObj.Name, field.NewPath("metadata").Child("name"))...)
	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "BreakglassSession"}, newObj.Name, allErrs)
}

func validateExpiryNotificationIntent(oldObj, newObj *BreakglassSession) field.ErrorList {
	conditionType := string(SessionConditionTypeExpiryNotificationIntent)
	oldCondition := oldObj.GetCondition(conditionType)
	newCondition := newObj.GetCondition(conditionType)
	conditionPath := field.NewPath("status").Child("conditions").Key(conditionType)

	if oldCondition == nil {
		if newCondition == nil {
			return nil
		}
		expiredCondition := newObj.GetCondition(string(SessionConditionTypeExpired))
		validState := (oldObj.Status.State == SessionStateApproved && newObj.Status.State == SessionStateExpired) ||
			(oldObj.Status.State == SessionStatePending && newObj.Status.State == SessionStateTimeout)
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

func isPendingExpiryNotificationIntent(obj *BreakglassSession) bool {
	condition := obj.GetCondition(string(SessionConditionTypeExpiryNotificationIntent))
	expiredCondition := obj.GetCondition(string(SessionConditionTypeExpired))
	terminalExpiryState := obj.Status.State == SessionStateExpired || obj.Status.State == SessionStateTimeout
	return condition != nil && condition.Status == metav1.ConditionFalse &&
		condition.Reason == "PendingEnqueue" && !condition.LastTransitionTime.IsZero() &&
		terminalExpiryState && expiredCondition != nil && expiredCondition.Status == metav1.ConditionTrue &&
		expiredCondition.LastTransitionTime.Equal(&condition.LastTransitionTime)
}

func validateDuplicateCleanupAuditIntent(oldObj, newObj *BreakglassSession) field.ErrorList {
	conditionType := string(SessionConditionTypeDuplicateCleanupAuditComplete)
	oldCondition := oldObj.GetCondition(conditionType)
	newCondition := newObj.GetCondition(conditionType)
	path := field.NewPath("status").Child("conditions").Key(conditionType)
	if oldCondition == nil {
		if newCondition == nil {
			return nil
		}
		if newCondition.Status == metav1.ConditionTrue && newCondition.Reason == "AuditingDisabledAtCommit" &&
			!newCondition.LastTransitionTime.IsZero() {
			validCommit := (oldObj.Status.State == SessionStateApproved && newObj.Status.State == SessionStateExpired) ||
				((oldObj.Status.State == SessionStatePending || oldObj.Status.State == SessionStateWaitingForScheduledTime) &&
					newObj.Status.State == SessionStateWithdrawn)
			if validCommit {
				return nil
			}
		}
		validIntent := newCondition.Status == metav1.ConditionFalse && !newCondition.LastTransitionTime.IsZero() &&
			((newCondition.Reason == "ExpireDecision" && oldObj.Status.State == SessionStateApproved && newObj.Status.State == SessionStateExpired) ||
				(newCondition.Reason == "WithdrawDecision" &&
					(oldObj.Status.State == SessionStatePending || oldObj.Status.State == SessionStateWaitingForScheduledTime) &&
					newObj.Status.State == SessionStateWithdrawn))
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
		validCommit := (oldCondition.Reason == "ExpireDecision" && oldObj.Status.State == SessionStateExpired && newObj.Status.State == SessionStateExpired) ||
			(oldCondition.Reason == "WithdrawDecision" && oldObj.Status.State == SessionStateWithdrawn && newObj.Status.State == SessionStateWithdrawn)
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
		validLegacyRevocation := (oldCondition.Reason == "ExpireDecision" && oldObj.Status.State == SessionStateApproved && newObj.Status.State == SessionStateExpired) ||
			(oldCondition.Reason == "WithdrawDecision" &&
				(oldObj.Status.State == SessionStatePending || oldObj.Status.State == SessionStateWaitingForScheduledTime) &&
				newObj.Status.State == SessionStateWithdrawn)
		if validLegacyRevocation {
			return nil
		}
		return field.ErrorList{field.Forbidden(field.NewPath("status").Child("state"), "state cannot change while duplicate cleanup audit delivery is pending")}
	}
	if newCondition.Status == metav1.ConditionFalse && !reflect.DeepEqual(newObj.Status, oldObj.Status) {
		return field.ErrorList{field.Forbidden(field.NewPath("status"), "only the duplicate cleanup audit acknowledgement may change status while delivery is pending")}
	}
	if newCondition.Status == metav1.ConditionTrue {
		validCommit := (oldCondition.Reason == "ExpireDecision" && newObj.Status.State == SessionStateExpired) ||
			(oldCondition.Reason == "WithdrawDecision" && newObj.Status.State == SessionStateWithdrawn)
		if !validCommit {
			return field.ErrorList{field.Forbidden(field.NewPath("status").Child("state"), "duplicate cleanup acknowledgement must commit its persisted terminal decision")}
		}
	}
	return nil
}

func isTerminalBreakglassSessionState(state BreakglassSessionState) bool {
	switch state {
	case SessionStateRejected, SessionStateWithdrawn, SessionStateExpired, SessionStateIdleExpired, SessionStateTimeout:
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
func validateExpiryUpdate(oldObj, newObj *BreakglassSession) field.ErrorList {
	decisionNow := time.Now()
	oldExpiry := oldObj.Status.ExpiresAt
	newExpiry := newObj.Status.ExpiresAt
	oldState := oldObj.Status.State
	newState := newObj.Status.State
	activeOrScheduled := func(state BreakglassSessionState) bool {
		return state == SessionStateApproved || state == SessionStateWaitingForScheduledTime
	}
	terminal := func(state BreakglassSessionState) bool {
		switch state {
		case SessionStateRejected, SessionStateWithdrawn, SessionStateExpired, SessionStateIdleExpired, SessionStateTimeout:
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
	if oldState == SessionStatePending && oldState != newState && activeOrScheduled(newState) &&
		(oldObj.Status.TimeoutAt.IsZero() || !decisionNow.Before(oldObj.Status.TimeoutAt.Time)) {
		return field.ErrorList{field.Invalid(field.NewPath("status").Child("timeoutAt"), oldObj.Status.TimeoutAt,
			"a pending session cannot be activated or scheduled without a live approval timeout")}
	}
	if oldState == SessionStateWaitingForScheduledTime && newState == SessionStateApproved && oldExpiry.IsZero() {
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
func validateMonotonicStatusFields(oldObj, newObj *BreakglassSession) field.ErrorList {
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
func isValidBreakglassSessionStateTransition(from, to BreakglassSessionState) bool {
	if from == to {
		return true
	}
	if from == "" {
		return to == SessionStatePending
	}
	switch from {
	case SessionStatePending:
		return to == SessionStateApproved ||
			to == SessionStateWaitingForScheduledTime ||
			to == SessionStateRejected ||
			to == SessionStateWithdrawn ||
			to == SessionStateTimeout
	case SessionStateWaitingForScheduledTime:
		return to == SessionStateApproved || to == SessionStateWithdrawn || to == SessionStateExpired
	case SessionStateApproved:
		return to == SessionStateExpired || to == SessionStateIdleExpired
	case SessionStateRejected, SessionStateWithdrawn, SessionStateExpired, SessionStateIdleExpired, SessionStateTimeout:
		return false
	default:
		return false
	}
}

// ValidateDelete implements webhook.CustomValidator so a webhook will be registered for the type
func (bs *BreakglassSession) ValidateDelete(ctx context.Context, obj *BreakglassSession) (admission.Warnings, error) {
	// The controller-runtime validator invokes this method on the registered
	// validator instance and passes the decoded old object separately. Read the
	// argument so a real DELETE admission request cannot bypass the outbox
	// deletion guard by presenting a validator receiver with empty status.
	if obj == nil {
		obj = bs
	}
	if isPendingDuplicateCleanupAudit(obj) {
		return nil, fmt.Errorf("duplicate cleanup audit delivery is pending; deletion is not allowed")
	}
	if isPendingExpiryNotificationIntent(obj) {
		return nil, fmt.Errorf("expiry notification enqueue intent is pending; deletion is not allowed")
	}
	return nil, nil
}

func isPendingDuplicateCleanupAudit(obj *BreakglassSession) bool {
	condition := obj.GetCondition(string(SessionConditionTypeDuplicateCleanupAuditComplete))
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.LastTransitionTime.IsZero() {
		return false
	}
	switch condition.Reason {
	case "ExpireDecision":
		return obj.Status.State == SessionStateExpired
	case "WithdrawDecision":
		return obj.Status.State == SessionStateWithdrawn
	case "PendingDelivery":
		return isTerminalBreakglassSessionState(obj.Status.State)
	default:
		return false
	}
}

// SetCondition updates or adds a condition in the BreakglassSession status
func (bs *BreakglassSession) SetCondition(condition metav1.Condition) {
	apimeta.SetStatusCondition(&bs.Status.Conditions, condition)
}

// GetCondition retrieves a condition from the BreakglassSession status by type
func (bs *BreakglassSession) GetCondition(condType string) *metav1.Condition {
	return apimeta.FindStatusCondition(bs.Status.Conditions, condType)
}

// SetupWebhookWithManager registers the webhooks with the controller manager
func (bs *BreakglassSession) SetupWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &BreakglassSession{}).
		WithValidator(bs).
		Complete()
}

// +kubebuilder:object:root=true

// BreakglassSessionList contains a list of BreakglassSession.
type BreakglassSessionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BreakglassSession `json:"items"`
}

func init() {
	SchemeBuilder.Register(&BreakglassSession{}, &BreakglassSessionList{})
}
