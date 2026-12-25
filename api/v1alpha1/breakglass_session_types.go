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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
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

// SetCondition updates or adds a condition in the BreakglassSession status
func (bs *BreakglassSession) SetCondition(condition metav1.Condition) {
	apimeta.SetStatusCondition(&bs.Status.Conditions, condition)
}

// GetCondition retrieves a condition from the BreakglassSession status by type
func (bs *BreakglassSession) GetCondition(condType string) *metav1.Condition {
	return apimeta.FindStatusCondition(bs.Status.Conditions, condType)
}

// +kubebuilder:object:root=true

// BreakglassSessionList contains a list of BreakglassSession.
type BreakglassSessionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []BreakglassSession `json:"items"`
}

func init() {
	objects = append(objects, &BreakglassSession{}, &BreakglassSessionList{})
}
