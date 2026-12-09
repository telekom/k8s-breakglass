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
	"reflect"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// DebugSessionState represents the current state of a debug session.
// +kubebuilder:validation:Enum=Pending;PendingApproval;Active;Rejected;Expired;Terminated;Failed
type DebugSessionState string

const (
	// DebugSessionStatePending indicates the session is being set up.
	DebugSessionStatePending DebugSessionState = "Pending"
	// DebugSessionStatePendingApproval indicates the session is waiting for approval.
	DebugSessionStatePendingApproval DebugSessionState = "PendingApproval"
	// DebugSessionStateActive indicates the session is active and debug pods are running.
	DebugSessionStateActive DebugSessionState = "Active"
	// DebugSessionStateRejected indicates the approval request was rejected.
	DebugSessionStateRejected DebugSessionState = "Rejected"
	// DebugSessionStateExpired indicates the session has expired.
	DebugSessionStateExpired DebugSessionState = "Expired"
	// DebugSessionStateTerminated indicates the session was manually terminated.
	DebugSessionStateTerminated DebugSessionState = "Terminated"
	// DebugSessionStateFailed indicates the session failed to deploy.
	DebugSessionStateFailed DebugSessionState = "Failed"
)

// ParticipantRole defines the role of a session participant.
// +kubebuilder:validation:Enum=owner;participant;viewer
type ParticipantRole string

const (
	// ParticipantRoleOwner is the user who created the session.
	ParticipantRoleOwner ParticipantRole = "owner"
	// ParticipantRoleParticipant is a user who can actively participate in the session.
	ParticipantRoleParticipant ParticipantRole = "participant"
	// ParticipantRoleViewer can only observe the session.
	ParticipantRoleViewer ParticipantRole = "viewer"
)

// DebugSessionConditionType defines condition types for DebugSession.
type DebugSessionConditionType string

const (
	// DebugSessionConditionReady indicates the debug session is ready.
	DebugSessionConditionReady DebugSessionConditionType = "Ready"
	// DebugSessionConditionApproved indicates the session has been approved.
	DebugSessionConditionApproved DebugSessionConditionType = "Approved"
	// DebugSessionConditionResourcesDeployed indicates resources have been deployed.
	DebugSessionConditionResourcesDeployed DebugSessionConditionType = "ResourcesDeployed"
	// DebugSessionConditionCleanupFailed indicates cleanup is blocked by residual resources.
	DebugSessionConditionCleanupFailed DebugSessionConditionType = "CleanupFailed"
	// DebugSessionConditionCleanupComplete is set to True once a terminal
	// session has no tracked spoke resources left and cleanup is not failing;
	// only then can the session object be deleted without orphaning resources.
	DebugSessionConditionCleanupComplete DebugSessionConditionType = "CleanupComplete"
)

// DebugSessionSpec defines the desired state of DebugSession.
type DebugSessionSpec struct {
	// nodeMaintenance is a typed request matched against the template's exact allowlist.
	// +optional
	NodeMaintenance *NodeMaintenanceTarget `json:"nodeMaintenance,omitempty"`
	// admissionRecipe is a typed target selection matched against the template allowlist.
	// +optional
	AdmissionRecipe *AdmissionRecipeRequest `json:"admissionRecipe,omitempty"`
	// hotfix is a typed platform hotfix stage request matched against the template profile.
	// +optional
	Hotfix *DebugSessionHotfixRequest `json:"hotfix,omitempty"`
	// trafficMirror is a typed mirror source matched against the template allowlist.
	// +optional
	TrafficMirror *TrafficMirrorRequest `json:"trafficMirror,omitempty"`
	// cluster is the name of the target cluster.
	// +required
	Cluster string `json:"cluster"`

	// templateRef is the name of the DebugSessionTemplate to use.
	// +required
	TemplateRef string `json:"templateRef"`

	// requestedBy is the email/identifier of the user who requested the session.
	// +required
	RequestedBy string `json:"requestedBy"`

	// requestedByKubernetesUser is the exact authenticated identity selected by the
	// target cluster userIdentifierClaim policy for Kubernetes authorization.
	// API ownership continues to use requestedBy and its provider identity.
	// +optional
	// +kubebuilder:validation:MinLength=1
	RequestedByKubernetesUser string `json:"requestedByKubernetesUser,omitempty"`

	// requestedByIdentities are the requester's authenticated identities at
	// request time (username, email, verified token subject and mapped hub
	// username). Cleanup acknowledgements compare against all of them for
	// four-eyes, because the hub API server may name the requester by any of
	// them. Empty when the token subject was not verified; acknowledgements
	// then fail closed.
	// +optional
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	RequestedByIdentities []string `json:"requestedByIdentities,omitempty"`

	// requestedByEmail is the email address of the requester (from OIDC "email" claim).
	// Used for sending email notifications.
	// +optional
	RequestedByEmail string `json:"requestedByEmail,omitempty"`

	// identityProviderName identifies the provider that authenticated the requester.
	// +optional
	IdentityProviderName string `json:"identityProviderName,omitempty"`

	// identityProviderIssuer identifies the issuer that authenticated the requester.
	// +optional
	IdentityProviderIssuer string `json:"identityProviderIssuer,omitempty"`

	// requestedByDisplayName is the human-readable name of the requester (from OIDC "name" claim).
	// +optional
	RequestedByDisplayName string `json:"requestedByDisplayName,omitempty"`

	// userGroups contains the groups the requesting user belongs to.
	// This is populated at session creation time from the authentication token
	// and used for auto-approval group matching.
	// +optional
	UserGroups []string `json:"userGroups,omitempty"`

	// requestedDuration is the desired session duration (e.g., "2h").
	// Must not exceed the template's maxDuration constraint.
	// +optional
	// +kubebuilder:validation:Pattern="^((([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+|([0-9]+([.][0-9]+)?(ns|us|µs|ms|s|m|h)|[0-9]+(d|w|y))+)$"
	RequestedDuration string `json:"requestedDuration,omitempty"`

	// reason explains why the debug session is needed.
	// +optional
	Reason string `json:"reason,omitempty"`

	// nodeSelector restricts debug pods to specific nodes.
	// Merged with template's nodeSelector using OR logic.
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// invitedParticipants lists users invited to join the session.
	// +optional
	InvitedParticipants []string `json:"invitedParticipants,omitempty"`

	// targetNamespace is the namespace where debug pods will be deployed.
	// This is resolved at session creation time from template's namespaceConstraints.
	// If empty, the controller uses the template's defaultNamespace.
	// +optional
	TargetNamespace string `json:"targetNamespace,omitempty"`

	// selectedSchedulingOption is the name of the scheduling option selected by the user.
	// Must match one of the options defined in the template's schedulingOptions.
	// If empty and template has options, the default option is used.
	// +optional
	SelectedSchedulingOption string `json:"selectedSchedulingOption,omitempty"`

	// resolvedSchedulingConstraints contains the merged scheduling constraints
	// from the template's base constraints and the selected scheduling option.
	// This is computed at session creation time and used by the controller.
	// +optional
	ResolvedSchedulingConstraints *SchedulingConstraints `json:"resolvedSchedulingConstraints,omitempty"`

	// bindingRef references the DebugSessionClusterBinding used to create this session.
	// If set, indicates this session was created via a binding rather than direct template reference.
	// +optional
	BindingRef *BindingReference `json:"bindingRef,omitempty"`

	// selectedAuxiliaryResources lists auxiliary resource categories that are enabled for this session.
	// Merged from template defaults and binding overrides at session creation time.
	// +optional
	SelectedAuxiliaryResources []string `json:"selectedAuxiliaryResources,omitempty"`

	// requestReasonConfig is a snapshot of the template's requestReason configuration at session creation time.
	// This stores whether a request reason was mandatory, min/max length, and description.
	// Stored as a snapshot so the session remains self-contained and doesn't require template lookups.
	// +optional
	RequestReasonConfig *DebugRequestReasonConfig `json:"requestReasonConfig,omitempty"`

	// approvalReasonConfig is a snapshot of the template's approvalReason configuration at session creation time.
	// This stores whether an approval/rejection reason is mandatory and its description.
	// Stored as a snapshot so the session remains self-contained and doesn't require template lookups.
	// +optional
	ApprovalReasonConfig *DebugApprovalReasonConfig `json:"approvalReasonConfig,omitempty"`

	// extraDeployValues contains user-provided values for extraDeployVariables.
	// Keys must match variable names defined in the template.
	// Values are validated against the variable's inputType and validation rules.
	// +optional
	ExtraDeployValues map[string]apiextensionsv1.JSON `json:"extraDeployValues,omitempty"`
}

// BindingReference references a DebugSessionClusterBinding.
type BindingReference struct {
	// name is the name of the DebugSessionClusterBinding.
	// +required
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// namespace is the namespace of the DebugSessionClusterBinding.
	// +required
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`
}

// DebugSessionStatus defines the observed state of DebugSession.
type DebugSessionStatus struct {
	// nodeMaintenance tracks the fixed executor's durable single-attempt inventory.
	// +optional
	NodeMaintenance *NodeMaintenanceStatus `json:"nodeMaintenance,omitempty"`
	// admissionRecipe tracks the applied admission changes until they are reverted.
	// +optional
	AdmissionRecipe *AdmissionRecipeStatus `json:"admissionRecipe,omitempty"`
	// hotfix records the plan and rollout of a hotfix session.
	// +optional
	Hotfix *HotfixStatus `json:"hotfix,omitempty"`
	// trafficMirror tracks the mirror executor until its teardown is verified.
	// +optional
	TrafficMirror *TrafficMirrorStatus `json:"trafficMirror,omitempty"`
	// connectionLease is the opaque controller-owned target lease capability.
	// It contains no Secret name or credential material.
	// +optional
	ConnectionLease *DebugSessionConnectionLease `json:"connectionLease,omitempty"`
	// cleanupAcknowledgements records the applied
	// DebugSessionCleanupAcknowledgements that retired residuals of this
	// session. Rejections are recorded on the acknowledgement object only.
	// A record is omitted when it would push the serialized session beyond
	// the controller's size budget; the retained acknowledgement object then
	// keeps its provenance.
	// +optional
	// +listType=map
	// +listMapKey=uid
	// +kubebuilder:validation:MaxItems=64
	CleanupAcknowledgements []DebugSessionCleanupAcknowledgementStatus `json:"cleanupAcknowledgements,omitempty"`
	// ObservedGeneration reflects the generation of the most recently observed DebugSession.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// state is the current state of the debug session.
	// +optional
	State DebugSessionState `json:"state,omitempty"`

	// approval tracks approval information.
	// +optional
	Approval *DebugSessionApproval `json:"approval,omitempty"`

	// participants lists users currently in the session.
	// +optional
	Participants []DebugSessionParticipant `json:"participants,omitempty"`

	// terminalSharing contains terminal sharing information.
	// +optional
	TerminalSharing *TerminalSharingStatus `json:"terminalSharing,omitempty"`

	// deployedResources lists resources created on the target cluster.
	// +optional
	DeployedResources []DeployedResourceRef `json:"deployedResources,omitempty"`

	// allowedPods lists the exact pods authorized for active session owners and participants.
	// Named Pod GET returns the complete Pod object independently of allowedPodOperations;
	// exec, attach, log, and portforward require the corresponding operation permission.
	// Authorization requires matching live pod UID, namespace, cluster, identity, and expiry.
	// Namespace-wide list/watch and unrelated pods are not authorized by this list.
	// Dynamically updated as debug pods start/stop.
	// +optional
	AllowedPods []AllowedPodRef `json:"allowedPods,omitempty"`

	// allowedPodOperations caches the resolved pod operations from the template.
	// Used by the webhook to determine which pod subresource operations are permitted.
	// Does not restrict the named Pod GET preflight authorized by allowedPods.
	// +optional
	AllowedPodOperations *AllowedPodOperations `json:"allowedPodOperations,omitempty"`

	// kubectlDebugStatus tracks kubectl debug operations for kubectl-debug mode.
	// +optional
	KubectlDebugStatus *KubectlDebugStatus `json:"kubectlDebugStatus,omitempty"`

	// startsAt is when the session became active.
	// +optional
	StartsAt *metav1.Time `json:"startsAt,omitempty"`

	// expiresAt is when the session will expire.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// LastActivity is the latest successful operation observed by the server.
	// +optional
	LastActivity *metav1.Time `json:"lastActivity,omitempty"`

	// ActivityCount counts successful server-observed debug operations.
	// +optional
	ActivityCount int64 `json:"activityCount,omitempty"`

	// RetainedUntil is the earliest time this terminal session may be removed.
	// +optional
	RetainedUntil *metav1.Time `json:"retainedUntil,omitempty"`

	// renewalCount tracks how many times the session has been renewed.
	// +optional
	RenewalCount int32 `json:"renewalCount,omitempty"`

	// conditions provide detailed status information.
	// +optional
	// +patchMergeKey=type
	// +patchStrategy=merge
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// message provides human-readable status information.
	// +optional
	Message string `json:"message,omitempty"`

	// resolvedTemplate caches the resolved DebugSessionTemplate spec.
	// Used to ensure consistent behavior even if template changes.
	// +optional
	ResolvedTemplate *DebugSessionTemplateSpec `json:"resolvedTemplate,omitempty"`

	// resolvedTemplateLabels stores the catalogue identity labels from the
	// approved template independently of its pod-template representation.
	// +optional
	ResolvedTemplateLabels map[string]string `json:"resolvedTemplateLabels,omitempty"`

	// resolvedTemplateIdentityCaptured distinguishes a current snapshot with
	// intentionally empty labels from a legacy snapshot without identity data.
	// +optional
	ResolvedTemplateIdentityCaptured bool `json:"resolvedTemplateIdentityCaptured,omitempty"`

	// resolvedTemplateVariablePolicy stores the original template variable
	// definitions used to reconstruct binding regex intersections after the
	// effective policy is serialized.
	// +optional
	ResolvedTemplateVariablePolicy []ExtraDeployVariable `json:"resolvedTemplateVariablePolicy,omitempty"`

	// authenticatedUserGroups stores groups established by the authenticated
	// API request for controller-side authorization.
	// +optional
	AuthenticatedUserGroups []string `json:"authenticatedUserGroups,omitempty"`

	// authenticatedUserGroupsCaptured distinguishes an authenticated request
	// with no groups from a session without trusted group provenance.
	// +optional
	AuthenticatedUserGroupsCaptured bool `json:"authenticatedUserGroupsCaptured,omitempty"`

	// resolvedBinding caches information about the binding used (if any).
	// +optional
	ResolvedBinding *ResolvedBindingRef `json:"resolvedBinding,omitempty"`

	// resolvedBindingSpec is the immutable binding snapshot approved for activation.
	// +optional
	ResolvedBindingSpec *apiextensionsv1.JSON `json:"resolvedBindingSpec,omitempty"`

	// resolvedBindingSnapshotCaptured distinguishes an approved no-binding
	// decision from a session created before snapshot persistence was available.
	// +optional
	ResolvedBindingSnapshotCaptured bool `json:"resolvedBindingSnapshotCaptured,omitempty"`

	// resolvedPodTemplate is the immutable pod-template snapshot approved for activation.
	// +optional
	ResolvedPodTemplate *apiextensionsv1.JSON `json:"resolvedPodTemplate,omitempty"`

	// auxiliaryResourceStatuses tracks the state of deployed auxiliary resources.
	// +optional
	AuxiliaryResourceStatuses []AuxiliaryResourceStatus `json:"auxiliaryResourceStatuses,omitempty"`

	// podTemplateResourceStatuses tracks the state of additional resources deployed
	// from multi-document pod templates. These are K8s resources defined in second+
	// documents of a pod templateString (first document is always the PodSpec).
	// +optional
	PodTemplateResourceStatuses []PodTemplateResourceStatus `json:"podTemplateResourceStatuses,omitempty"`
}

// DebugSessionConnectionLease records the durable fencing identity for a
// controller-owned target connection.
type DebugSessionConnectionLease struct {
	Namespace     string      `json:"namespace"`
	Name          string      `json:"name"`
	UID           types.UID   `json:"uid"`
	HolderUID     types.UID   `json:"holderUID"`
	TargetUID     types.UID   `json:"targetUID"`
	ProfileDigest string      `json:"profileDigest"`
	Epoch         int64       `json:"epoch"`
	ExpiresAt     metav1.Time `json:"expiresAt"`
}

// PodTemplateResourceStatus tracks the state of resources deployed from multi-doc pod templates.
type PodTemplateResourceStatus struct {
	// createOperationID identifies the exact target create attempt represented by this intent.
	// Recovery must match this immutable operation marker before reusing a same-name object.
	// +optional
	CreateOperationID string `json:"createOperationID,omitempty"`

	// uid is the immutable Kubernetes UID observed when the resource was created.
	// Cleanup must match this UID before deleting a name-reused replacement.
	// +optional
	UID string `json:"uid,omitempty"`

	// kind is the Kubernetes kind of the resource.
	// +optional
	Kind string `json:"kind,omitempty"`

	// apiVersion is the API version of the resource.
	// +optional
	APIVersion string `json:"apiVersion,omitempty"`

	// resourceName is the name of the deployed resource.
	// +optional
	ResourceName string `json:"resourceName,omitempty"`

	// namespace is the namespace where the resource is deployed.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// source identifies where this resource came from.
	// Either "podTemplateString" or "debugPodTemplate:<name>".
	// +optional
	Source string `json:"source,omitempty"`

	// created indicates whether the resource was successfully created.
	// +optional
	Created bool `json:"created,omitempty"`

	// createdAt is when the resource was created.
	// +optional
	CreatedAt *string `json:"createdAt,omitempty"`

	// ready indicates whether the resource is ready (using kstatus).
	// +optional
	Ready bool `json:"ready,omitempty"`

	// readyAt is when the resource became ready.
	// +optional
	ReadyAt *string `json:"readyAt,omitempty"`

	// readinessStatus provides the kstatus readiness state.
	// +optional
	ReadinessStatus string `json:"readinessStatus,omitempty"`

	// deleted indicates whether the resource has been deleted.
	// +optional
	Deleted bool `json:"deleted,omitempty"`

	// deletedAt is when the resource was deleted.
	// +optional
	DeletedAt *string `json:"deletedAt,omitempty"`

	// error contains any error message from resource operations.
	// +optional
	Error string `json:"error,omitempty"`
}

// ResolvedBindingRef contains information about the binding used to create a session.
type ResolvedBindingRef struct {
	// name is the binding name.
	Name string `json:"name"`

	// namespace is the binding namespace.
	Namespace string `json:"namespace"`

	// displayName is the effective display name from the binding.
	DisplayName string `json:"displayName,omitempty"`
}

// DebugSessionApproval tracks approval information.
type DebugSessionApproval struct {
	// required indicates if approval is needed.
	// +optional
	Required bool `json:"required,omitempty"`

	// approvedBy is the email/identifier of the approver.
	// +optional
	ApprovedBy string `json:"approvedBy,omitempty"`
	// approvedByIdentityProvider identifies the provider that authenticated the approver.
	// +optional
	ApprovedByIdentityProvider string `json:"approvedByIdentityProvider,omitempty"`
	// approvedByIdentities are the approver's authenticated identities at
	// approval time (username, email, verified token subject, mapped hub
	// username and, when it resolved, the Kubernetes user on the target
	// cluster). Cleanup acknowledgements
	// compare against all of them for four-eyes; an approval without them
	// predates this field and is treated as not comparable.
	// +optional
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	ApprovedByIdentities []string `json:"approvedByIdentities,omitempty"`
	// approvedByIdentitiesIncomplete records that an approver identity could
	// not be recorded at approval time: the verified token subject was
	// missing or the Kubernetes user on the target cluster could not be
	// resolved. Cleanup acknowledgements for such a session are rejected
	// (fail closed) unless the controller allows legacy identity comparison.
	// +optional
	ApprovedByIdentitiesIncomplete bool `json:"approvedByIdentitiesIncomplete,omitempty"`

	// approvedAt is when the session was approved.
	// +optional
	ApprovedAt *metav1.Time `json:"approvedAt,omitempty"`

	// rejectedBy is the email/identifier of the rejector.
	// +optional
	RejectedBy string `json:"rejectedBy,omitempty"`
	// rejectedByIdentityProvider identifies the provider that authenticated the rejector.
	// +optional
	RejectedByIdentityProvider string `json:"rejectedByIdentityProvider,omitempty"`

	// rejectedAt is when the session was rejected.
	// +optional
	RejectedAt *metav1.Time `json:"rejectedAt,omitempty"`

	// reason is the reason for approval/rejection.
	// +optional
	Reason string `json:"reason,omitempty"`
}

// DebugSessionParticipant represents a user in the session.
type DebugSessionParticipant struct {
	// user is the username/identifier of the participant.
	// +required
	User string `json:"user"`

	// kubernetesUser is the exact target-cluster authenticated identity. When absent,
	// legacy sessions use user; email is never treated as an authorization alias.
	// +optional
	// +kubebuilder:validation:MinLength=1
	KubernetesUser string `json:"kubernetesUser,omitempty"`

	// identities are the participant's authenticated identities at join time
	// (username, email, verified token subject and mapped hub username),
	// compared by cleanup acknowledgement four-eyes checks. Empty when the
	// token subject was not verified; acknowledgements then fail closed.
	// +optional
	// +kubebuilder:validation:MaxItems=8
	// +listType=atomic
	Identities []string `json:"identities,omitempty"`

	// email is the email address of the participant (from OIDC "email" claim).
	// Used for sending email notifications.
	// +optional
	Email string `json:"email,omitempty"`
	// identityProviderName identifies the provider that authenticated the participant.
	// +optional
	IdentityProviderName string `json:"identityProviderName,omitempty"`
	// identityProviderIssuer identifies the issuer that authenticated the participant.
	// +optional
	IdentityProviderIssuer string `json:"identityProviderIssuer,omitempty"`

	// displayName is the human-readable name of the participant (from OIDC "name" claim).
	// +optional
	DisplayName string `json:"displayName,omitempty"`

	// role is the participant's role (owner or participant).
	// +required
	Role ParticipantRole `json:"role"`

	// joinedAt is when the user joined the session.
	// +required
	JoinedAt metav1.Time `json:"joinedAt"`

	// leftAt is when the user left the session (if they have left).
	// +optional
	LeftAt *metav1.Time `json:"leftAt,omitempty"`
}

// TerminalSharingStatus contains terminal sharing information.
type TerminalSharingStatus struct {
	// enabled indicates if terminal sharing is active.
	// +optional
	Enabled bool `json:"enabled,omitempty"`

	// sessionName is the tmux/screen session name.
	// +optional
	SessionName string `json:"sessionName,omitempty"`

	// attachCommand is the command to attach to the shared terminal.
	// +optional
	AttachCommand string `json:"attachCommand,omitempty"`
}

// DeployedResourceRef references a deployed resource on the target cluster.
type DeployedResourceRef struct {
	// createOperationID identifies the exact target create attempt represented by this intent.
	// Recovery must match this immutable operation marker before reusing a same-name object.
	// +optional
	CreateOperationID string `json:"createOperationID,omitempty"`

	// apiVersion is the API version of the resource.
	// +required
	APIVersion string `json:"apiVersion"`

	// kind is the kind of the resource.
	// +required
	Kind string `json:"kind"`

	// name is the name of the resource.
	// +required
	Name string `json:"name"`

	// namespace is the namespace of the resource (if namespaced).
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// source indicates where this resource came from.
	// For debug pod: "debug-pod"
	// For auxiliary resources: "auxiliary:<category>" (e.g., "auxiliary:network-policy")
	// +optional
	Source string `json:"source,omitempty"`

	// uid is the UID of the deployed resource for precise identification.
	// +optional
	UID string `json:"uid,omitempty"`
}

// AllowedPodRef references an exact pod authorized for named GET and configured
// subresource operations while the session and participant remain authorized.
type AllowedPodRef struct {
	// namespace is the pod's namespace.
	// +required
	Namespace string `json:"namespace"`

	// name is the pod's name.
	// +required
	Name string `json:"name"`

	// uid is the immutable identity of the authorized pod.
	// +optional
	UID string `json:"uid,omitempty"`

	// nodeName is the node the pod is running on.
	// +optional
	NodeName string `json:"nodeName,omitempty"`

	// ready indicates if the pod is ready for exec.
	// +optional
	Ready bool `json:"ready,omitempty"`

	// phase is the pod's current phase (Pending, Running, Succeeded, Failed, Unknown).
	// +optional
	Phase string `json:"phase,omitempty"`

	// containerStatus provides detailed container state information.
	// Includes waiting reasons like CrashLoopBackOff, ImagePullBackOff, etc.
	// +optional
	ContainerStatus *PodContainerStatus `json:"containerStatus,omitempty"`
}

// PodContainerStatus provides detailed container state information.
type PodContainerStatus struct {
	// waitingReason is the reason the container is waiting (e.g., CrashLoopBackOff, ImagePullBackOff).
	// +optional
	WaitingReason string `json:"waitingReason,omitempty"`

	// waitingMessage provides additional details about why the container is waiting.
	// +optional
	WaitingMessage string `json:"waitingMessage,omitempty"`

	// restartCount is the number of times the container has been restarted.
	// +optional
	RestartCount int32 `json:"restartCount,omitempty"`

	// lastTerminationReason is the reason the container last terminated.
	// +optional
	LastTerminationReason string `json:"lastTerminationReason,omitempty"`
}

// KubectlDebugStatus tracks kubectl debug operations.
type KubectlDebugStatus struct {
	// ephemeralContainersInjected lists injected ephemeral containers.
	// +optional
	EphemeralContainersInjected []EphemeralContainerRef `json:"ephemeralContainersInjected,omitempty"`

	// copiedPods lists debug copies of pods.
	// +optional
	CopiedPods []CopiedPodRef `json:"copiedPods,omitempty"`

	// operations is the durable operation outbox for target-cluster mutations.
	// An operation is persisted in Prepared state before the target API is
	// changed and is reconciled to a terminal outcome after a restart or an
	// ambiguous response. Completed operations are idempotent evidence and are
	// not re-applied.
	// +optional
	Operations []KubectlDebugOperation `json:"operations,omitempty"`
}

// KubectlDebugOperationState describes the state of a target-cluster debug
// operation recorded in the session status outbox.
// +kubebuilder:validation:Enum=Prepared;Completed;Failed;Unknown
type KubectlDebugOperationState string

const (
	// KubectlDebugOperationPrepared means intent was durably recorded before a
	// target-cluster mutation was attempted.
	KubectlDebugOperationPrepared KubectlDebugOperationState = "Prepared"
	// KubectlDebugOperationCompleted means the target mutation and its outcome
	// are durably recorded.
	KubectlDebugOperationCompleted KubectlDebugOperationState = "Completed"
	// KubectlDebugOperationFailed means the target mutation was confirmed not
	// to have been applied.
	KubectlDebugOperationFailed KubectlDebugOperationState = "Failed"
	// KubectlDebugOperationUnknown means the target outcome cannot be resolved
	// safely and requires operator investigation; no compensating mutation is
	// attempted.
	KubectlDebugOperationUnknown KubectlDebugOperationState = "Unknown"
)

// KubectlDebugOperation is durable intent and outcome evidence for a
// target-cluster kubectl-debug operation. The target Pod UID and complete
// ephemeral-container request are part of the identity used during recovery;
// a same-named but different Pod/container is never treated as a match.
type KubectlDebugOperation struct {
	// id is a unique operation identifier.
	// +required
	// +kubebuilder:validation:MinLength=1
	ID string `json:"id"`

	// kind identifies the operation implementation.
	// +required
	// +kubebuilder:validation:MinLength=1
	Kind string `json:"kind"`

	// state is the durable outbox state.
	// +required
	State KubectlDebugOperationState `json:"state"`

	// targetPod identifies the target Pod and immutable UID.
	// +required
	TargetPod KubectlDebugOperationTargetPod `json:"targetPod"`

	// ephemeralContainer contains the exact request fields used to identify
	// the target mutation.
	// +required
	EphemeralContainer KubectlDebugEphemeralContainerIntent `json:"ephemeralContainer"`

	// requestedBy identifies the authenticated operation actor.
	// +required
	RequestedBy string `json:"requestedBy"`

	// requestedByEmail is the canonical email identity when one was provided.
	// +optional
	RequestedByEmail string `json:"requestedByEmail,omitempty"`

	// identityProviderName identifies the provider that authenticated the actor.
	// +optional
	IdentityProviderName string `json:"identityProviderName,omitempty"`

	// identityProviderIssuer identifies the issuer that authenticated the actor.
	// +optional
	IdentityProviderIssuer string `json:"identityProviderIssuer,omitempty"`

	// preparedAt records when intent was persisted.
	// +required
	PreparedAt metav1.Time `json:"preparedAt"`

	// completedAt records when the target outcome was persisted.
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// message describes a failed or unknown outcome.
	// +optional
	Message string `json:"message,omitempty"`
}

// KubectlDebugEphemeralContainerIntent is the compact, stable representation
// of an ephemeral-container request kept in the operation outbox. The security
// context is represented by a canonical digest to avoid embedding the complete
// Kubernetes API type in the CRD schema while still requiring an exact match
// during recovery.
type KubectlDebugEphemeralContainerIntent struct {
	// name is the ephemeral container name.
	// +required
	Name string `json:"name"`

	// image is the requested image.
	// +required
	Image string `json:"image"`

	// command is the requested command.
	// +optional
	Command []string `json:"command,omitempty"`

	// containerDigest identifies the exact canonical ephemeral-container request.
	// +required
	ContainerDigest string `json:"containerDigest"`

	// securityContextDigest identifies the complete requested security context.
	// +required
	SecurityContextDigest string `json:"securityContextDigest"`

	// tty and stdin are the manager-owned terminal settings.
	// +required
	TTY bool `json:"tty"`

	// stdin is the manager-owned standard-input setting.
	// +required
	Stdin bool `json:"stdin"`
}

// KubectlDebugOperationTargetPod identifies a target Pod for durable
// operation recovery.
type KubectlDebugOperationTargetPod struct {
	// namespace is the Pod namespace.
	// +required
	Namespace string `json:"namespace"`

	// name is the Pod name.
	// +required
	Name string `json:"name"`

	// uid is the immutable Pod UID observed before the mutation.
	// +required
	UID types.UID `json:"uid"`
}

// EphemeralContainerRef tracks an injected ephemeral container.
type EphemeralContainerRef struct {
	// podName is the name of the pod.
	// +required
	PodName string `json:"podName"`

	// namespace is the pod's namespace.
	// +required
	Namespace string `json:"namespace"`

	// podUID is the immutable identity of the pod receiving the container.
	// +optional
	PodUID string `json:"podUID,omitempty"`

	// containerName is the name of the ephemeral container.
	// +required
	ContainerName string `json:"containerName"`

	// image is the container image.
	// +required
	Image string `json:"image"`

	// injectedAt is when the container was injected.
	// +required
	InjectedAt metav1.Time `json:"injectedAt"`

	// injectedBy is who injected the container.
	// +required
	InjectedBy string `json:"injectedBy"`
}

// CopiedPodRef tracks a debug copy of a pod.
type CopiedPodRef struct {
	// uid is the immutable UID of the copied pod observed after creation.
	// Cleanup must match this UID before deleting a name-reused replacement.
	// +optional
	UID string `json:"uid,omitempty"`

	// originalPod is the name of the original pod.
	// +required
	OriginalPod string `json:"originalPod"`

	// originalNamespace is the original pod's namespace.
	// +required
	OriginalNamespace string `json:"originalNamespace"`

	// copyName is the name of the copied pod.
	// +required
	CopyName string `json:"copyName"`

	// copyNamespace is the copied pod's namespace.
	// +required
	CopyNamespace string `json:"copyNamespace"`

	// copyUID is the immutable identity of the copied pod.
	// +optional
	CopyUID string `json:"copyUID,omitempty"`

	// createdAt is when the copy was created.
	// +required
	CreatedAt metav1.Time `json:"createdAt"`

	// expiresAt is when the copy will be auto-deleted.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// +kubebuilder:resource:scope=Namespaced,shortName=ds
// +kubebuilder:object:root=true
// +kubebuilder:printcolumn:name="State",type=string,JSONPath=".status.state",description="Session state"
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=".spec.cluster",description="Target cluster"
// +kubebuilder:printcolumn:name="Template",type=string,JSONPath=".spec.templateRef",description="Debug template"
// +kubebuilder:printcolumn:name="Target NS",type=string,JSONPath=".spec.targetNamespace",description="Target namespace"
// +kubebuilder:printcolumn:name="Requested By",type=string,JSONPath=".spec.requestedBy",description="Session owner"
// +kubebuilder:printcolumn:name="Expires At",type=string,JSONPath=".status.expiresAt",description="Expiration time"
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=".metadata.creationTimestamp"
// +kubebuilder:subresource:status
// +kubebuilder:selectablefield:JSONPath=`.spec.cluster`
// +kubebuilder:selectablefield:JSONPath=`.spec.requestedBy`
// +kubebuilder:selectablefield:JSONPath=`.spec.templateRef`
// +kubebuilder:selectablefield:JSONPath=`.status.state`

// DebugSession represents an active or past debug session.
// Debug sessions provide temporary, controlled access to debug pods.
type DebugSession struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec   DebugSessionSpec   `json:"spec"`
	Status DebugSessionStatus `json:"status,omitempty"`
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-debugsession,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=debugsessions;debugsessions/status,verbs=create;update,versions=v1alpha1,name=debugsession.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// SetCondition updates or adds a condition in the DebugSession status
func (ds *DebugSession) SetCondition(condition metav1.Condition) {
	apimeta.SetStatusCondition(&ds.Status.Conditions, condition)
}

// GetCondition retrieves a condition by type from the DebugSession status
func (ds *DebugSession) GetCondition(condType string) *metav1.Condition {
	return apimeta.FindStatusCondition(ds.Status.Conditions, condType)
}

// ValidateCreate implements webhook.CustomValidator so a webhook will be registered for the type
func (ds *DebugSession) ValidateCreate(ctx context.Context, obj *DebugSession) (admission.Warnings, error) {
	// Use shared validation function for consistent validation between webhooks and reconcilers
	result := ValidateDebugSession(obj)
	result.Errors = append(result.Errors, validateSessionCreator(ctx)...)
	if obj.Status.State == DebugSessionStateActive &&
		(obj.Status.ExpiresAt == nil || obj.Status.ExpiresAt.IsZero() || !time.Now().Before(obj.Status.ExpiresAt.Time)) {
		result.Errors = append(result.Errors, field.Invalid(field.NewPath("status").Child("expiresAt"),
			obj.Status.ExpiresAt, "an active debug session must have a future expiry"))
	}
	if result.IsValid() {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSession"}, obj.Name, result.Errors)
}

func validateDebugSessionMonotonicStatusFields(oldObj, newObj *DebugSession) field.ErrorList {
	var errs field.ErrorList
	now := time.Now().UTC()
	statusPath := field.NewPath("status")

	checkTime := func(oldT, newT *metav1.Time, path *field.Path) {
		if oldT != nil && !oldT.IsZero() {
			if newT == nil || newT.IsZero() {
				errs = append(errs, field.Invalid(path, nil, "timestamp must not be cleared once set"))
			} else if newT.Time.Before(oldT.Time) {
				errs = append(errs, field.Invalid(path, newT.Time, "timestamp must not move backwards"))
			}
		}
	}

	checkTime(oldObj.Status.StartsAt, newObj.Status.StartsAt, statusPath.Child("startsAt"))
	checkTime(oldObj.Status.LastActivity, newObj.Status.LastActivity, statusPath.Child("lastActivity"))
	checkTime(oldObj.Status.RetainedUntil, newObj.Status.RetainedUntil, statusPath.Child("retainedUntil"))
	if newObj.Status.LastActivity != nil && newObj.Status.LastActivity.Time.After(now.Add(5*time.Minute)) {
		errs = append(errs, field.Invalid(statusPath.Child("lastActivity"), newObj.Status.LastActivity, "timestamp must not be more than five minutes in the future"))
	}
	if newObj.Status.ActivityCount < oldObj.Status.ActivityCount {
		errs = append(errs, field.Invalid(statusPath.Child("activityCount"), newObj.Status.ActivityCount, "activityCount must not decrease"))
	}
	if deadline, configured := DebugSessionIdleDeadline(oldObj); configured && oldObj.Status.State == DebugSessionStateActive && !now.Before(deadline) && !isTerminalDebugSessionState(newObj.Status.State) && !AllowsExpiredActiveEphemeralOperationOutcome(oldObj.Status, newObj.Status, now) {
		errs = append(errs, field.Invalid(statusPath.Child("state"), newObj.Status.State, "an idle-expired debug session must become terminal"))
	}

	oldExpiry := oldObj.Status.ExpiresAt
	newExpiry := newObj.Status.ExpiresAt
	if oldObj.Status.State == DebugSessionStateActive && (oldExpiry == nil || oldExpiry.IsZero()) {
		if !isTerminalDebugSessionState(newObj.Status.State) {
			errs = append(errs, field.Invalid(statusPath.Child("state"), newObj.Status.State,
				"an active debug session with a missing expiry must become terminal"))
		}
		if newExpiry != nil && !newExpiry.IsZero() {
			errs = append(errs, field.Invalid(statusPath.Child("expiresAt"), newExpiry.Time,
				"a missing active expiry cannot be added later"))
		}
	}
	if oldExpiry != nil && !oldExpiry.IsZero() {
		if newExpiry == nil || newExpiry.IsZero() {
			errs = append(errs, field.Invalid(statusPath.Child("expiresAt"), nil, "timestamp must not be cleared once set"))
		} else if newExpiry.Time.Before(oldExpiry.Time) {
			errs = append(errs, field.Invalid(statusPath.Child("expiresAt"), newExpiry.Time, "timestamp must not move backwards"))
		} else if newExpiry.Time.After(oldExpiry.Time) &&
			(oldObj.Status.State != DebugSessionStateActive || newObj.Status.State != DebugSessionStateActive ||
				!now.Before(oldExpiry.Time) || newObj.Status.RenewalCount != oldObj.Status.RenewalCount+1) {
			errs = append(errs, field.Invalid(statusPath.Child("expiresAt"), newExpiry.Time,
				"an expiry may only be extended by one renewal while the session is active and unexpired"))
		}
	}
	if newObj.Status.RenewalCount < oldObj.Status.RenewalCount {
		errs = append(errs, field.Invalid(statusPath.Child("renewalCount"), newObj.Status.RenewalCount,
			"renewalCount must not decrease"))
	}
	if isTerminalDebugSessionState(oldObj.Status.State) && newObj.Status.State != oldObj.Status.State {
		errs = append(errs, field.Invalid(statusPath.Child("state"), newObj.Status.State,
			"a terminal debug session state cannot change"))
	}
	if newObj.Status.State == DebugSessionStateActive &&
		(newExpiry == nil || newExpiry.IsZero() || !now.Before(newExpiry.Time)) {
		if !AllowsExpiredActiveEphemeralOperationOutcome(oldObj.Status, newObj.Status, now) {
			errs = append(errs, field.Invalid(statusPath.Child("expiresAt"), newExpiry,
				"an active debug session must have a future expiry"))
		}
	}

	if oldObj.Status.Approval != nil {
		if newObj.Status.Approval == nil {
			if (oldObj.Status.Approval.ApprovedAt != nil && !oldObj.Status.Approval.ApprovedAt.IsZero()) ||
				(oldObj.Status.Approval.RejectedAt != nil && !oldObj.Status.Approval.RejectedAt.IsZero()) {
				errs = append(errs, field.Invalid(statusPath.Child("approval"), nil, "approval must not be cleared once set"))
			}
		} else {
			checkTime(oldObj.Status.Approval.ApprovedAt, newObj.Status.Approval.ApprovedAt, statusPath.Child("approval").Child("approvedAt"))
			checkTime(oldObj.Status.Approval.RejectedAt, newObj.Status.Approval.RejectedAt, statusPath.Child("approval").Child("rejectedAt"))
		}
	}

	return errs
}

// AllowsExpiredActiveEphemeralOperationOutcome permits the controller to
// record a prepared operation outcome after an Active session's hard or idle expiry has
// elapsed. It is deliberately limited to operation evidence: the session
// remains Active for the normal expiry reconciler to perform its lifecycle
// effects, and every other status field must remain unchanged.
func AllowsExpiredActiveEphemeralOperationOutcome(oldStatus, newStatus DebugSessionStatus, now time.Time) bool {
	if oldStatus.State != DebugSessionStateActive || newStatus.State != DebugSessionStateActive ||
		oldStatus.ExpiresAt == nil || oldStatus.ExpiresAt.IsZero() ||
		newStatus.ExpiresAt == nil || newStatus.ExpiresAt.IsZero() ||
		!oldStatus.ExpiresAt.Time.Equal(newStatus.ExpiresAt.Time) ||
		oldStatus.KubectlDebugStatus == nil || newStatus.KubectlDebugStatus == nil {
		return false
	}
	idleDeadline, idleConfigured := DebugSessionIdleDeadline(&DebugSession{Status: oldStatus})
	if now.Before(oldStatus.ExpiresAt.Time) && (!idleConfigured || now.Before(idleDeadline)) {
		return false
	}
	oldOther := oldStatus
	newOther := newStatus
	oldKubectl := *oldStatus.KubectlDebugStatus
	newKubectl := *newStatus.KubectlDebugStatus
	oldKubectl.Operations = nil
	newKubectl.Operations = nil
	oldOther.KubectlDebugStatus = &oldKubectl
	newOther.KubectlDebugStatus = &newKubectl
	if !apiequality.Semantic.DeepEqual(oldOther, newOther) {
		return false
	}
	if len(validateKubectlDebugOperations(oldStatus.KubectlDebugStatus.Operations, newStatus.KubectlDebugStatus.Operations)) != 0 {
		return false
	}

	oldByID := make(map[string]KubectlDebugOperation, len(oldStatus.KubectlDebugStatus.Operations))
	for _, operation := range oldStatus.KubectlDebugStatus.Operations {
		oldByID[operation.ID] = operation
	}
	changed := false
	for _, operation := range newStatus.KubectlDebugStatus.Operations {
		oldOperation, exists := oldByID[operation.ID]
		if !exists {
			return false
		}
		delete(oldByID, operation.ID)
		if oldOperation.State == KubectlDebugOperationPrepared {
			if !kubectlDebugOperationIntentEqual(oldOperation, operation) {
				return false
			}
			if isTerminalKubectlDebugOperationState(operation.State) {
				if operation.CompletedAt == nil || operation.CompletedAt.IsZero() {
					return false
				}
				changed = true
			} else if operation.State == KubectlDebugOperationPrepared {
				if !apiequality.Semantic.DeepEqual(oldOperation, operation) {
					return false
				}
			} else {
				return false
			}
			continue
		}
		if !apiequality.Semantic.DeepEqual(oldOperation, operation) {
			return false
		}
	}
	for _, operation := range oldByID {
		if operation.State == KubectlDebugOperationPrepared {
			return false
		}
	}
	return changed
}

// MaxKubectlDebugOperationHistory is the maximum retained terminal operation history.
const MaxKubectlDebugOperationHistory = 32

func isTerminalKubectlDebugOperationState(state KubectlDebugOperationState) bool {
	return state == KubectlDebugOperationCompleted || state == KubectlDebugOperationFailed || state == KubectlDebugOperationUnknown
}

func kubectlDebugOperationIntentEqual(oldOperation, newOperation KubectlDebugOperation) bool {
	oldOperation.State = ""
	oldOperation.CompletedAt = nil
	oldOperation.Message = ""
	newOperation.State = ""
	newOperation.CompletedAt = nil
	newOperation.Message = ""
	return apiequality.Semantic.DeepEqual(oldOperation, newOperation)
}

func validatePreparedKubectlDebugOperation(operation KubectlDebugOperation, path *field.Path) field.ErrorList {
	errs := field.ErrorList{}
	if operation.Kind != "ephemeral-container" {
		errs = append(errs, field.Invalid(path.Child("kind"), operation.Kind, "unsupported prepared operation kind"))
	}
	if operation.TargetPod.Namespace == "" {
		errs = append(errs, field.Required(path.Child("targetPod").Child("namespace"), "target Pod namespace is required"))
	} else if validationErrors := validation.IsDNS1123Label(operation.TargetPod.Namespace); len(validationErrors) > 0 {
		errs = append(errs, field.Invalid(path.Child("targetPod").Child("namespace"), operation.TargetPod.Namespace, "invalid target Pod namespace"))
	}
	if operation.TargetPod.Name == "" {
		errs = append(errs, field.Required(path.Child("targetPod").Child("name"), "target Pod name is required"))
	} else if validationErrors := validation.IsDNS1123Subdomain(operation.TargetPod.Name); len(validationErrors) > 0 {
		errs = append(errs, field.Invalid(path.Child("targetPod").Child("name"), operation.TargetPod.Name, "invalid target Pod name"))
	}
	if operation.TargetPod.UID == "" {
		errs = append(errs, field.Required(path.Child("targetPod").Child("uid"), "target Pod UID is required"))
	}
	intentPath := path.Child("ephemeralContainer")
	if operation.EphemeralContainer.Name == "" {
		errs = append(errs, field.Required(intentPath.Child("name"), "ephemeral container name is required"))
	} else if validationErrors := validation.IsDNS1123Label(operation.EphemeralContainer.Name); len(validationErrors) > 0 {
		errs = append(errs, field.Invalid(intentPath.Child("name"), operation.EphemeralContainer.Name, "invalid ephemeral container name"))
	}
	if operation.EphemeralContainer.Image == "" {
		errs = append(errs, field.Required(intentPath.Child("image"), "ephemeral container image is required"))
	}
	if operation.EphemeralContainer.ContainerDigest == "" {
		errs = append(errs, field.Required(intentPath.Child("containerDigest"), "container digest is required"))
	}
	if operation.EphemeralContainer.SecurityContextDigest == "" {
		errs = append(errs, field.Required(intentPath.Child("securityContextDigest"), "security context digest is required"))
	}
	if operation.RequestedBy == "" {
		errs = append(errs, field.Required(path.Child("requestedBy"), "requesting actor is required"))
	}
	if operation.PreparedAt.IsZero() {
		errs = append(errs, field.Required(path.Child("preparedAt"), "prepared timestamp is required"))
	}
	if operation.CompletedAt != nil {
		errs = append(errs, field.Invalid(path.Child("completedAt"), operation.CompletedAt, "Prepared operations must not have terminal metadata"))
	}
	if operation.Message != "" {
		errs = append(errs, field.Invalid(path.Child("message"), operation.Message, "Prepared operations must not have terminal metadata"))
	}
	return errs
}

func validateKubectlDebugOperations(oldOperations, newOperations []KubectlDebugOperation) field.ErrorList {
	operationsPath := field.NewPath("status").Child("kubectlDebugStatus").Child("operations")
	errs := field.ErrorList{}
	oldByID := make(map[string]KubectlDebugOperation, len(oldOperations))
	oldTerminalIDs := make([]string, 0, len(oldOperations))
	for _, operation := range oldOperations {
		oldByID[operation.ID] = operation
		if isTerminalKubectlDebugOperationState(operation.State) {
			oldTerminalIDs = append(oldTerminalIDs, operation.ID)
		}
	}
	newByID := make(map[string]KubectlDebugOperation, len(newOperations))
	newFinalized := 0
	for index, operation := range newOperations {
		path := operationsPath.Index(index)
		if operation.ID == "" {
			errs = append(errs, field.Invalid(path.Child("id"), operation.ID, "operation ID must not be empty"))
			continue
		}
		if _, exists := newByID[operation.ID]; exists {
			errs = append(errs, field.Invalid(path.Child("id"), operation.ID, "operation IDs must be unique"))
			continue
		}
		newByID[operation.ID] = operation
		oldOperation, exists := oldByID[operation.ID]
		if !exists {
			if operation.State != KubectlDebugOperationPrepared {
				errs = append(errs, field.Invalid(path.Child("state"), operation.State, "new operations must start in Prepared state"))
			} else {
				errs = append(errs, validatePreparedKubectlDebugOperation(operation, path)...)
			}
			continue
		}
		if oldOperation.State == KubectlDebugOperationPrepared {
			if !kubectlDebugOperationIntentEqual(oldOperation, operation) {
				errs = append(errs, field.Invalid(path, operation, "prepared operation intent is immutable"))
			}
			switch {
			case operation.State == KubectlDebugOperationPrepared:
			case isTerminalKubectlDebugOperationState(operation.State) && operation.CompletedAt != nil && !operation.CompletedAt.IsZero():
				newFinalized++
			default:
				errs = append(errs, field.Invalid(path.Child("state"), operation.State, "prepared operations may only remain Prepared or transition to a terminal state with completedAt"))
			}
			continue
		}
		if !isTerminalKubectlDebugOperationState(oldOperation.State) || !reflect.DeepEqual(oldOperation, operation) {
			errs = append(errs, field.Invalid(path, operation, "retained terminal operation evidence is immutable"))
		}
	}
	for _, operation := range oldOperations {
		if operation.State == KubectlDebugOperationPrepared {
			if _, exists := newByID[operation.ID]; !exists {
				errs = append(errs, field.Invalid(operationsPath, newOperations, "prepared operation must not be removed"))
			}
		}
	}
	removedTerminalIDs := make([]string, 0)
	for _, id := range oldTerminalIDs {
		if _, exists := newByID[id]; !exists {
			removedTerminalIDs = append(removedTerminalIDs, id)
		}
	}
	if reflect.DeepEqual(oldOperations, newOperations) {
		return errs
	}
	excess := len(oldTerminalIDs) + newFinalized - MaxKubectlDebugOperationHistory
	if excess < 0 {
		excess = 0
	}
	if len(removedTerminalIDs) != excess {
		errs = append(errs, field.Invalid(operationsPath, newOperations, "terminal operation history may only compact the oldest excess records"))
	} else {
		for index, id := range removedTerminalIDs {
			if index >= len(oldTerminalIDs) || oldTerminalIDs[index] != id {
				errs = append(errs, field.Invalid(operationsPath, newOperations, "terminal operation history must retain newer records when compacting"))
				break
			}
		}
		retainedTerminalIndex := 0
		seenFinalized := false
		for _, operation := range newOperations {
			if !isTerminalKubectlDebugOperationState(operation.State) {
				continue
			}
			oldOperation, wasOld := oldByID[operation.ID]
			if wasOld && isTerminalKubectlDebugOperationState(oldOperation.State) {
				if seenFinalized || retainedTerminalIndex >= len(oldTerminalIDs)-len(removedTerminalIDs) ||
					oldTerminalIDs[len(removedTerminalIDs)+retainedTerminalIndex] != operation.ID {
					errs = append(errs, field.Invalid(operationsPath, newOperations, "retained terminal operation order must not change"))
					break
				}
				retainedTerminalIndex++
				continue
			}
			if wasOld && oldOperation.State == KubectlDebugOperationPrepared {
				seenFinalized = true
			}
		}
	}
	return errs
}

func isTerminalDebugSessionState(state DebugSessionState) bool {
	return state == DebugSessionStateRejected || state == DebugSessionStateExpired || state == DebugSessionStateTerminated || state == DebugSessionStateFailed
}

// ValidateDebugSessionUpdate returns the update invariants of a DebugSession:
// the spec and admission policy are immutable, status counters and timestamps
// only move forward, and resolved snapshots cannot change once persisted.
func ValidateDebugSessionUpdate(oldObj, newObj *DebugSession) field.ErrorList {
	var allErrs field.ErrorList

	if !reflect.DeepEqual(newObj.Spec, oldObj.Spec) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec"), newObj.Spec, "spec is immutable"))
	}

	if oldObj.Annotations[DebugSessionAdmissionPolicyAnnotation] != newObj.Annotations[DebugSessionAdmissionPolicyAnnotation] {
		allErrs = append(allErrs, field.Forbidden(field.NewPath("metadata").Child("annotations").Key(DebugSessionAdmissionPolicyAnnotation), "admission policy version is immutable"))
	}

	result := ValidateDebugSession(newObj)
	if !result.IsValid() {
		allErrs = append(allErrs, result.Errors...)
	}

	allErrs = append(allErrs, validateDebugSessionMonotonicStatusFields(oldObj, newObj)...)
	if oldObj.Status.KubectlDebugStatus != nil || newObj.Status.KubectlDebugStatus != nil {
		var oldOperations, newOperations []KubectlDebugOperation
		if oldObj.Status.KubectlDebugStatus != nil {
			oldOperations = oldObj.Status.KubectlDebugStatus.Operations
		}
		if newObj.Status.KubectlDebugStatus != nil {
			newOperations = newObj.Status.KubectlDebugStatus.Operations
		}
		allErrs = append(allErrs, validateKubectlDebugOperations(oldOperations, newOperations)...)
	}
	if HasAnyResolvedSnapshot(oldObj.Status) && !reflect.DeepEqual(oldObj.Status.ResolvedTemplate, newObj.Status.ResolvedTemplate) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedTemplate"), newObj.Status.ResolvedTemplate,
			"resolvedTemplate is immutable once persisted"))
	}
	if HasAnyResolvedSnapshot(oldObj.Status) && !reflect.DeepEqual(oldObj.Status.ResolvedTemplateLabels, newObj.Status.ResolvedTemplateLabels) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedTemplateLabels"), newObj.Status.ResolvedTemplateLabels,
			"resolvedTemplate labels are immutable once persisted"))
	}
	if HasAnyResolvedSnapshot(oldObj.Status) &&
		oldObj.Status.ResolvedTemplateIdentityCaptured != newObj.Status.ResolvedTemplateIdentityCaptured {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedTemplateIdentityCaptured"),
			newObj.Status.ResolvedTemplateIdentityCaptured, "resolved template identity capture is immutable once the resolved template is persisted"))
	}
	if (oldObj.Status.AuthenticatedUserGroupsCaptured || oldObj.Status.AuthenticatedUserGroups != nil) &&
		!reflect.DeepEqual(oldObj.Status.AuthenticatedUserGroups, newObj.Status.AuthenticatedUserGroups) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("authenticatedUserGroups"), newObj.Status.AuthenticatedUserGroups,
			"authenticated user group provenance is immutable once captured"))
	}
	if (oldObj.Status.AuthenticatedUserGroupsCaptured || oldObj.Status.AuthenticatedUserGroups != nil) && !newObj.Status.AuthenticatedUserGroupsCaptured {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("authenticatedUserGroupsCaptured"),
			newObj.Status.AuthenticatedUserGroupsCaptured, "authenticated user group provenance capture cannot be cleared"))
	}
	if oldObj.Status.AuthenticatedUserGroups != nil && !oldObj.Status.AuthenticatedUserGroupsCaptured && newObj.Status.AuthenticatedUserGroupsCaptured {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("authenticatedUserGroupsCaptured"),
			newObj.Status.AuthenticatedUserGroupsCaptured, "authenticated user group provenance cannot be promoted after an uncaptured list was persisted"))
	}
	if HasAnyResolvedSnapshot(oldObj.Status) && !reflect.DeepEqual(oldObj.Status.ResolvedTemplateVariablePolicy, newObj.Status.ResolvedTemplateVariablePolicy) && !CanInitializeLegacyVariablePolicy(oldObj.Status, newObj.Status.ResolvedTemplateVariablePolicy) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedTemplateVariablePolicy"), newObj.Status.ResolvedTemplateVariablePolicy,
			"resolvedTemplateVariablePolicy is immutable once the resolved template is persisted"))
	}
	if HasAnyResolvedSnapshot(oldObj.Status) &&
		!reflect.DeepEqual(oldObj.Status.ResolvedBindingSpec, newObj.Status.ResolvedBindingSpec) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedBindingSpec"), newObj.Status.ResolvedBindingSpec,
			"resolvedBindingSpec is immutable once persisted"))
	}
	if HasAnyResolvedSnapshot(oldObj.Status) &&
		!reflect.DeepEqual(oldObj.Status.ResolvedPodTemplate, newObj.Status.ResolvedPodTemplate) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedPodTemplate"), newObj.Status.ResolvedPodTemplate,
			"resolvedPodTemplate is immutable once the resolved template is persisted"))
	}
	if (HasAnyResolvedSnapshot(oldObj.Status) &&
		oldObj.Status.ResolvedBindingSnapshotCaptured != newObj.Status.ResolvedBindingSnapshotCaptured) ||
		(oldObj.Status.ResolvedBindingSnapshotCaptured && !newObj.Status.ResolvedBindingSnapshotCaptured) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedBindingSnapshotCaptured"),
			newObj.Status.ResolvedBindingSnapshotCaptured, "resolved binding snapshot capture marker is immutable once the resolved template is persisted"))
	}
	if HasAnyResolvedSnapshot(oldObj.Status) &&
		!reflect.DeepEqual(oldObj.Status.ResolvedBinding, newObj.Status.ResolvedBinding) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("status").Child("resolvedBinding"), newObj.Status.ResolvedBinding,
			"resolvedBinding is immutable once the resolved template is persisted"))
	}
	return allErrs
}

// ValidateUpdate implements webhook.CustomValidator so a webhook will be registered for the type
func (ds *DebugSession) ValidateUpdate(ctx context.Context, oldObj, newObj *DebugSession) (admission.Warnings, error) {
	allErrs := ValidateDebugSessionUpdate(oldObj, newObj)
	if len(allErrs) == 0 {
		return nil, nil
	}
	return nil, apierrors.NewInvalid(schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSession"}, newObj.Name, allErrs)
}
func (ds *DebugSession) ValidateDelete(ctx context.Context, obj *DebugSession) (admission.Warnings, error) {
	return nil, nil
}

// SetupWebhookWithManager registers webhooks for DebugSession
func (ds *DebugSession) SetupWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	return ctrl.NewWebhookManagedBy(mgr, &DebugSession{}).
		WithValidator(ds).
		Complete()
}

func validateDebugSessionSpec(session *DebugSession) field.ErrorList {
	if session == nil {
		return nil
	}

	specPath := field.NewPath("spec")
	var allErrs field.ErrorList

	// Validate required fields
	if session.Spec.Cluster == "" {
		allErrs = append(allErrs, field.Required(specPath.Child("cluster"), "cluster is required"))
	}
	if session.Spec.TemplateRef == "" {
		allErrs = append(allErrs, field.Required(specPath.Child("templateRef"), "templateRef is required"))
	}
	if session.Spec.RequestedBy == "" {
		allErrs = append(allErrs, field.Required(specPath.Child("requestedBy"), "requestedBy is required"))
	}

	// Validate duration format if specified
	if session.Spec.RequestedDuration != "" {
		allErrs = append(allErrs, validatePositiveDurationFormat(session.Spec.RequestedDuration, specPath.Child("requestedDuration"))...)
	}

	// Validate extraDeployValues keys are valid Go identifiers
	if len(session.Spec.ExtraDeployValues) > 0 {
		valuesPath := specPath.Child("extraDeployValues")
		for key := range session.Spec.ExtraDeployValues {
			if !isValidGoIdentifier(key) {
				allErrs = append(allErrs, field.Invalid(valuesPath.Key(key), key,
					"must be a valid Go identifier (letters, digits, underscores, starting with letter)"))
			}
		}
	}

	return allErrs
}

// +kubebuilder:object:root=true

// DebugSessionList contains a list of DebugSession.
type DebugSessionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []DebugSession `json:"items"`
}

func init() {
	SchemeBuilder.Register(&DebugSession{}, &DebugSessionList{})
}

// AllowsExpiredActiveEphemeralOperationFailure retains the failure-only compatibility contract.
func AllowsExpiredActiveEphemeralOperationFailure(oldStatus, newStatus DebugSessionStatus, now time.Time) bool {
	if !AllowsExpiredActiveEphemeralOperationOutcome(oldStatus, newStatus, now) {
		return false
	}
	for _, oldOperation := range oldStatus.KubectlDebugStatus.Operations {
		if oldOperation.State != KubectlDebugOperationPrepared {
			continue
		}
		for _, operation := range newStatus.KubectlDebugStatus.Operations {
			if operation.ID == oldOperation.ID && operation.State != KubectlDebugOperationPrepared && operation.State != KubectlDebugOperationFailed {
				return false
			}
		}
	}
	return true
}
