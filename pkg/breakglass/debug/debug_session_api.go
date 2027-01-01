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

package debug

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apiresponses "github.com/telekom/k8s-breakglass/pkg/apiresponses"
	"github.com/telekom/k8s-breakglass/pkg/artifacts/backend"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	breakglass "github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/jsonutil"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/naming"
	"github.com/telekom/k8s-breakglass/pkg/quotas"
	"github.com/telekom/k8s-breakglass/pkg/system"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const debugSessionNamePrefix = "debug"

const (
	debugSessionAdmissionAttempts   = 8
	debugSessionAdmissionRetryDelay = 20 * time.Millisecond
)

// DebugSessionAPIController provides REST API endpoints for debug sessions
type DebugSessionAPIController struct {
	userIdentifierClaim breakglassv1alpha1.UserIdentifierClaimType
	quotaNamespace      string
	quotaEnabled        bool
	log                 *zap.SugaredLogger
	client              ctrlclient.Client
	apiReader           ctrlclient.Reader // Uncached reader for consistent reads
	ccProvider          *cluster.ClientProvider
	connectionLeases    *ConnectionLeaseService
	// clusterClients optionally overrides how target-cluster clients are
	// obtained. When nil, ccProvider is used. Tests set this to evaluate
	// namespace selectorTerms without a live spoke cluster.
	clusterClients          ClientProviderInterface
	middleware              gin.HandlerFunc
	mailService             breakglass.MailEnqueuer
	groupMemberResolver     breakglass.GroupMemberResolver
	auditService            breakglass.AuditEmitter
	disableEmail            bool
	brandingName            string
	baseURL                 string
	recordingStreams        atomic.Int32
	recordingArtifacts      *backend.Service
	recordingMaxBytes       int64
	recordingSegmentBytes   int64
	recordingStrictAuthz    bool
	recordingMaxStreams     int32
	recordingConnections    TerminalRecordingConnectionProvider
	recordingRotationGrace  time.Duration
	recordingInputEndLimit  time.Duration
	terminalTargetResolver  terminalTargetResolver
	terminalExecutorFactory terminalExecutorFactory
}

// WithTerminalRecordingMaxBytes applies the configured storage limit to
// terminal recording reservations.
func (c *DebugSessionAPIController) WithTerminalRecordingMaxBytes(maxBytes int64) *DebugSessionAPIController {
	c.recordingMaxBytes = maxBytes
	return c
}

// WithTerminalRecordingSegmentBytes opts in to incremental recording flush:
// frames are persisted in segments of about this size while the stream runs.
// Zero (the default) keeps the whole recording in memory until it ends.
func (c *DebugSessionAPIController) WithTerminalRecordingSegmentBytes(segmentBytes int64) *DebugSessionAPIController {
	c.recordingSegmentBytes = segmentBytes
	return c
}

// WithTerminalRecordingStrictAuthorization restores the per-write live
// authority check of recorded terminal I/O: revocation is enforced on the
// next read or write, at the cost of a few live API reads for each of them.
// The default reuses a live check for up to terminalAuthorityMaxAge (1s).
func (c *DebugSessionAPIController) WithTerminalRecordingStrictAuthorization(strict bool) *DebugSessionAPIController {
	c.recordingStrictAuthz = strict
	return c
}

// WithTerminalRecordingMaxStreams sets the concurrent recording streams per
// process. Values below 1 leave the setting unchanged (default 2).
func (c *DebugSessionAPIController) WithTerminalRecordingMaxStreams(n int) *DebugSessionAPIController {
	if n > 0 {
		c.recordingMaxStreams = int32(min(n, math.MaxInt32))
	}
	return c
}

// NewDebugSessionAPIController creates a new debug session API controller
func NewDebugSessionAPIController(log *zap.SugaredLogger, client ctrlclient.Client, ccProvider *cluster.ClientProvider, middleware gin.HandlerFunc) *DebugSessionAPIController {
	connectionLeases := NewConnectionLeaseService(client)
	return &DebugSessionAPIController{
		log:                  log,
		client:               client,
		ccProvider:           ccProvider,
		connectionLeases:     connectionLeases,
		recordingConnections: NewTerminalRecordingConnectionProvider(connectionLeases),
		middleware:           middleware,
	}
}

// WithUserIdentifierClaim sets the global fallback; ClusterConfig overrides it.
func (c *DebugSessionAPIController) WithUserIdentifierClaim(claim breakglassv1alpha1.UserIdentifierClaimType) *DebugSessionAPIController {
	c.userIdentifierClaim = claim
	return c
}

func (c *DebugSessionAPIController) kubernetesUser(ctx *gin.Context, clusterConfig *breakglassv1alpha1.ClusterConfig) (string, error) {
	return breakglass.ResolveKubernetesUser(ctx, clusterConfig, c.userIdentifierClaim, breakglass.NewKeycloakIdentityProvider(c.log))
}

// WithMailService sets the mail service for sending email notifications
func (c *DebugSessionAPIController) WithMailService(mailService breakglass.MailEnqueuer, brandingName, baseURL string) *DebugSessionAPIController {
	c.mailService = mailService
	c.brandingName = brandingName
	c.baseURL = baseURL
	return c
}

// WithGroupMemberResolver enables group exclusions in notification recipients.
func (c *DebugSessionAPIController) WithGroupMemberResolver(resolver breakglass.GroupMemberResolver) *DebugSessionAPIController {
	c.groupMemberResolver = resolver
	return c
}

// WithAuditService sets the audit service for emitting audit events
func (c *DebugSessionAPIController) WithAuditService(auditService breakglass.AuditEmitter) *DebugSessionAPIController {
	c.auditService = auditService
	return c
}

// WithDisableEmail disables email notifications
func (c *DebugSessionAPIController) WithDisableEmail(disable bool) *DebugSessionAPIController {
	c.disableEmail = disable
	return c
}

// WithClusterClients overrides how target-cluster clients are resolved when
// evaluating namespace selectorTerms. When unset, the configured
// cluster.ClientProvider is used.
func (c *DebugSessionAPIController) WithClusterClients(provider ClientProviderInterface) *DebugSessionAPIController {
	c.clusterClients = provider
	return c
}

// WithAPIReader sets an uncached reader for consistent reads after writes.
// If not set, the controller falls back to the cached client for reads.
func (c *DebugSessionAPIController) WithAPIReader(reader ctrlclient.Reader) *DebugSessionAPIController {
	c.apiReader = reader
	if c.connectionLeases != nil {
		c.connectionLeases.WithLiveReader(reader)
	}
	return c
}

// reader returns the appropriate reader - apiReader if set, otherwise the cached client.
func (c *DebugSessionAPIController) reader() ctrlclient.Reader {
	if c.apiReader != nil {
		return c.apiReader
	}
	return c.client
}

// BasePath returns the base path for debug session routes
func (c *DebugSessionAPIController) BasePath() string {
	return "debugSessions"
}

// Handlers returns middleware to apply to all routes
func (c *DebugSessionAPIController) Handlers() []gin.HandlerFunc {
	if c.middleware != nil {
		return []gin.HandlerFunc{c.middleware}
	}
	return nil
}

// Register registers the debug session routes
func (c *DebugSessionAPIController) Register(rg *gin.RouterGroup) error {
	// Session endpoints
	rg.GET("", breakglass.InstrumentedHandler("handleListDebugSessions", c.handleListDebugSessions))
	rg.GET("/:name", breakglass.InstrumentedHandler("handleGetDebugSession", c.handleGetDebugSession))
	rg.POST("", breakglass.InstrumentedHandler("handleCreateDebugSession", c.handleCreateDebugSession))
	rg.POST("/:name/join", breakglass.InstrumentedHandler("handleJoinDebugSession", c.handleJoinDebugSession))
	rg.POST("/:name/leave", breakglass.InstrumentedHandler("handleLeaveDebugSession", c.handleLeaveDebugSession))
	rg.POST("/:name/renew", breakglass.InstrumentedHandler("handleRenewDebugSession", c.handleRenewDebugSession))
	rg.POST("/:name/terminate", breakglass.InstrumentedHandler("handleTerminateDebugSession", c.handleTerminateDebugSession))
	rg.POST("/:name/approve", breakglass.InstrumentedHandler("handleApproveDebugSession", c.handleApproveDebugSession))
	rg.POST("/:name/reject", breakglass.InstrumentedHandler("handleRejectDebugSession", c.handleRejectDebugSession))

	// Kubectl-debug mode endpoints
	rg.GET("/:name/terminal", breakglass.InstrumentedHandler("handleListTerminalRecordings", c.handleListTerminalRecordings))
	rg.POST("/:name/terminal", breakglass.InstrumentedHandler("handleTerminalRecording", c.handleTerminalRecording))
	rg.GET("/:name/terminal/:id", breakglass.InstrumentedHandler("handleReplayTerminalRecording", c.handleReplayTerminalRecording))
	rg.POST("/:name/injectEphemeralContainer", breakglass.InstrumentedHandler("handleInjectEphemeralContainer", c.handleInjectEphemeralContainer))
	rg.POST("/:name/createPodCopy", breakglass.InstrumentedHandler("handleCreatePodCopy", c.handleCreatePodCopy))
	rg.POST("/:name/createNodeDebugPod", breakglass.InstrumentedHandler("handleCreateNodeDebugPod", c.handleCreateNodeDebugPod))

	// Template endpoints
	rg.GET("/templates", breakglass.InstrumentedHandler("handleListTemplates", c.handleListTemplates))
	rg.GET("/templates/:name", breakglass.InstrumentedHandler("handleGetTemplate", c.handleGetTemplate))
	rg.GET("/templates/:name/clusters", breakglass.InstrumentedHandler("handleGetTemplateClusters", c.handleGetTemplateClusters))
	rg.GET("/podTemplates", breakglass.InstrumentedHandler("handleListPodTemplates", c.handleListPodTemplates))
	rg.GET("/podTemplates/:name", breakglass.InstrumentedHandler("handleGetPodTemplate", c.handleGetPodTemplate))
	return nil
}

// getDebugSessionByName finds a debug session by name across all namespaces
// or in the exact namespace provided via query param.
// Uses the uncached apiReader if configured, for consistent reads after writes.
func (c *DebugSessionAPIController) getDebugSessionByName(ctx context.Context, name, namespaceHint string) (*breakglassv1alpha1.DebugSession, error) {
	reader := c.reader()
	if namespaceHint != "" {
		session := &breakglassv1alpha1.DebugSession{}
		if err := reader.Get(ctx, ctrlclient.ObjectKey{Name: name, Namespace: namespaceHint}, session); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, apierrors.NewNotFound(schema.GroupResource{Group: breakglassv1alpha1.GroupVersion.Group, Resource: "debugsessions"}, name)
			}
			return nil, err
		}
		return session, nil
	}

	// Search across all namespaces using label selector
	sessionList := &breakglassv1alpha1.DebugSessionList{}
	if err := reader.List(ctx, sessionList, ctrlclient.MatchingLabels{DebugSessionLabelKey: name}); err != nil {
		return nil, err
	}

	if len(sessionList.Items) == 0 {
		// Fallback: try default namespace
		session := &breakglassv1alpha1.DebugSession{}
		if err := reader.Get(ctx, ctrlclient.ObjectKey{Name: name, Namespace: "default"}, session); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, apierrors.NewNotFound(schema.GroupResource{Group: breakglassv1alpha1.GroupVersion.Group, Resource: "debugsessions"}, name)
			}
			return nil, err
		}
		return session, nil
	}

	return &sessionList.Items[0], nil
}

func isControllerOwnedDebugSessionLabel(key string) bool {
	return key == DebugSessionLabelKey || key == DebugTemplateLabelKey || key == DebugClusterLabelKey
}

// CreateDebugSessionRequest represents the request body for creating a debug session
type CreateDebugSessionRequest struct {
	NodeMaintenance          *breakglassv1alpha1.NodeMaintenanceTarget     `json:"nodeMaintenance,omitempty"`
	AdmissionRecipe          *breakglassv1alpha1.AdmissionRecipeRequest    `json:"admissionRecipe,omitempty"`
	Hotfix                   *breakglassv1alpha1.DebugSessionHotfixRequest `json:"hotfix,omitempty"`
	TrafficMirror            *breakglassv1alpha1.TrafficMirrorRequest      `json:"trafficMirror,omitempty"`
	TemplateRef              string                                        `json:"templateRef" binding:"required"`
	Cluster                  string                                        `json:"cluster" binding:"required"`
	BindingRef               string                                        `json:"bindingRef,omitempty"` // Optional: explicit binding selection as "namespace/name" (when multiple match)
	RequestedDuration        string                                        `json:"requestedDuration,omitempty"`
	NodeSelector             map[string]string                             `json:"nodeSelector,omitempty"`
	Namespace                string                                        `json:"namespace,omitempty"` // Deprecated: alias for targetNamespace
	Reason                   string                                        `json:"reason,omitempty"`
	InvitedParticipants      []string                                      `json:"invitedParticipants,omitempty"`
	TargetNamespace          string                                        `json:"targetNamespace,omitempty"`          // User-selected namespace (if allowed by template)
	SelectedSchedulingOption string                                        `json:"selectedSchedulingOption,omitempty"` // User-selected scheduling option
	ExtraDeployValues        map[string]apiextensionsv1.JSON               `json:"extraDeployValues,omitempty"`        // User-provided values for template variables
}

func normalizeCreateDebugSessionNamespace(req *CreateDebugSessionRequest) error {
	if req.Namespace == "" {
		return nil
	}
	if req.TargetNamespace != "" && req.TargetNamespace != req.Namespace {
		return fmt.Errorf("namespace is deprecated alias for targetNamespace and must match targetNamespace when both are set")
	}
	req.TargetNamespace = req.Namespace
	return nil
}

// RenewDebugSessionRequest represents the request to extend session duration
type RenewDebugSessionRequest struct {
	ExtendBy string `json:"extendBy" binding:"required"` // Duration like "1h", "30m"
}

func validateRenewDebugSessionRequest(req RenewDebugSessionRequest) error {
	if req.ExtendBy == "" {
		return fmt.Errorf("extendBy is required")
	}
	return nil
}

// ApprovalRequest represents the request body for approve/reject actions
type ApprovalRequest struct {
	Reason string `json:"reason,omitempty"`
}

func decodeDebugJSONStrict(r io.Reader, dest interface{}) error {
	return jsonutil.DecodeStrict(r, dest)
}

func validateCreateDebugSessionRequest(req CreateDebugSessionRequest) error {
	if req.TemplateRef == "" {
		return fmt.Errorf("templateRef is required")
	}
	if req.Cluster == "" {
		return fmt.Errorf("cluster is required")
	}
	return nil
}

// InjectEphemeralContainerRequest represents the request to inject an ephemeral container
type InjectEphemeralContainerRequest struct {
	Namespace       string                  `json:"namespace" binding:"required"`
	PodName         string                  `json:"podName" binding:"required"`
	ContainerName   string                  `json:"containerName" binding:"required"`
	Image           string                  `json:"image" binding:"required"`
	Command         []string                `json:"command,omitempty"`
	SecurityContext *corev1.SecurityContext `json:"securityContext,omitempty"`
}

func validateInjectEphemeralContainerRequest(req InjectEphemeralContainerRequest) error {
	switch {
	case req.Namespace == "":
		return fmt.Errorf("namespace is required")
	case req.PodName == "":
		return fmt.Errorf("podName is required")
	case req.ContainerName == "":
		return fmt.Errorf("containerName is required")
	case req.Image == "":
		return fmt.Errorf("image is required")
	default:
		return nil
	}
}

// CreatePodCopyRequest represents the request to create a debug copy of a pod
type CreatePodCopyRequest struct {
	Namespace  string `json:"namespace" binding:"required"`
	PodName    string `json:"podName" binding:"required"`
	DebugImage string `json:"debugImage,omitempty"` // Optional debug container image
}

func validateCreatePodCopyRequest(req CreatePodCopyRequest) error {
	switch {
	case req.Namespace == "":
		return fmt.Errorf("namespace is required")
	case req.PodName == "":
		return fmt.Errorf("podName is required")
	default:
		return nil
	}
}

// CreateNodeDebugPodRequest represents the request to create a node debug pod
type CreateNodeDebugPodRequest struct {
	NodeName string `json:"nodeName" binding:"required"`
}

func validateCreateNodeDebugPodRequest(req CreateNodeDebugPodRequest) error {
	if req.NodeName == "" {
		return fmt.Errorf("nodeName is required")
	}
	return nil
}

// DebugSessionListResponse represents the response for listing debug sessions
type DebugSessionListResponse struct {
	Sessions []DebugSessionSummary `json:"sessions"`
	Total    int                   `json:"total"`
}

// DebugSessionSummary represents a summarized debug session for list responses
type DebugSessionSummary struct {
	Name                   string                                   `json:"name"`
	TemplateRef            string                                   `json:"templateRef"`
	TargetNamespace        string                                   `json:"targetNamespace,omitempty"`
	Cluster                string                                   `json:"cluster"`
	RequestedBy            string                                   `json:"requestedBy"`
	RequestedByDisplayName string                                   `json:"requestedByDisplayName,omitempty"`
	State                  breakglassv1alpha1.DebugSessionState     `json:"state"`
	StatusMessage          string                                   `json:"statusMessage,omitempty"`
	StartsAt               *metav1.Time                             `json:"startsAt,omitempty"`
	ExpiresAt              *metav1.Time                             `json:"expiresAt,omitempty"`
	Participants           int                                      `json:"participants"`
	IsParticipant          bool                                     `json:"isParticipant"`
	AllowedPods            int                                      `json:"allowedPods"`
	AllowedPodOperations   *breakglassv1alpha1.AllowedPodOperations `json:"allowedPodOperations,omitempty"`
	CanApprove             bool                                     `json:"canApprove"`
	CanReject              bool                                     `json:"canReject"`
}

// DebugSessionDetailResponse represents the detailed debug session response
type DebugSessionDetailResponse struct {
	breakglassv1alpha1.DebugSession
	// Warnings contains non-critical issues or notes about defaults that were applied
	Warnings []string `json:"warnings,omitempty"`
	// CanApprove indicates whether the current requester may approve this session.
	CanApprove bool `json:"canApprove"`
	// CanReject indicates whether the current requester may reject this session.
	CanReject bool `json:"canReject"`
}

type debugSessionReadIdentity struct {
	username      string
	email         string
	groups        []string
	provider      string
	issuer        string
	legacyAllowed bool
}

func debugSessionRequestIdentity(ctx *gin.Context) (debugSessionReadIdentity, bool) {
	username, ok := debugSessionUsernameFromContext(ctx)
	if !ok {
		return debugSessionReadIdentity{}, false
	}

	identity := debugSessionReadIdentity{username: username, provider: ctx.GetString("identity_provider_name"), issuer: ctx.GetString("issuer"), legacyAllowed: ctx.GetBool("legacy_identity_allowed")}
	if emailValue, exists := ctx.Get("email"); exists && emailValue != nil {
		if email, ok := emailValue.(string); ok {
			identity.email = email
		}
	}
	if groupsValue, exists := ctx.Get("groups"); exists && groupsValue != nil {
		identity.groups = debugSessionGroupsFromContext(groupsValue)
	}
	return identity, true
}

func debugSessionUsernameFromContext(ctx *gin.Context) (string, bool) {
	usernameValue, exists := ctx.Get("username")
	if !exists || usernameValue == nil {
		return "", false
	}
	username, ok := usernameValue.(string)
	username = strings.TrimSpace(username)
	if !ok || username == "" {
		return "", false
	}
	return username, true
}

func requireDebugSessionUsername(ctx *gin.Context) (string, bool) {
	usernameValue, exists := ctx.Get("username")
	if !exists || usernameValue == nil {
		apiresponses.RespondUnauthorized(ctx)
		return "", false
	}
	username, ok := usernameValue.(string)
	if !ok {
		apiresponses.RespondInternalErrorSimple(ctx, "invalid user context type")
		return "", false
	}
	username = strings.TrimSpace(username)
	if username == "" {
		apiresponses.RespondUnauthorized(ctx)
		return "", false
	}
	return username, true
}

func debugSessionGroupsFromContext(groupsValue interface{}) []string {
	switch groups := groupsValue.(type) {
	case []string:
		return groups
	case []interface{}:
		out := make([]string, 0, len(groups))
		for _, group := range groups {
			if groupStr, ok := group.(string); ok {
				out = append(out, groupStr)
			}
		}
		return out
	default:
		return nil
	}
}

func debugSessionIdentityMatches(identity debugSessionReadIdentity, values ...string) bool {
	username := strings.TrimSpace(identity.username)
	email := strings.TrimSpace(identity.email)
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if username != "" && strings.EqualFold(value, username) {
			return true
		}
		if email != "" && strings.EqualFold(value, email) {
			return true
		}
	}
	return false
}

func parseDebugSessionStateFilters(ctx *gin.Context) ([]breakglassv1alpha1.DebugSessionState, string, bool) {
	rawStates := ctx.QueryArray("state")
	states := make([]breakglassv1alpha1.DebugSessionState, 0, len(rawStates))
	seen := map[breakglassv1alpha1.DebugSessionState]struct{}{}
	for _, value := range rawStates {
		for _, rawState := range strings.Split(value, ",") {
			rawState = strings.TrimSpace(rawState)
			if rawState == "" {
				continue
			}
			state, ok := canonicalDebugSessionState(rawState)
			if !ok {
				return nil, rawState, false
			}
			if _, exists := seen[state]; exists {
				continue
			}
			seen[state] = struct{}{}
			states = append(states, state)
		}
	}
	return states, "", true
}

func canonicalDebugSessionState(value string) (breakglassv1alpha1.DebugSessionState, bool) {
	for state := range validDebugSessionStates {
		if strings.EqualFold(state, value) {
			return breakglassv1alpha1.DebugSessionState(state), true
		}
	}
	return "", false
}

func debugSessionStateMatches(state breakglassv1alpha1.DebugSessionState, filters []breakglassv1alpha1.DebugSessionState) bool {
	if len(filters) == 0 {
		return true
	}
	for _, filter := range filters {
		if state == filter {
			return true
		}
	}
	return false
}

func (c *DebugSessionAPIController) listDebugSessionsWithFields(ctx context.Context, matchingFields ctrlclient.MatchingFields) ([]breakglassv1alpha1.DebugSession, bool, error) {
	sessionList := &breakglassv1alpha1.DebugSessionList{}
	if len(matchingFields) == 0 {
		if err := c.reader().List(ctx, sessionList); err != nil {
			return nil, false, err
		}
		return sessionList.Items, false, nil
	}

	if err := c.client.List(ctx, sessionList, matchingFields); err != nil {
		if breakglass.IsFieldIndexError(err) {
			fallbackList := &breakglassv1alpha1.DebugSessionList{}
			if fallbackErr := c.reader().List(ctx, fallbackList); fallbackErr != nil {
				return nil, false, fmt.Errorf("failed to list debug sessions after field-index fallback: %w", fallbackErr)
			}
			return fallbackList.Items, true, nil
		}
		return nil, false, err
	}
	return sessionList.Items, false, nil
}

func filterDebugSessionsForIndexedFallback(sessions []breakglassv1alpha1.DebugSession, cluster string, states []breakglassv1alpha1.DebugSessionState) []breakglassv1alpha1.DebugSession {
	if cluster == "" && len(states) == 0 {
		return sessions
	}
	filtered := make([]breakglassv1alpha1.DebugSession, 0, len(sessions))
	for _, session := range sessions {
		if cluster != "" && session.Spec.Cluster != cluster {
			continue
		}
		if !debugSessionStateMatches(session.Status.State, states) {
			continue
		}
		filtered = append(filtered, session)
	}
	return filtered
}

func (c *DebugSessionAPIController) listDebugSessionsForFilters(ctx context.Context, cluster string, states []breakglassv1alpha1.DebugSessionState) ([]breakglassv1alpha1.DebugSession, error) {
	baseFields := ctrlclient.MatchingFields{}
	if cluster != "" {
		baseFields["spec.cluster"] = cluster
	}

	if len(states) == 0 {
		sessions, fellBack, err := c.listDebugSessionsWithFields(ctx, baseFields)
		if fellBack {
			return filterDebugSessionsForIndexedFallback(sessions, cluster, nil), err
		}
		return sessions, err
	}

	sessions := make([]breakglassv1alpha1.DebugSession, 0)
	seen := map[string]struct{}{}
	for _, state := range states {
		matchingFields := maps.Clone(baseFields)
		matchingFields["status.state"] = string(state)
		stateSessions, fellBack, err := c.listDebugSessionsWithFields(ctx, matchingFields)
		if err != nil {
			return nil, err
		}
		if fellBack {
			return filterDebugSessionsForIndexedFallback(stateSessions, cluster, states), nil
		}
		for _, session := range stateSessions {
			key := session.Namespace + "/" + session.Name
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			sessions = append(sessions, session)
		}
	}
	return sessions, nil
}

// handleListDebugSessions returns a list of debug sessions
func (c *DebugSessionAPIController) handleListDebugSessions(ctx *gin.Context) {
	reqLog := system.GetReqLogger(ctx, c.log)

	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		apiresponses.RespondUnauthorized(ctx)
		return
	}

	// Get query parameters for filtering
	cluster := ctx.Query("cluster")
	// Accept repeated ?state= params (e.g. ?state=Active&state=Pending) as well as
	// a legacy single comma-separated value (e.g. ?state=Active,Pending).
	// Comparison is case-insensitive so both "Active" and "active" match.
	states, invalidState, ok := parseDebugSessionStateFilters(ctx)
	if !ok {
		apiresponses.RespondBadRequest(ctx, fmt.Sprintf("invalid state value: '%s'", invalidState))
		return
	}
	user := ctx.Query("user")
	mine := ctx.Query("mine") == "true"

	apiCtx, cancel := context.WithTimeout(ctx.Request.Context(), breakglass.APIContextTimeout)
	defer cancel()

	sessions, err := c.listDebugSessionsForFilters(apiCtx, cluster, states)
	if err != nil {
		reqLog.Errorw("Failed to list debug sessions", "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to list debug sessions")
		return
	}

	// Apply filters
	var filtered []breakglassv1alpha1.DebugSession
	readAuthorizer := c.newDebugSessionReadAuthorizer(identity)
	for i := range sessions {
		s := &sessions[i]
		canRead, err := readAuthorizer.canRead(apiCtx, s)
		if err != nil {
			reqLog.Errorw("Failed to evaluate debug session read authorization",
				"session", s.Name,
				"namespace", s.Namespace,
				"error", err)
			apiresponses.RespondInternalErrorSimple(ctx, "failed to evaluate debug session read authorization")
			return
		}
		if !canRead {
			continue
		}
		// Cluster filter
		if cluster != "" && s.Spec.Cluster != cluster {
			continue
		}
		// State filter
		if !debugSessionStateMatches(s.Status.State, states) {
			continue
		}
		// User filter
		if user != "" && !debugSessionIdentityMatches(debugSessionReadIdentity{username: user, email: user}, s.Spec.RequestedBy, s.Spec.RequestedByEmail) {
			continue
		}
		// Mine filter
		if mine && !debugSessionIdentityMatchesProvider(identity, s.Spec.IdentityProviderName, s.Spec.IdentityProviderIssuer, s.Spec.RequestedBy, s.Spec.RequestedByEmail) {
			continue
		}
		filtered = append(filtered, *s)
	}

	// Build response summaries
	summaries := make([]DebugSessionSummary, 0, len(filtered))
	approvalAuthorizer := c.newDebugSessionApprovalAuthorizer()
	for _, s := range filtered {
		canApprove := c.canActOnDebugSessionApproval(apiCtx, &s, identity, approvalAuthorizer)
		// Compute isParticipant and activeParticipants in a single pass
		isParticipant := false
		activeParticipants := 0
		for _, p := range s.Status.Participants {
			if p.LeftAt == nil {
				activeParticipants++
				if !isParticipant && debugSessionIdentityMatchesProvider(identity, p.IdentityProviderName, p.IdentityProviderIssuer, p.User, p.Email) {
					isParticipant = true
				}
			}
		}
		summaries = append(summaries, DebugSessionSummary{
			Name:                   s.Name,
			TemplateRef:            s.Spec.TemplateRef,
			TargetNamespace:        s.Spec.TargetNamespace,
			Cluster:                s.Spec.Cluster,
			RequestedBy:            s.Spec.RequestedBy,
			RequestedByDisplayName: s.Spec.RequestedByDisplayName,
			State:                  s.Status.State,
			StatusMessage:          s.Status.Message,
			StartsAt:               s.Status.StartsAt,
			ExpiresAt:              s.Status.ExpiresAt,
			Participants:           activeParticipants,
			IsParticipant:          isParticipant,
			AllowedPods:            len(s.Status.AllowedPods),
			AllowedPodOperations:   s.Status.AllowedPodOperations,
			CanApprove:             canApprove,
			CanReject:              canApprove,
		})
	}

	ctx.JSON(http.StatusOK, DebugSessionListResponse{
		Sessions: summaries,
		Total:    len(summaries),
	})
}

// handleGetDebugSession returns details for a specific debug session
func (c *DebugSessionAPIController) handleGetDebugSession(ctx *gin.Context) {
	reqLog := system.GetReqLogger(ctx, c.log)
	name := ctx.Param("name")
	namespaceHint := ctx.Query("namespace")

	if name == "" {
		apiresponses.RespondBadRequest(ctx, "session name is required")
		return
	}

	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		apiresponses.RespondUnauthorized(ctx)
		return
	}

	apiCtx, cancel := context.WithTimeout(ctx.Request.Context(), breakglass.APIContextTimeout)
	defer cancel()

	session, err := c.getDebugSessionByName(apiCtx, name, namespaceHint)
	if err != nil {
		if apierrors.IsNotFound(err) {
			apiresponses.RespondNotFoundSimple(ctx, "debug session not found")
			return
		}
		reqLog.Errorw("Failed to get debug session", "name", name, "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to get debug session")
		return
	}

	canRead, err := c.canReadDebugSession(apiCtx, session, identity)
	if err != nil {
		reqLog.Errorw("Failed to evaluate debug session read authorization",
			"name", name,
			"namespace", session.Namespace,
			"error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to evaluate debug session read authorization")
		return
	}
	if !canRead {
		apiresponses.RespondForbidden(ctx, "user is not authorized to read this debug session")
		return
	}

	canApprove := c.canActOnDebugSessionApproval(apiCtx, session, identity, nil)
	ctx.JSON(http.StatusOK, DebugSessionDetailResponse{
		DebugSession: publicDebugSession(session),
		CanApprove:   canApprove,
		CanReject:    canApprove,
	})
}

// handleCreateDebugSession creates a new debug session
func (c *DebugSessionAPIController) handleCreateDebugSession(ctx *gin.Context) {
	reqLog := system.GetReqLogger(ctx, c.log)

	var req CreateDebugSessionRequest
	if err := decodeDebugJSONStrict(ctx.Request.Body, &req); err != nil {
		reqLog.Warnw("Failed to parse CreateDebugSession request", "error", err)
		apiresponses.RespondBadRequest(ctx, "invalid request body: "+err.Error())
		return
	}
	if err := validateCreateDebugSessionRequest(req); err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if err := normalizeCreateDebugSessionNamespace(&req); err != nil {
		reqLog.Warnw("Conflicting debug session namespace fields",
			"namespace", req.Namespace,
			"targetNamespace", req.TargetNamespace,
			"error", err,
		)
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}

	reqLog.Debugw("Received CreateDebugSession request",
		"templateRef", req.TemplateRef,
		"cluster", req.Cluster,
		"bindingRef", req.BindingRef,
		"targetNamespace", req.TargetNamespace,
		"selectedSchedulingOption", req.SelectedSchedulingOption,
		"requestedDuration", req.RequestedDuration,
	)

	// Sanitize reason to prevent injection attacks
	if req.Reason != "" {
		req.Reason = breakglass.SanitizeReasonText(req.Reason)
	}

	currentUserStr, ok := requireDebugSessionUsername(ctx)
	if !ok {
		return
	}

	// Get email from context (set by auth middleware from "email" claim)
	userEmail := ""
	if email, exists := ctx.Get("email"); exists && email != nil {
		if emailStr, ok := email.(string); ok {
			userEmail = emailStr
		}
	}

	// Get display name from context (set by auth middleware from "name" claim)
	displayName := ""
	if dn, exists := ctx.Get("displayName"); exists && dn != nil {
		if dnStr, ok := dn.(string); ok {
			displayName = dnStr
		}
	}

	// Get user groups from context for authorization and auto-approval logic
	var userGroups []string
	if groups, exists := ctx.Get("groups"); exists && groups != nil {
		if g, ok := groups.([]string); ok {
			userGroups = slices.Clone(g)
		}
	}

	// Validate template exists
	template := &breakglassv1alpha1.DebugSessionTemplate{}
	apiCtx, cancel := context.WithTimeout(ctx.Request.Context(), breakglass.APIContextTimeout)
	defer cancel()
	authorizationReader := c.reader()
	if err := authorizationReader.Get(apiCtx, ctrlclient.ObjectKey{Name: req.TemplateRef}, template); err != nil {
		if apierrors.IsNotFound(err) {
			reqLog.Warnw("Template not found", "templateRef", req.TemplateRef)
			apiresponses.RespondBadRequest(ctx, fmt.Sprintf("template '%s' not found", req.TemplateRef))
			return
		}
		reqLog.Errorw("Failed to get template", "template", req.TemplateRef, "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to validate template")
		return
	}
	if (template.Spec.NodeMaintenance != nil || template.Spec.Hotfix != nil) &&
		(req.SelectedSchedulingOption != "" || len(req.NodeSelector) != 0 || len(req.ExtraDeployValues) != 0 || len(req.InvitedParticipants) != 0) {
		if template.Spec.Hotfix != nil {
			apiresponses.RespondBadRequest(ctx, "hotfix accepts only the typed hotfix request, not generic workload overrides")
			return
		}
		apiresponses.RespondBadRequest(ctx, "nodeMaintenance accepts only typed tuple parameters, not generic workload overrides")
		return
	}
	if template.Spec.TrafficMirror != nil &&
		(req.SelectedSchedulingOption != "" || len(req.NodeSelector) != 0 || len(req.ExtraDeployValues) != 0 || len(req.InvitedParticipants) != 0) {
		apiresponses.RespondBadRequest(ctx, "trafficMirror accepts only a typed source selection, not generic workload overrides")
		return
	}
	if template.Spec.AdmissionRecipe != nil &&
		(req.SelectedSchedulingOption != "" || len(req.NodeSelector) != 0 || len(req.ExtraDeployValues) != 0 || len(req.InvitedParticipants) != 0) {
		apiresponses.RespondBadRequest(ctx, "admissionRecipe accepts only typed targets, not generic workload overrides")
		return
	}

	// Fetch bindings and cluster configs to check if cluster is allowed via template or binding.
	// ClusterConfig readiness and existence errors are returned only after template/binding
	// and requester authorization succeeds, so unauthorized callers cannot probe cluster state.
	var bindingList breakglassv1alpha1.DebugSessionClusterBindingList
	if err := authorizationReader.List(apiCtx, &bindingList); err != nil {
		reqLog.Errorw("Failed to list bindings for cluster validation", "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to validate cluster access")
		return
	}
	templateRequesterAllowed := isDebugSessionRequesterAllowed(effectiveDebugSessionAllowed(template, nil), currentUserStr, userEmail, userGroups)
	requesterAllowedForTemplateOrBinding := templateRequesterAllowed
	var applicableTemplateBindings []breakglassv1alpha1.DebugSessionClusterBinding
	if req.BindingRef == "" {
		applicableTemplateBindings = c.findBindingsForTemplate(template, bindingList.Items)
		if !requesterAllowedForTemplateOrBinding {
			for i := range applicableTemplateBindings {
				if isDebugSessionRequesterAllowed(effectiveDebugSessionAllowed(template, &applicableTemplateBindings[i]), currentUserStr, userEmail, userGroups) {
					requesterAllowedForTemplateOrBinding = true
					break
				}
			}
		}
		if !requesterAllowedForTemplateOrBinding {
			reqLog.Warnw("User is not allowed to request debug session",
				"templateRef", req.TemplateRef,
				"user", currentUserStr,
				"groupCount", len(userGroups),
			)
			apiresponses.RespondForbidden(ctx, "user is not allowed to request this debug session")
			return
		}
	}

	var clusterConfigList breakglassv1alpha1.ClusterConfigList
	if err := authorizationReader.List(apiCtx, &clusterConfigList); err != nil {
		reqLog.Errorw("Failed to list cluster configs for cluster validation", "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to validate cluster access")
		return
	}

	requestedClusterConfig, clusterAmbiguity := findDebugClusterConfigByNameOrTenant(clusterConfigList.Items, req.Cluster)
	authorizationClusters := []string{req.Cluster}
	if requestedClusterConfig != nil {
		authorizationClusters = append([]string{requestedClusterConfig.Name}, authorizationClusters...)
	}
	ambiguousClusterName := req.Cluster
	if requestedClusterConfig != nil && clusterAmbiguity == debugClusterConfigAmbiguityName {
		ambiguousClusterName = requestedClusterConfig.Name
	}
	clusterMap := debugClusterConfigMap(clusterConfigList.Items)

	// Check if cluster is allowed by template or any binding
	var resolvedBinding *breakglassv1alpha1.DebugSessionClusterBinding
	var allowedResult ClusterAllowedResult
	if req.BindingRef != "" {
		canSeeBindingDetails := func(bindings ...breakglassv1alpha1.DebugSessionClusterBinding) bool {
			if len(bindings) == 0 {
				return isDebugSessionRequesterAllowed(template.Spec.Allowed, currentUserStr, userEmail, userGroups)
			}
			for i := range bindings {
				if isDebugSessionRequesterAllowed(effectiveDebugSessionAllowed(template, &bindings[i]), currentUserStr, userEmail, userGroups) {
					return true
				}
			}
			return false
		}
		respondBindingBadRequest := func(message string, bindings ...breakglassv1alpha1.DebugSessionClusterBinding) {
			if !canSeeBindingDetails(bindings...) {
				apiresponses.RespondForbidden(ctx, "user is not allowed to request this debug session")
				return
			}
			apiresponses.RespondBadRequest(ctx, message)
		}
		respondBindingForbidden := func(message string, bindings ...breakglassv1alpha1.DebugSessionClusterBinding) {
			if !canSeeBindingDetails(bindings...) {
				apiresponses.RespondForbidden(ctx, "user is not allowed to request this debug session")
				return
			}
			apiresponses.RespondForbidden(ctx, message)
		}

		bindingNamespace, bindingName, validBindingRef := parseDebugSessionBindingRef(req.BindingRef)
		if !validBindingRef {
			reqLog.Warnw("Invalid bindingRef format", "bindingRef", req.BindingRef)
			respondBindingBadRequest("bindingRef must use namespace/name format")
			return
		}
		req.BindingRef = fmt.Sprintf("%s/%s", bindingNamespace, bindingName)

		resolvedBinding = &breakglassv1alpha1.DebugSessionClusterBinding{}
		if err := authorizationReader.Get(apiCtx, ctrlclient.ObjectKey{Name: bindingName, Namespace: bindingNamespace}, resolvedBinding); err != nil {
			if apierrors.IsNotFound(err) {
				reqLog.Warnw("Binding not found", "bindingRef", req.BindingRef)
				respondBindingBadRequest(fmt.Sprintf("binding '%s' not found", req.BindingRef))
				return
			}
			reqLog.Errorw("Failed to get binding", "binding", req.BindingRef, "error", err)
			apiresponses.RespondInternalErrorSimple(ctx, "failed to validate binding")
			return
		}

		if !breakglass.IsBindingActive(resolvedBinding) {
			reqLog.Warnw("Binding is not active",
				"bindingRef", req.BindingRef,
				"disabled", resolvedBinding.Spec.Disabled,
				"effectiveFrom", fmt.Sprint(resolvedBinding.Spec.EffectiveFrom),
				"expiresAt", fmt.Sprint(resolvedBinding.Spec.ExpiresAt),
			)
			respondBindingForbidden("binding is not active (disabled, expired, or not yet effective)", *resolvedBinding)
			return
		}

		if len(c.findBindingsForTemplate(template, []breakglassv1alpha1.DebugSessionClusterBinding{*resolvedBinding})) == 0 {
			reqLog.Warnw("Binding does not reference requested template",
				"bindingRef", req.BindingRef,
				"templateRef", req.TemplateRef,
			)
			respondBindingForbidden("binding does not grant access to the requested template", *resolvedBinding)
			return
		}

		bindingClusters := c.resolveClustersFromBinding(resolvedBinding, clusterMap, clusterConfigList.Items)
		bindingAllowsRequestedCluster := false
		for _, authorizationCluster := range authorizationClusters {
			if slices.Contains(bindingClusters, authorizationCluster) {
				bindingAllowsRequestedCluster = true
				break
			}
		}
		if !bindingAllowsRequestedCluster &&
			clusterAmbiguity == debugClusterConfigAmbiguityName &&
			bindingReferencesAmbiguousClusterName(resolvedBinding, ambiguousClusterName, clusterConfigList.Items) {
			bindingAllowsRequestedCluster = true
		}
		if !bindingAllowsRequestedCluster {
			reqLog.Warnw("Binding does not grant requested cluster",
				"bindingRef", req.BindingRef,
				"requestedCluster", req.Cluster,
				"bindingClusters", bindingClusters,
			)
			respondBindingForbidden("binding does not grant access to the requested cluster", *resolvedBinding)
			return
		}

		allowedResult = ClusterAllowedResult{
			Allowed:         true,
			AllowedBySource: fmt.Sprintf("binding:%s/%s", resolvedBinding.Namespace, resolvedBinding.Name),
			MatchingBinding: resolvedBinding,
			AllBindings:     []breakglassv1alpha1.DebugSessionClusterBinding{*resolvedBinding},
		}
	} else {
		for _, authorizationCluster := range authorizationClusters {
			allowedResult = c.isClusterAllowedByTemplateOrApplicableBindings(template, authorizationCluster, applicableTemplateBindings, clusterMap, clusterConfigList.Items)
			if allowedResult.Allowed {
				break
			}
		}
	}
	if !allowedResult.Allowed {
		var errDetails string
		if template.Spec.Allowed != nil && (len(template.Spec.Allowed.Clusters) > 0 || template.Spec.Allowed.ClusterSelector != nil) {
			if templateRequesterAllowed {
				if template.Spec.Allowed.ClusterSelector != nil && len(template.Spec.Allowed.Clusters) == 0 {
					errDetails = fmt.Sprintf("cluster '%s' is not allowed by template '%s'. Template cluster selector: %v. No bindings grant access to this cluster.",
						req.Cluster, req.TemplateRef, template.Spec.Allowed.ClusterSelector)
				} else if template.Spec.Allowed.ClusterSelector != nil {
					errDetails = fmt.Sprintf("cluster '%s' is not allowed by template '%s'. Template cluster patterns: %v; Template cluster selector: %v. No bindings grant access to this cluster.",
						req.Cluster, req.TemplateRef, template.Spec.Allowed.Clusters, template.Spec.Allowed.ClusterSelector)
				} else {
					errDetails = fmt.Sprintf("cluster '%s' is not allowed by template '%s'. Template cluster patterns: %v. No bindings grant access to this cluster.",
						req.Cluster, req.TemplateRef, template.Spec.Allowed.Clusters)
				}
			} else {
				errDetails = fmt.Sprintf("cluster '%s' is not allowed by template '%s'. No bindings grant access to this cluster.",
					req.Cluster, req.TemplateRef)
			}
		} else {
			errDetails = fmt.Sprintf("cluster '%s' is not allowed. Template '%s' has no allowed cluster patterns or selectors and no bindings grant access to this cluster.",
				req.Cluster, req.TemplateRef)
		}
		reqLog.Warnw("Cluster not allowed by template or binding",
			"templateRef", req.TemplateRef,
			"requestedCluster", req.Cluster,
			"templateAllowedClusters", func() []string {
				if template.Spec.Allowed != nil {
					return template.Spec.Allowed.Clusters
				}
				return nil
			}(),
			"templateClusterSelector", func() *metav1.LabelSelector {
				if template.Spec.Allowed != nil {
					return template.Spec.Allowed.ClusterSelector
				}
				return nil
			}(),
			"bindingsChecked", len(bindingList.Items),
		)
		apiresponses.RespondForbidden(ctx, errDetails)
		return
	}

	selectedBinding, err := selectEffectiveDebugSessionBinding(req.BindingRef, allowedResult, func(binding *breakglassv1alpha1.DebugSessionClusterBinding) bool {
		return isDebugSessionRequesterAllowed(effectiveDebugSessionAllowed(template, binding), currentUserStr, userEmail, userGroups)
	})
	if errors.Is(err, errNoDebugSessionBindingAllowsRequester) {
		reqLog.Warnw("No binding allows the requester for this template and cluster",
			"templateRef", req.TemplateRef,
			"cluster", req.Cluster,
			"bindingsChecked", len(allowedResult.AllBindings),
			"user", currentUserStr,
			"groupCount", len(userGroups),
		)
		// Same answer as for any other denied requester: do not disclose
		// which bindings name this cluster.
		apiresponses.RespondForbidden(ctx, "user is not allowed to request this debug session")
		return
	}
	if err != nil {
		// BindingRef is either empty or was normalized and used to build allowedResult above.
		reqLog.Errorw("Validated debug session binding could not be selected",
			"bindingRef", req.BindingRef,
			"cluster", req.Cluster,
			"templateRef", req.TemplateRef,
			"error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to select debug session binding")
		return
	}
	resolvedBinding = selectedBinding

	if !isDebugSessionRequesterAllowed(effectiveDebugSessionAllowed(template, resolvedBinding), currentUserStr, userEmail, userGroups) {
		reqLog.Warnw("User is not allowed to request debug session",
			"templateRef", req.TemplateRef,
			"bindingRef", req.BindingRef,
			"selectedBindingRef", debugSessionBindingRefLogValue(resolvedBinding),
			"user", currentUserStr,
			"groupCount", len(userGroups),
		)
		apiresponses.RespondForbidden(ctx, "user is not allowed to request this debug session")
		return
	}
	if clusterAmbiguity == debugClusterConfigAmbiguityName {
		reqLog.Warnw("ClusterConfig name is ambiguous for debug session creation",
			"cluster", req.Cluster,
			"clusterConfig", ambiguousClusterName,
		)
		apiresponses.RespondConflict(ctx, fmt.Sprintf("cluster '%s' matches multiple ClusterConfig names", ambiguousClusterName))
		return
	}
	if clusterAmbiguity == debugClusterConfigAmbiguityTenant {
		reqLog.Warnw("ClusterConfig tenant alias is ambiguous for debug session creation", "cluster", req.Cluster)
		apiresponses.RespondForbidden(ctx, fmt.Sprintf("cluster '%s' matches multiple ClusterConfig tenants", req.Cluster))
		return
	}
	if requestedClusterConfig == nil {
		reqLog.Warnw("ClusterConfig not found for debug session creation", "cluster", req.Cluster)
		apiresponses.RespondForbidden(ctx, fmt.Sprintf("cluster '%s' is not configured for debug sessions", req.Cluster))
		return
	}
	if !isDebugClusterConfigReady(requestedClusterConfig) {
		reqLog.Warnw("ClusterConfig is not ready for debug session creation",
			"cluster", req.Cluster,
			"namespace", requestedClusterConfig.Namespace,
			"clusterConfig", requestedClusterConfig.Name,
		)
		apiresponses.RespondForbidden(ctx, fmt.Sprintf("cluster '%s' is not ready for debug sessions", req.Cluster))
		return
	}
	kubernetesUser, err := c.kubernetesUser(ctx, requestedClusterConfig)
	if err != nil {
		apiresponses.RespondForbidden(ctx, "required target-cluster identity claim is missing")
		return
	}
	if req.Cluster != requestedClusterConfig.Name {
		reqLog.Debugw("Resolved debug session cluster alias",
			"requestedCluster", req.Cluster,
			"clusterConfig", requestedClusterConfig.Name,
			"tenant", requestedClusterConfig.Spec.Tenant,
		)
		req.Cluster = requestedClusterConfig.Name
	}
	reqLog.Debugw("Cluster access validated",
		"requestedCluster", req.Cluster,
		"allowedBySource", allowedResult.AllowedBySource,
	)

	effectiveConstraints := effectiveDebugSessionConstraints(template, resolvedBinding)
	if err := validateRequestedDebugSessionDuration(req.RequestedDuration, effectiveConstraints); err != nil {
		reqLog.Warnw("Requested debug session duration is invalid",
			"templateRef", req.TemplateRef,
			"bindingRef", req.BindingRef,
			"requestedDuration", req.RequestedDuration,
			"error", err)
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}

	effectiveRequestReason := effectiveDebugRequestReasonConfig(template, resolvedBinding)
	if err := validateDebugRequestReason(req.Reason, effectiveRequestReason); err != nil {
		reqLog.Warnw("Debug session request reason is invalid",
			"templateRef", req.TemplateRef,
			"bindingRef", req.BindingRef,
			"error", err)
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}

	effectiveApprovalReason := effectiveDebugApprovalReasonConfig(template, resolvedBinding)

	// Track warnings for defaults that were applied
	var warnings []string

	// Validate and resolve target namespace (pass binding for constraint override)
	targetNamespace, err := c.resolveTargetNamespace(apiCtx, req.Cluster, template, req.TargetNamespace, resolvedBinding)
	if err != nil {
		// Provide more context about namespace constraints when validation fails
		var effectiveAllowUserNs bool
		var effectiveDefault string
		if resolvedBinding != nil && resolvedBinding.Spec.NamespaceConstraints != nil {
			effectiveAllowUserNs = resolvedBinding.Spec.NamespaceConstraints.AllowUserNamespace
			effectiveDefault = resolvedBinding.Spec.NamespaceConstraints.DefaultNamespace
		} else if template.Spec.NamespaceConstraints != nil {
			effectiveAllowUserNs = template.Spec.NamespaceConstraints.AllowUserNamespace
			effectiveDefault = template.Spec.NamespaceConstraints.DefaultNamespace
		}
		reqLog.Warnw("Target namespace validation failed",
			"templateRef", req.TemplateRef,
			"requestedNamespace", req.TargetNamespace,
			"allowUserNamespace", effectiveAllowUserNs,
			"defaultNamespace", effectiveDefault,
			"bindingUsed", resolvedBinding != nil,
			"error", err,
		)
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	// Track warning if namespace was defaulted
	if req.TargetNamespace == "" && targetNamespace != "" {
		warnings = append(warnings, fmt.Sprintf("Target namespace defaulted to '%s'", targetNamespace))
		reqLog.Debugw("Namespace defaulted", "defaultedTo", targetNamespace)
	}

	// Validate and resolve scheduling option
	resolvedScheduling, selectedOption, err := c.resolveSchedulingConstraints(template, req.SelectedSchedulingOption, resolvedBinding, schedulingOptionRequester{
		Username: currentUserStr,
		Email:    userEmail,
		Groups:   userGroups,
	})
	if err != nil {
		reqLog.Warnw("Scheduling option validation failed",
			"templateRef", req.TemplateRef,
			"selectedSchedulingOption", req.SelectedSchedulingOption,
			"error", err,
		)
		var accessErr *schedulingOptionAccessError
		if errors.As(err, &accessErr) {
			apiresponses.RespondForbidden(ctx, err.Error())
			return
		}
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	// Track warning if scheduling option was defaulted
	if req.SelectedSchedulingOption == "" && selectedOption != "" {
		warnings = append(warnings, fmt.Sprintf("Scheduling option defaulted to '%s'", selectedOption))
		reqLog.Debugw("Scheduling option defaulted", "defaultedTo", selectedOption)
	}
	// Track warning if scheduling option was ignored (no options in template or binding but client sent one)
	if req.SelectedSchedulingOption != "" && selectedOption == "" {
		// Determine if any scheduling options exist (template or binding)
		hasOptions := (template.Spec.SchedulingOptions != nil && len(template.Spec.SchedulingOptions.Options) > 0) ||
			(resolvedBinding != nil && resolvedBinding.Spec.SchedulingOptions != nil && len(resolvedBinding.Spec.SchedulingOptions.Options) > 0)
		if !hasOptions {
			warnings = append(warnings, fmt.Sprintf("Scheduling option '%s' was ignored (template has no scheduling options)", req.SelectedSchedulingOption))
			reqLog.Debugw("Scheduling option ignored", "ignoredOption", req.SelectedSchedulingOption)
		}
	}

	// Resolve binding-level variable constraints before coercion and validation.
	// The effective definitions are the intersection of template and binding
	// policy; a binding can never add variables or widen a template rule.
	effectiveVariables, err := breakglassv1alpha1.EffectiveExtraDeployVariables(
		template.Spec.ExtraDeployVariables,
		func() []breakglassv1alpha1.ExtraDeployVariableConstraint {
			if resolvedBinding == nil {
				return nil
			}
			return resolvedBinding.Spec.ExtraDeployVariables
		}(),
	)
	if err != nil {
		reqLog.Warnw("Binding extra deploy variable constraints are invalid", "error", err)
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if resolvedBinding != nil {
		nameErrs := breakglassv1alpha1.ValidateExtraDeployValueNames(
			req.ExtraDeployValues,
			effectiveVariables,
			len(resolvedBinding.Spec.ExtraDeployVariables) > 0,
			field.NewPath("extraDeployValues"),
		)
		if len(nameErrs) > 0 {
			messages := make([]string, 0, len(nameErrs))
			for _, validationErr := range nameErrs {
				messages = append(messages, validationErr.Error())
			}
			apiresponses.RespondBadRequestWithDetails(ctx, "extraDeployValues validation failed", strings.Join(messages, "; "))
			return
		}
	}

	// Coerce extraDeployValues types based on the effective variable definitions.
	// HTML form inputs and YAML defaults can produce string-encoded numbers/booleans
	// (e.g., "5" instead of 5). Normalize them before validation and storage so
	// templates render correct YAML (e.g., `storage: 5Gi` not `storage: "5"Gi`).
	if len(req.ExtraDeployValues) > 0 {
		req.ExtraDeployValues = breakglassv1alpha1.CoerceExtraDeployValues(req.ExtraDeployValues, effectiveVariables)
	}
	// Binding defaults are persisted in the session input so rendering remains
	// self-contained even if the binding changes after session creation. Keep
	// the historical no-binding behavior, where template defaults are applied
	// by the renderer rather than copied into the session spec.
	if resolvedBinding != nil && len(resolvedBinding.Spec.ExtraDeployVariables) > 0 {
		if req.ExtraDeployValues == nil {
			req.ExtraDeployValues = make(map[string]apiextensionsv1.JSON)
		}
		for _, constraint := range resolvedBinding.Spec.ExtraDeployVariables {
			if constraint.Default == nil {
				continue
			}
			for _, variable := range effectiveVariables {
				if variable.Name != constraint.Name {
					continue
				}
				if !variable.Disabled && variable.Default != nil {
					if _, provided := req.ExtraDeployValues[variable.Name]; !provided {
						req.ExtraDeployValues[variable.Name] = *variable.Default.DeepCopy()
					}
				}
			}
		}
		req.ExtraDeployValues = breakglassv1alpha1.CoerceExtraDeployValues(req.ExtraDeployValues, effectiveVariables)
	}

	// Validate extraDeployValues against the effective variable definitions.
	// This includes checking allowedGroups on variables and options
	if len(req.ExtraDeployValues) > 0 || len(effectiveVariables) > 0 {
		var constraints []breakglassv1alpha1.ExtraDeployVariableConstraint
		if resolvedBinding != nil {
			constraints = resolvedBinding.Spec.ExtraDeployVariables
		}
		valErrs := breakglassv1alpha1.ValidateExtraDeployValuesWithBinding(
			req.ExtraDeployValues,
			effectiveVariables,
			constraints,
			userGroups,
			field.NewPath("extraDeployValues"),
		)
		if len(valErrs) > 0 {
			// Format validation errors for API response
			errMessages := make([]string, 0, len(valErrs))
			for _, e := range valErrs {
				errMessages = append(errMessages, e.Error())
			}
			reqLog.Warnw("ExtraDeployValues validation failed",
				"templateRef", req.TemplateRef,
				"userGroupCount", len(userGroups),
				"errors", errMessages,
			)
			apiresponses.RespondBadRequestWithDetails(
				ctx,
				"extraDeployValues validation failed",
				strings.Join(errMessages, "; "),
			)
			return
		}
	}

	sessionName := buildDebugSessionName(currentUserStr, req.Cluster, time.Now())

	// DebugSessions live in the namespace of the ready ClusterConfig selected above.
	namespace := requestedClusterConfig.Namespace

	// Create the debug session
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      sessionName,
			Namespace: namespace,
			Labels: map[string]string{
				DebugSessionLabelKey:  sessionName,
				DebugTemplateLabelKey: req.TemplateRef,
				DebugClusterLabelKey:  req.Cluster,
			},
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			NodeMaintenance:               req.NodeMaintenance,
			AdmissionRecipe:               req.AdmissionRecipe,
			Hotfix:                        req.Hotfix,
			TrafficMirror:                 req.TrafficMirror,
			TemplateRef:                   req.TemplateRef,
			Cluster:                       req.Cluster,
			RequestedBy:                   currentUserStr,
			RequestedByKubernetesUser:     kubernetesUser,
			RequestedByIdentities:         authenticatedIdentities(ctx, debugSessionReadIdentity{username: currentUserStr, email: userEmail}),
			RequestedByEmail:              userEmail,
			IdentityProviderName:          ctx.GetString("identity_provider_name"),
			IdentityProviderIssuer:        ctx.GetString("issuer"),
			RequestedByDisplayName:        displayName,
			UserGroups:                    userGroups,
			RequestedDuration:             req.RequestedDuration,
			NodeSelector:                  req.NodeSelector,
			Reason:                        req.Reason,
			InvitedParticipants:           req.InvitedParticipants,
			TargetNamespace:               targetNamespace,
			SelectedSchedulingOption:      selectedOption,
			ResolvedSchedulingConstraints: resolvedScheduling,
			ExtraDeployValues:             req.ExtraDeployValues,
		},
	}
	if err := breakglassv1alpha1.ValidateNodeMaintenanceSession(&template.Spec, &session.Spec); err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if err := maintenanceApprovers(template, resolvedBinding); err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	// The binding is part of the session before the typed validations: an
	// apply is checked against the binding its plan was reviewed under.
	if resolvedBinding != nil {
		session.Spec.BindingRef = &breakglassv1alpha1.BindingReference{
			Name:      resolvedBinding.Name,
			Namespace: resolvedBinding.Namespace,
		}
	}
	if err := breakglassv1alpha1.ValidateHotfixSession(&template.Spec, &session.Spec); err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if template.Spec.Hotfix != nil {
		if err := validateHotfixReferences(apiCtx, authorizationReader, template, session); err != nil {
			apiresponses.RespondBadRequest(ctx, err.Error())
			return
		}
	}
	if template.Spec.NodeMaintenance != nil {
		validator := NewDebugSessionController(c.log, c.client, c.ccProvider).WithAPIReader(authorizationReader)
		if err := validator.validateMaintenancePending(apiCtx, session, template, resolvedBinding); err != nil {
			respondMaintenanceValidationError(ctx, c.log, err)
			return
		}
	}
	if err := breakglassv1alpha1.ValidateTrafficMirrorSession(&template.Spec, &session.Spec); err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if template.Spec.TrafficMirror != nil {
		if trafficMirrorDisabled.Load() {
			apiresponses.RespondBadRequest(ctx, errTrafficMirrorDisabled.Error())
			return
		}
		validator := NewDebugSessionController(c.log, c.client, c.ccProvider).WithAPIReader(authorizationReader)
		if err := validator.validateTrafficMirrorPending(apiCtx, session, template, resolvedBinding); err != nil {
			respondMaintenanceValidationError(ctx, c.log, err)
			return
		}
	}
	if err := breakglassv1alpha1.ValidateAdmissionRecipeSession(&template.Spec, &session.Spec); err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if template.Spec.AdmissionRecipe != nil {
		if err := admissionRecipeApprovers(template, resolvedBinding); err != nil {
			apiresponses.RespondBadRequest(ctx, err.Error())
			return
		}
		validator := NewDebugSessionController(c.log, c.client, c.ccProvider).WithAPIReader(authorizationReader)
		if err := validator.validateAdmissionRecipePending(apiCtx, session, template, resolvedBinding); err != nil {
			respondMaintenanceValidationError(ctx, c.log, err)
			return
		}
	}

	// Copy reason configurations as snapshots so session is self-contained
	// This avoids needing to look up the template or binding later.
	if effectiveRequestReason != nil {
		session.Spec.RequestReasonConfig = effectiveRequestReason.DeepCopy()
	}
	if effectiveApprovalReason != nil {
		session.Spec.ApprovalReasonConfig = effectiveApprovalReason.DeepCopy()
	}

	// Check binding session limits if a binding is resolved
	if resolvedBinding != nil {
		if err := c.checkBindingSessionLimits(apiCtx, resolvedBinding, req.Cluster, debugSessionReadIdentity{
			username: currentUserStr,
			email:    userEmail,
		}); err != nil {
			reqLog.Warnw("Binding session limits exceeded",
				"bindingRef", req.BindingRef,
				"user", currentUserStr,
				"userEmail", userEmail,
				"error", err,
			)
			apiresponses.RespondForbidden(ctx, err.Error())
			return
		}

		// Apply binding labels to the session
		if len(resolvedBinding.Spec.Labels) > 0 {
			for k, v := range resolvedBinding.Spec.Labels {
				if isControllerOwnedDebugSessionLabel(k) {
					continue
				}
				session.Labels[k] = v
			}
		}

		// Apply binding annotations to the session
		if len(resolvedBinding.Spec.Annotations) > 0 {
			if session.Annotations == nil {
				session.Annotations = make(map[string]string)
			}
			for k, v := range resolvedBinding.Spec.Annotations {
				session.Annotations[k] = v
			}
		}
	}

	// Design Decision (#382): Using Create() instead of SSA for DebugSession creation.
	//
	// We evaluated replacing Create() with a pre-check Get() + SSA Apply pattern for
	// consistency with the reconciler's SSA approach. The decision is to keep Create()
	// because:
	//
	// 1. Native conflict detection — Create() returns AlreadyExists natively, giving us
	//    HTTP 409 Conflict without an extra round-trip. A pre-check Get() would add
	//    latency and introduce a small race window between Get and Apply.
	//
	// 2. Semantic correctness — SSA Apply is designed for idempotent reconciliation
	//    (create-or-update). Debug session creation is intentionally a one-shot operation;
	//    silently updating an existing session would violate the expected API contract.
	//
	// 3. No multi-owner benefit — SSA's field ownership tracking adds value when multiple
	//    controllers manage the same object. Debug sessions are created by the API server
	//    and then managed exclusively by the reconciler. There is no ownership conflict.
	//
	// 4. Simplicity — The current code is straightforward and well-tested. Adding a
	//    pre-check Get() increases complexity without a concrete benefit.
	//
	// The reconciler continues to use SSA for status updates and lifecycle management,
	// which is the correct boundary: Create() for API-driven creation, SSA for
	// controller-driven reconciliation.
	// Bind the request to the exact policy objects validated above, before the
	// create event can reach the reconciler. A later edit requires a new request.
	if session.Annotations == nil {
		session.Annotations = map[string]string{}
	}
	var podTemplate *breakglassv1alpha1.DebugPodTemplate
	if template.Spec.PodTemplateRef != nil {
		podTemplate = &breakglassv1alpha1.DebugPodTemplate{}
		if err := authorizationReader.Get(apiCtx, ctrlclient.ObjectKey{Name: template.Spec.PodTemplateRef.Name}, podTemplate); err != nil {
			reqLog.Errorw("Failed to get referenced pod template", "podTemplate", template.Spec.PodTemplateRef.Name, "error", err)
			apiresponses.RespondInternalErrorSimple(ctx, "failed to validate pod template")
			return
		}
	}
	policyVersion, err := admissionPolicyVersion(template, resolvedBinding, podTemplate)
	if err != nil {
		reqLog.Errorw("Failed to encode admission policy", "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to create debug session")
		return
	}
	session.Annotations[breakglassv1alpha1.DebugSessionAdmissionPolicyAnnotation] = policyVersion
	if c.quotaEnabled {
		session.Annotations[quotas.AdmissionAnnotation] = quotas.Pending
	}
	if err := c.client.Create(apiCtx, session); err != nil {
		if apierrors.IsAlreadyExists(err) {
			apiresponses.RespondConflict(ctx, "session already exists")
			return
		}
		reqLog.Errorw("Failed to create debug session", "error", err)
		apiresponses.RespondInternalErrorSimple(ctx, "failed to create debug session")
		return
	}
	trustedGroups := append([]string{}, userGroups...)
	statusReader := c.apiReader
	if statusReader == nil {
		statusReader = c.client
	}
	cleanupCreatedSession := func() {
		if cleanupErr := c.client.Delete(apiCtx, session); cleanupErr != nil && !apierrors.IsNotFound(cleanupErr) {
			reqLog.Errorw("Failed to clean up debug session after provenance persistence failure", "error", cleanupErr)
			live := &breakglassv1alpha1.DebugSession{}
			if getErr := c.client.Get(apiCtx, ctrlclient.ObjectKeyFromObject(session), live); getErr == nil {
				live.Status.State = breakglassv1alpha1.DebugSessionStateFailed
				live.Status.Message = "authenticated session provenance could not be persisted"
				if statusErr := c.client.Status().Update(apiCtx, live); statusErr != nil {
					reqLog.Errorw("Failed to terminalize debug session after provenance persistence failure", "error", statusErr)
				}
			}
		}
	}
	liveSession, provenanceErr := c.persistAuthenticatedGroupProvenance(apiCtx, session, statusReader, trustedGroups)
	if provenanceErr != nil {
		err := provenanceErr
		if c.apiReader == nil && apierrors.IsNotFound(err) {
			liveSession.Status.AuthenticatedUserGroups = trustedGroups
			liveSession.Status.AuthenticatedUserGroupsCaptured = true
			if updateErr := c.client.Status().Update(apiCtx, liveSession); updateErr != nil {
				// The no-apiReader path is used by fake clients without a
				// configured status subresource. Production clients use the
				// status patch above.
				if fallbackErr := c.client.Update(apiCtx, liveSession); fallbackErr != nil {
					reqLog.Errorw("Failed to persist authenticated debug-session group provenance", "error", fallbackErr)
					cleanupCreatedSession()
					apiresponses.RespondInternalErrorSimple(ctx, "failed to persist authenticated session provenance")
					return
				}
			}
		} else {
			reqLog.Errorw("Failed to persist authenticated debug-session group provenance", "error", err)
			cleanupCreatedSession()
			apiresponses.RespondInternalErrorSimple(ctx, "failed to persist authenticated session provenance")
			return
		}
	}
	session.Status = liveSession.Status
	session.ResourceVersion = liveSession.ResourceVersion

	if err := c.admitCreatedDebugSession(apiCtx, session); err != nil {
		reqLog.Errorw("Failed to admit debug session quota",
			"namespace", session.Namespace,
			"name", session.Name,
			"error", err,
		)
		if errors.Is(err, quotas.ErrFull) {
			apiresponses.RespondConflict(ctx, "debug session quota reached")
		} else {
			apiresponses.RespondInternalErrorSimple(ctx, "debug session admission incomplete; retry after reconciliation")
		}
		return
	}

	// Send request email to approvers
	c.sendDebugSessionRequestEmail(apiCtx, session, template, resolvedBinding)

	// Send confirmation email to requester
	c.sendDebugSessionCreatedEmail(apiCtx, session, template, resolvedBinding)

	// Emit audit event for session creation
	c.emitDebugSessionAuditEvent(apiCtx, audit.EventDebugSessionCreated, session, currentUserStr, "Debug session created")

	reqLog.Infow("Debug session created",
		"name", sessionName,
		"cluster", req.Cluster,
		"template", req.TemplateRef,
		"user", currentUserStr)

	metrics.DebugSessionsCreated.WithLabelValues(req.Cluster, req.TemplateRef).Inc()

	response := DebugSessionDetailResponse{DebugSession: publicDebugSession(session)}
	if len(warnings) > 0 {
		response.Warnings = warnings
		reqLog.Infow("Session created with warnings", "warnings", warnings)
	}
	ctx.JSON(http.StatusCreated, response)
}

// isActiveDebugSessionGrant validates optional discovery aliases, not creation.
// Match the grant's identity exactly, as in the live selectable-field query;
// display/lifecycle identity normalization must not broaden grant provenance.
func isActiveDebugSessionGrant(session breakglassv1alpha1.BreakglassSession, username, email, provider, issuer string, legacyAllowed bool, now time.Time) bool {
	if session.Spec.GrantedGroup == "" ||
		!breakglass.IsSessionAuthorizationEligible(session, now) ||
		(session.Spec.User != username && session.Spec.User != email) {
		return false
	}
	sessionProvider := strings.TrimSpace(session.Spec.IdentityProviderName)
	sessionIssuer := strings.TrimRight(strings.TrimSpace(session.Spec.IdentityProviderIssuer), "/")
	requestProvider := strings.TrimSpace(provider)
	requestIssuer := strings.TrimRight(strings.TrimSpace(issuer), "/")
	switch {
	case sessionProvider == "" && sessionIssuer == "":
		return legacyAllowed
	case sessionProvider == "":
		return legacyAllowed && requestIssuer == sessionIssuer
	case sessionIssuer == "":
		return false
	default:
		return requestProvider == sessionProvider && requestIssuer == sessionIssuer
	}
}

func (c *DebugSessionAPIController) persistAuthenticatedGroupProvenance(
	ctx context.Context,
	session *breakglassv1alpha1.DebugSession,
	reader ctrlclient.Reader,
	groups []string,
) (*breakglassv1alpha1.DebugSession, error) {
	var liveSession *breakglassv1alpha1.DebugSession
	for attempt := 0; attempt < debugSessionAdmissionAttempts; attempt++ {
		liveSession = &breakglassv1alpha1.DebugSession{}
		if err := reader.Get(ctx, ctrlclient.ObjectKeyFromObject(session), liveSession); err != nil {
			return liveSession, fmt.Errorf("read created debug session for group provenance: %w", err)
		}
		err := breakglass.PatchDebugSessionStatusWithReader(ctx, c.client, reader, liveSession, func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.AuthenticatedUserGroups = append([]string(nil), groups...)
			status.AuthenticatedUserGroupsCaptured = true
		})
		if err == nil {
			return liveSession, nil
		}
		if !apierrors.IsConflict(err) || attempt == debugSessionAdmissionAttempts-1 {
			return liveSession, err
		}
		delay := debugSessionAdmissionRetryDelay << attempt
		if delay > 250*time.Millisecond {
			delay = 250 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return liveSession, ctx.Err()
		case <-timer.C:
		}
	}
	return liveSession, fmt.Errorf("authenticated group provenance persistence retry exhausted")
}

// admitCreatedDebugSession retries only the bounded resource-version race
// between API creation and the reconciler's concurrent admission. It never
// retries Create and revalidates the immutable API-authorized session spec.
func (c *DebugSessionAPIController) admitCreatedDebugSession(ctx context.Context, session *breakglassv1alpha1.DebugSession) error {
	original := session.DeepCopy()
	current := session.DeepCopy()
	for attempt := 0; attempt < debugSessionAdmissionAttempts; attempt++ {
		quotaController := NewDebugSessionController(c.log, c.client, c.ccProvider).WithAPIReader(c.reader())
		if c.quotaEnabled {
			quotaController.WithQuotaNamespace(c.quotaNamespace)
		}
		if err := quotaController.admitDebugSession(ctx, current); err == nil {
			*session = *current
			return nil
		} else if !errors.Is(err, errDebugSessionCandidateChanged) || attempt == debugSessionAdmissionAttempts-1 {
			return err
		}
		delay := debugSessionAdmissionRetryDelay << attempt
		if delay > 250*time.Millisecond {
			delay = 250 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}

		fresh := &breakglassv1alpha1.DebugSession{}
		if err := c.reader().Get(ctx, ctrlclient.ObjectKeyFromObject(original), fresh); err != nil {
			return fmt.Errorf("reload debug session after admission conflict: %w", err)
		}
		if fresh.UID == "" || fresh.UID != original.UID {
			return fmt.Errorf("debug session changed identity during admission retry")
		}
		if debugSessionTerminal(fresh) {
			return fmt.Errorf("debug session became terminal during admission retry")
		}
		if !reflect.DeepEqual(fresh.Spec, original.Spec) {
			return fmt.Errorf("debug session spec changed during admission retry")
		}
		current = fresh
	}
	return fmt.Errorf("debug session admission retry exhausted")
}

func buildDebugSessionName(user, cluster string, now time.Time) string {
	suffix := strconv.FormatInt(now.UnixNano(), 36)
	userPart, clusterPart := fitDebugSessionNameParts(
		naming.ToRFC1123Label(user),
		naming.ToRFC1123Label(cluster),
		suffix,
	)
	return fmt.Sprintf("%s-%s-%s-%s", debugSessionNamePrefix, userPart, clusterPart, suffix)
}

func fitDebugSessionNameParts(userPart, clusterPart, suffix string) (string, string) {
	partsBudget := validation.LabelValueMaxLength - len(debugSessionNamePrefix) - len(suffix) - 3
	if partsBudget < 2 {
		return "x", "x"
	}

	userBudget := partsBudget / 2
	clusterBudget := partsBudget - userBudget
	if len(userPart) < userBudget {
		clusterBudget += userBudget - len(userPart)
		userBudget = len(userPart)
	}
	if len(clusterPart) < clusterBudget {
		userBudget += clusterBudget - len(clusterPart)
		clusterBudget = len(clusterPart)
	}

	return truncateDebugSessionNamePart(userPart, userBudget), truncateDebugSessionNamePart(clusterPart, clusterBudget)
}

func truncateDebugSessionNamePart(part string, maxLen int) string {
	if maxLen <= 0 {
		return "x"
	}
	if len(part) > maxLen {
		part = part[:maxLen]
	}
	part = strings.Trim(part, "-.")
	if part == "" {
		return "x"
	}
	return part
}

// validDebugSessionStates is the canonical set of allowed DebugSession state values
// used to validate the ?state= query parameter in handleListDebugSessions.
//
// A parallel map (canonicalDebugSessionStates) exists in pkg/bgctl/client for
// client-side normalisation of user-supplied state strings (lowercase → canonical).
// The two maps cannot be unified: they live in different packages, serve different
// purposes (server validation vs. client normalisation), and merging them would
// introduce a circular import. Both derive from the same breakglassv1alpha1
// constants, so they remain structurally in sync as new states are added.
var validDebugSessionStates = map[string]struct{}{
	string(breakglassv1alpha1.DebugSessionStatePending):         {},
	string(breakglassv1alpha1.DebugSessionStatePendingApproval): {},
	string(breakglassv1alpha1.DebugSessionStateActive):          {},
	string(breakglassv1alpha1.DebugSessionStateRejected):        {},
	string(breakglassv1alpha1.DebugSessionStateExpired):         {},
	string(breakglassv1alpha1.DebugSessionStateTerminated):      {},
	string(breakglassv1alpha1.DebugSessionStateFailed):          {},
}

func parseDebugSessionBindingRef(bindingRef string) (string, string, bool) {
	bindingRef = strings.TrimSpace(bindingRef)
	if strings.Count(bindingRef, "/") != 1 {
		return "", "", false
	}
	parts := strings.SplitN(bindingRef, "/", 2)
	namespace := strings.TrimSpace(parts[0])
	name := strings.TrimSpace(parts[1])
	if namespace == "" || name == "" {
		return "", "", false
	}
	return namespace, name, true
}

func debugSessionBindingRefLogValue(binding *breakglassv1alpha1.DebugSessionClusterBinding) string {
	if binding == nil {
		return "<none>"
	}
	return fmt.Sprintf("%s/%s", binding.Namespace, binding.Name)
}

func effectiveDebugSessionAllowed(template *breakglassv1alpha1.DebugSessionTemplate, binding *breakglassv1alpha1.DebugSessionClusterBinding) *breakglassv1alpha1.DebugSessionAllowed {
	if binding != nil && binding.Spec.Allowed != nil &&
		(len(binding.Spec.Allowed.Users) > 0 || len(binding.Spec.Allowed.Groups) > 0) {
		return binding.Spec.Allowed
	}
	if template == nil {
		return nil
	}
	return template.Spec.Allowed
}

func isDebugSessionRequesterAllowed(allowed *breakglassv1alpha1.DebugSessionAllowed, username, email string, userGroups []string) bool {
	if allowed == nil || (len(allowed.Users) == 0 && len(allowed.Groups) == 0) {
		return true
	}
	for _, allowedUser := range allowed.Users {
		if matchPattern(allowedUser, username) || (email != "" && matchPattern(allowedUser, email)) {
			return true
		}
	}
	for _, allowedGroup := range allowed.Groups {
		for _, userGroup := range userGroups {
			if matchPattern(allowedGroup, userGroup) {
				return true
			}
		}
	}
	return false
}

type debugSessionReadAuthorizer struct {
	controller        *DebugSessionAPIController
	identity          debugSessionReadIdentity
	bindingApprovers  map[ctrlclient.ObjectKey]*breakglassv1alpha1.DebugSessionApprovers
	templateApprovers map[string]*breakglassv1alpha1.DebugSessionApprovers
}

func (c *DebugSessionAPIController) newDebugSessionReadAuthorizer(identity debugSessionReadIdentity) *debugSessionReadAuthorizer {
	return &debugSessionReadAuthorizer{
		controller:        c,
		identity:          identity,
		bindingApprovers:  map[ctrlclient.ObjectKey]*breakglassv1alpha1.DebugSessionApprovers{},
		templateApprovers: map[string]*breakglassv1alpha1.DebugSessionApprovers{},
	}
}

func (c *DebugSessionAPIController) canReadDebugSession(ctx context.Context, session *breakglassv1alpha1.DebugSession, identity debugSessionReadIdentity) (bool, error) {
	return c.newDebugSessionReadAuthorizer(identity).canRead(ctx, session)
}

// ArtifactReadBinding authenticates a diagnostic-artifact reader against the
// same live identity and session rules as the debug-session API. It deliberately
// carries only the session identity; target and lease fences are supplied by
// the artifact host's independently configured binding source.
type ArtifactReadBinding struct {
	Namespace string
	Name      string
	UID       types.UID
}

// AuthorizeArtifactRead applies request identity, exact session lookup, live
// state, expiry, and debug-session read authorization for artifact reads.
func (c *DebugSessionAPIController) AuthorizeArtifactRead(ctx *gin.Context, namespace, name string) (ArtifactReadBinding, error) {
	if ctx == nil || ctx.Request == nil || namespace == "" || name == "" {
		return ArtifactReadBinding{}, errors.New("artifact session binding is invalid")
	}
	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		return ArtifactReadBinding{}, errors.New("artifact session reader is unauthenticated")
	}
	apiCtx, cancel := context.WithTimeout(ctx.Request.Context(), breakglass.APIContextTimeout)
	defer cancel()
	session, err := c.getDebugSessionByName(apiCtx, name, namespace)
	if err != nil {
		return ArtifactReadBinding{}, fmt.Errorf("resolve artifact session: %w", err)
	}
	// The decision only holds for a resourceVersion that is unchanged across the
	// check. Routine controller status writes (allowed Pods, accounting) change
	// it, so re-evaluate the newer version in full instead of denying an
	// authorized reader; a session that keeps changing still fails closed.
	for range artifactReadAuthorizationAttempts {
		if session.UID == "" || !session.DeletionTimestamp.IsZero() || session.Annotations[quotas.AdmissionAnnotation] == quotas.Pending || session.Namespace != namespace || session.Name != name || session.Status.State != breakglassv1alpha1.DebugSessionStateActive || session.Status.ExpiresAt == nil || isDebugSessionExpired(session, time.Now()) {
			return ArtifactReadBinding{}, errors.New("artifact session is not active")
		}
		allowed, err := c.canReadDebugSession(apiCtx, session, identity)
		if err != nil {
			return ArtifactReadBinding{}, fmt.Errorf("authorize artifact session: %w", err)
		}
		if !allowed {
			return ArtifactReadBinding{}, errors.New("artifact session read is forbidden")
		}
		current, err := c.getDebugSessionByName(apiCtx, name, namespace)
		if err != nil || current.UID != session.UID || isDebugSessionExpired(current, time.Now()) {
			return ArtifactReadBinding{}, errors.New("artifact session changed during authorization")
		}
		if current.ResourceVersion == session.ResourceVersion {
			return ArtifactReadBinding{Namespace: session.Namespace, Name: session.Name, UID: session.UID}, nil
		}
		session = current
	}
	return ArtifactReadBinding{}, errors.New("artifact session changed during authorization")
}

// artifactReadAuthorizationAttempts bounds re-evaluation when the session is
// written concurrently with an artifact read authorization.
const artifactReadAuthorizationAttempts = 3

func (a *debugSessionReadAuthorizer) canRead(ctx context.Context, session *breakglassv1alpha1.DebugSession) (bool, error) {
	identity := a.identity
	if debugSessionIdentityMatchesProvider(identity, session.Spec.IdentityProviderName, session.Spec.IdentityProviderIssuer, session.Spec.RequestedBy, session.Spec.RequestedByEmail) {
		return true, nil
	}
	for _, participant := range session.Status.Participants {
		if participant.LeftAt == nil && debugSessionIdentityMatchesProvider(identity, participant.IdentityProviderName, participant.IdentityProviderIssuer, participant.User, participant.Email) {
			return true, nil
		}
	}
	for _, invitee := range session.Spec.InvitedParticipants {
		if debugSessionIdentityMatchesProvider(identity, session.Spec.IdentityProviderName, session.Spec.IdentityProviderIssuer, invitee) {
			return true, nil
		}
	}
	if session.Status.Approval != nil &&
		debugSessionApprovalIdentityMatches(session, identity) &&
		(debugSessionApprovalActorMatches(identity, session.Status.Approval.ApprovedByIdentityProvider, session.Status.Approval.ApprovedBy) ||
			debugSessionApprovalActorMatches(identity, session.Status.Approval.RejectedByIdentityProvider, session.Status.Approval.RejectedBy)) {
		return true, nil
	}
	explicitApprover, err := a.isExplicitDebugSessionApprover(ctx, session)
	if err != nil {
		return false, err
	}
	if !debugSessionApprovalIdentityMatches(session, identity) {
		return false, nil
	}
	return explicitApprover, nil
}

// Approval records historically persisted the provider name without an issuer.
// Match that recorded provider independently while keeping provider-aware session
// and participant records fenced by their complete provenance pair.
func debugSessionApprovalActorMatches(identity debugSessionReadIdentity, provider string, values ...string) bool {
	provider = strings.TrimSpace(provider)
	if provider == "" {
		return identity.legacyAllowed && debugSessionIdentityMatches(identity, values...)
	}
	return strings.TrimSpace(identity.provider) == provider && debugSessionIdentityMatches(identity, values...)
}

func debugSessionProviderMatches(identity debugSessionReadIdentity, session *breakglassv1alpha1.DebugSession) bool {
	return debugSessionApprovalIdentityMatches(session, identity)
}

func debugSessionApprovalIdentityMatches(session *breakglassv1alpha1.DebugSession, identity debugSessionReadIdentity) bool {
	if session == nil {
		return false
	}
	provider := strings.TrimSpace(session.Spec.IdentityProviderName)
	issuer := strings.TrimRight(strings.TrimSpace(session.Spec.IdentityProviderIssuer), "/")
	if provider == "" && issuer == "" {
		return identity.legacyAllowed
	}
	if provider == "" || issuer == "" {
		return provider == "" && identity.legacyAllowed &&
			strings.TrimRight(strings.TrimSpace(identity.issuer), "/") == issuer
	}
	return strings.TrimSpace(identity.provider) == provider &&
		strings.TrimRight(strings.TrimSpace(identity.issuer), "/") == issuer
}

func debugSessionApprovalMigrationRequired(session *breakglassv1alpha1.DebugSession, identity debugSessionReadIdentity) bool {
	if session == nil {
		return false
	}
	provider := strings.TrimSpace(session.Spec.IdentityProviderName)
	issuer := strings.TrimRight(strings.TrimSpace(session.Spec.IdentityProviderIssuer), "/")
	if provider == "" && issuer == "" {
		return !identity.legacyAllowed
	}
	if provider == "" {
		if identity.legacyAllowed && strings.TrimRight(strings.TrimSpace(identity.issuer), "/") == issuer {
			return false
		}
		return !identity.legacyAllowed
	}
	return provider == "" || issuer == ""
}

func debugSessionPendingRetirementAuthorized(session *breakglassv1alpha1.DebugSession, identity debugSessionReadIdentity) bool {
	if session == nil || !debugSessionIdentityMatches(identity, session.Spec.RequestedBy, session.Spec.RequestedByEmail) {
		return false
	}
	provider := strings.TrimSpace(session.Spec.IdentityProviderName)
	issuer := strings.TrimRight(strings.TrimSpace(session.Spec.IdentityProviderIssuer), "/")
	if provider == "" && issuer == "" {
		return identity.legacyAllowed
	}
	if !identity.legacyAllowed {
		return provider != "" && issuer != "" &&
			strings.TrimSpace(identity.provider) == provider &&
			strings.TrimRight(strings.TrimSpace(identity.issuer), "/") == issuer
	}
	if provider == "" {
		return strings.TrimRight(strings.TrimSpace(identity.issuer), "/") == issuer
	}
	if issuer == "" {
		return false
	}
	return strings.TrimSpace(identity.provider) == provider &&
		strings.TrimRight(strings.TrimSpace(identity.issuer), "/") == issuer
}

func debugSessionIdentityMatchesProvider(identity debugSessionReadIdentity, provider, issuer string, values ...string) bool {
	provider = strings.TrimSpace(provider)
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if provider != "" && issuer == "" {
		return false
	}
	if (provider == "" || issuer == "") && !identity.legacyAllowed {
		return false
	}
	if provider != "" && strings.TrimSpace(identity.provider) != provider ||
		issuer != "" && strings.TrimRight(strings.TrimSpace(identity.issuer), "/") != issuer {
		return false
	}
	return debugSessionIdentityMatches(identity, values...)
}

func (a *debugSessionReadAuthorizer) isExplicitDebugSessionApprover(ctx context.Context, session *breakglassv1alpha1.DebugSession) (bool, error) {
	approvers, err := a.readApproversFromBinding(ctx, session)
	if err != nil {
		return false, err
	}
	if approvers != nil {
		if !debugSessionApproversConfigured(approvers) {
			return false, nil
		}
		return a.approverAuthorizationMatches(approvers), nil
	}
	if session.Status.ResolvedTemplate != nil &&
		debugSessionApproversConfigured(session.Status.ResolvedTemplate.Approvers) {
		return a.approverAuthorizationMatches(session.Status.ResolvedTemplate.Approvers), nil
	}

	approvers, err = a.readApproversFromTemplate(ctx, session)
	if err != nil {
		return false, err
	}
	return debugSessionApproversConfigured(approvers) &&
		a.approverAuthorizationMatches(approvers), nil
}

func (a *debugSessionReadAuthorizer) approverAuthorizationMatches(approvers *breakglassv1alpha1.DebugSessionApprovers) bool {
	return a.controller.checkApproverAuthorizationForIdentity(approvers, a.identity)
}

func (a *debugSessionReadAuthorizer) readApproversFromBinding(ctx context.Context, session *breakglassv1alpha1.DebugSession) (*breakglassv1alpha1.DebugSessionApprovers, error) {
	if session.Spec.BindingRef == nil {
		return nil, nil
	}
	key := ctrlclient.ObjectKey{Name: session.Spec.BindingRef.Name, Namespace: session.Spec.BindingRef.Namespace}
	if approvers, ok := a.bindingApprovers[key]; ok {
		return approvers, nil
	}

	binding := &breakglassv1alpha1.DebugSessionClusterBinding{}
	if err := a.controller.reader().Get(ctx, key, binding); err != nil {
		a.controller.log.Warnw("Could not fetch binding while checking debug session read authorization",
			"session", session.Name, "binding", key.String(), "error", err)
		return nil, fmt.Errorf("fetch debug session binding %s: %w", key.String(), err)
	}
	a.bindingApprovers[key] = binding.Spec.Approvers
	return binding.Spec.Approvers, nil
}

func (a *debugSessionReadAuthorizer) readApproversFromTemplate(ctx context.Context, session *breakglassv1alpha1.DebugSession) (*breakglassv1alpha1.DebugSessionApprovers, error) {
	templateRef := session.Spec.TemplateRef
	if templateRef == "" {
		return nil, nil
	}
	if approvers, ok := a.templateApprovers[templateRef]; ok {
		return approvers, nil
	}

	template := &breakglassv1alpha1.DebugSessionTemplate{}
	if err := a.controller.reader().Get(ctx, ctrlclient.ObjectKey{Name: templateRef}, template); err != nil {
		if !apierrors.IsNotFound(err) {
			a.controller.log.Warnw("Could not fetch template while checking debug session read authorization",
				"session", session.Name, "template", templateRef, "error", err)
			return nil, fmt.Errorf("fetch debug session template %s: %w", templateRef, err)
		}
		a.templateApprovers[templateRef] = nil
		return nil, nil
	}
	a.templateApprovers[templateRef] = template.Spec.Approvers
	return template.Spec.Approvers, nil
}

func debugSessionApproversConfigured(approvers *breakglassv1alpha1.DebugSessionApprovers) bool {
	return approvers != nil && (len(approvers.Users) > 0 || len(approvers.Groups) > 0)
}

func effectiveDebugRequestReasonConfig(template *breakglassv1alpha1.DebugSessionTemplate, binding *breakglassv1alpha1.DebugSessionClusterBinding) *breakglassv1alpha1.DebugRequestReasonConfig {
	if binding != nil && binding.Spec.RequestReason != nil {
		return binding.Spec.RequestReason
	}
	if template != nil {
		return template.Spec.RequestReason
	}
	return nil
}

func effectiveDebugApprovalReasonConfig(template *breakglassv1alpha1.DebugSessionTemplate, binding *breakglassv1alpha1.DebugSessionClusterBinding) *breakglassv1alpha1.DebugApprovalReasonConfig {
	if binding != nil && binding.Spec.ApprovalReason != nil {
		return binding.Spec.ApprovalReason
	}
	if template != nil {
		return template.Spec.ApprovalReason
	}
	return nil
}

func validateDebugRequestReason(reason string, cfg *breakglassv1alpha1.DebugRequestReasonConfig) error {
	if cfg == nil {
		return nil
	}
	reason = strings.TrimSpace(reason)
	if cfg.Mandatory && reason == "" {
		return errors.New("missing required request reason")
	}
	return validateDebugReasonLength(reason, cfg.MinLength, cfg.MaxLength)
}

func validateDebugApprovalReason(reason string, cfg *breakglassv1alpha1.DebugApprovalReasonConfig, rejection bool) error {
	if cfg == nil {
		return nil
	}
	reason = strings.TrimSpace(reason)
	required := cfg.Mandatory || (rejection && cfg.MandatoryForRejection)
	if required && reason == "" {
		if rejection {
			return errors.New("missing required rejection reason")
		}
		return errors.New("missing required approval reason")
	}
	return validateDebugReasonLength(reason, cfg.MinLength, 0)
}

func validateDebugReasonLength(reason string, minLength, maxLength int32) error {
	if reason == "" {
		return nil
	}
	reasonLength := len([]rune(reason))
	if minLength > 0 && reasonLength < int(minLength) {
		return fmt.Errorf("reason must be at least %d characters", minLength)
	}
	if maxLength > 0 && reasonLength > int(maxLength) {
		return fmt.Errorf("reason must be at most %d characters", maxLength)
	}
	return nil
}

// AuthorizeArtifactCollection returns the exact active session only to a
// participant who may operate its debug resources. Read-only approvers do not
// gain permission to start collectors.
func (c *DebugSessionAPIController) AuthorizeArtifactCollection(ctx *gin.Context, namespace, name string) (*breakglassv1alpha1.DebugSession, error) {
	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		return nil, errors.New("artifact requester is unauthenticated")
	}
	session, err := c.getDebugSessionByName(ctx.Request.Context(), name, namespace)
	if err != nil {
		return nil, err
	}
	if session.UID == "" || session.Status.ExpiresAt == nil || session.Annotations[quotas.AdmissionAnnotation] == quotas.Pending || !session.DeletionTimestamp.IsZero() || session.Status.State != breakglassv1alpha1.DebugSessionStateActive || isDebugSessionExpired(session, time.Now()) || !c.canUserOperateDebugResources(session, identity) {
		return nil, errors.New("artifact collection is forbidden")
	}
	return session, nil
}

// publicDebugSession omits controller-only data from API responses.
func publicDebugSession(session *breakglassv1alpha1.DebugSession) breakglassv1alpha1.DebugSession {
	public := session.DeepCopy()
	public.Status.ResolvedTemplateVariablePolicy = nil
	public.Status.AuthenticatedUserGroups = nil
	public.Status.AuthenticatedUserGroupsCaptured = false
	if public.Status.ResolvedTemplate != nil && public.Status.ResolvedTemplate.Audit != nil {
		public.Status.ResolvedTemplate.Audit.Destinations = nil
	}
	return *public
}
