package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/impersonation"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/policy"
	"github.com/telekom/k8s-breakglass/pkg/system"
	sharedpatch "github.com/telekom/t-caas-go-library/pkg/patch"
	"github.com/telekom/t-caas-go-library/pkg/remoteclient"
)

// authorizeState holds mutable state accumulated across the phases of handleAuthorize.
// Each helper reads/writes fields on this struct instead of passing many parameters.
type authorizeState struct {
	// Immutable inputs
	startTime   time.Time
	clusterName string
	// clusterLabel is the Prometheus label value for this request's cluster.
	//
	// clusterName is the raw :cluster_name route parameter. Using it verbatim as a
	// label lets a remote caller create a new time series per request, and
	// Prometheus never reclaims series, so the heap grows without bound. Format
	// validation alone does not fix that — an attacker can vary syntactically
	// valid names indefinitely.
	//
	// So the label starts as a fixed placeholder (see metrics.SafeClusterLabel) and
	// is promoted to the real cluster name only once resolveClusterConfig has
	// matched it to a registered ClusterConfig. Cardinality is therefore bounded by
	// the number of registered clusters plus three placeholders.
	//
	// Use clusterLabel for metrics; use clusterName for logs and user-facing
	// messages, which are not cardinality-sensitive.
	clusterLabel string
	ctx          context.Context //nolint:containedctx // request-scoped context: authorizeState is created per HTTP request and passed to private helpers; storing ctx here avoids threading it through every helper signature while keeping it out of global state
	reqLog       *zap.SugaredLogger
	phases       *SARPhaseTracker

	// requestCounted guards the WebhookSARRequests counter so it is incremented
	// exactly once per request. See countRequest.
	requestCounted bool

	// Parsed request
	sar authorizationv1.SubjectAccessReview

	// Cluster context
	clusterCfg  *breakglassv1alpha1.ClusterConfig
	issuer      string
	idpName     string
	idpLookupOK bool

	// Session context
	groups        []string
	sessions      []breakglassv1alpha1.BreakglassSession
	idpMismatches []breakglassv1alpha1.BreakglassSession
	tenant        string

	// Impersonation context, non-nil only when the SAR concerns impersonation
	// (legacy `impersonate` or a constrained `impersonate:` / `impersonate-on:`
	// verb). Nil for every ordinary request, which is the overwhelming majority.
	impersonation *impersonation.Request
	// impersonationWarnedLegacy records that the spoke's legacyFallback policy is
	// Warn and this request used the legacy path.
	impersonationWarnedLegacy bool

	// Decision state (filled progressively)
	allowed                bool
	allowSource            string // "rbac" | "session" | "debug-session"
	allowDetail            string
	debugSessionNamespace  string
	debugSessionName       string
	debugSessionUID        string
	debugSessionLookupDone bool
	debugSessionCandidate  *breakglassv1alpha1.DebugSession
	debugSessionReason     string
	allowedSession         *sessionAuthorizationCandidate
	allowedSessions        []sessionAuthorizationCandidate
	sessionDerivedRBAC     bool
	auditTarget            audit.Target
	// sessionActivity fields are populated during authorization but recorded only
	// after the final live authorization fence has passed.
	sessionActivityName  string
	sessionActivityGroup string
	reason               string
	escals               []breakglassv1alpha1.BreakglassEscalation
	sessionSARSkipErr    error
}

type sessionAuthorizationCandidate struct {
	namespace            string
	name                 string
	uid                  string
	user                 string
	cluster              string
	grantedGroup         string
	identityProviderName string
}

// countRequest increments the SAR request counter, at most once per request.
//
// WebhookSARRequests is a Counter, so unlike the duration/decision metrics its
// label cannot be corrected after the fact: whatever value is used at increment
// time is the value that series keeps forever. Incrementing it in
// parseSARRequest — before resolveClusterConfig has run — would therefore count
// every request, including those for perfectly well-known clusters, under the
// "_unresolved" placeholder and permanently break per-cluster request counting.
//
// So the increment is deferred until the cluster label is final: the resolved
// cluster name once the ClusterConfig lookup succeeds, or the appropriate
// placeholder when the request never gets that far (malformed body, unknown
// cluster). Cardinality is unaffected — the label value is bounded either way.
func (s *authorizeState) countRequest() {
	if s.requestCounted {
		return
	}
	s.requestCounted = true
	metrics.WebhookSARRequests.WithLabelValues(s.clusterLabel).Inc()
}

// parseSARRequest reads the request body, unmarshals the SubjectAccessReview, and
// initialises the authorizeState. Returns (state, ok); writes HTTP status on failure.
func (wc *WebhookController) parseSARRequest(c *gin.Context) (*authorizeState, bool) {
	clusterName := c.Param("cluster_name")
	s := &authorizeState{
		startTime:    time.Now(),
		clusterName:  clusterName,
		clusterLabel: metrics.SafeClusterLabel(clusterName),
		ctx:          c.Request.Context(),
	}
	wc.log.With("cluster", s.clusterName).Debug("Processing authorization request for cluster")

	s.phases = NewSARPhaseTracker(s.clusterName, wc.log)
	s.phases.StartPhase() // Start parse phase

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSARBodySize)
	bodyBytes, rerr := io.ReadAll(c.Request.Body)
	if rerr != nil {
		var maxErr *http.MaxBytesError
		if errors.As(rerr, &maxErr) {
			wc.log.With("error", rerr.Error()).Warn("SubjectAccessReview body too large")
			s.countRequest() // Never reaches cluster resolution; count under the placeholder.
			c.Status(http.StatusRequestEntityTooLarge)
			return nil, false
		}
		wc.log.With("error", rerr.Error()).Error("Failed to read request body for SubjectAccessReview")
		s.countRequest()
		c.Status(http.StatusUnprocessableEntity)
		return nil, false
	}
	// restore body for potential downstream reads (not strictly needed here)
	c.Request.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	// Log raw request body at debug (truncate to 8KB to avoid huge logs)
	s.reqLog = system.GetReqLogger(c, wc.log)
	s.reqLog = system.EnrichReqLoggerWithAuth(c, s.reqLog)
	s.reqLog.Debugw("SubjectAccessReview request received", "bodySize", len(bodyBytes))

	// Now that we have an enriched request logger, record handler entry with cluster
	s.reqLog.Debugw("handleAuthorize entered", "cluster", s.clusterName)

	if err := json.Unmarshal(bodyBytes, &s.sar); err != nil {
		s.reqLog.With("error", err.Error()).Errorw("Failed to decode SubjectAccessReview body", "bodySize", len(bodyBytes))
		s.countRequest()
		c.Status(http.StatusUnprocessableEntity)
		return nil, false
	}
	s.phases.EndPhase(PhaseParse) // End parse phase

	s.reqLog.Debug("Received SubjectAccessReview")
	s.reqLog.Infow("Processing authorization",
		"username", s.sar.Spec.User,
		"groupsRequestedCount", len(s.sar.Spec.Groups))
	return s, true
}

// resolveClusterConfig loads the ClusterConfig for the target cluster.
// Returns ok=false if the cluster is not registered or on internal error.
func (wc *WebhookController) resolveClusterConfig(c *gin.Context, s *authorizeState) bool {
	s.phases.StartPhase() // Start cluster_config phase
	if wc.ccProvider != nil {
		cfg, cfgErr := wc.getClusterConfigAcrossNamespaces(s.ctx, s.clusterName)
		if cfgErr != nil {
			if errors.Is(cfgErr, cluster.ErrClusterConfigNotFound) {
				actionSummary := summarizeAction(&s.sar)
				reason := fmt.Sprintf(
					"Cluster %q is not registered with Breakglass, so %s cannot be authorized yet. "+
						"Ask your platform administrators to onboard the cluster or choose one of the onboarded clusters.",
					s.clusterName, actionSummary)
				reason = wc.finalizeReason(reason, false, s.clusterName)
				s.countRequest() // Cluster is not registered: the placeholder label is final.
				metrics.WebhookSARDenied.WithLabelValues(s.clusterLabel).Inc()
				metrics.WebhookSARDuration.WithLabelValues(s.clusterLabel, "denied").
					Observe(time.Since(s.startTime).Seconds())
				if s.sar.Spec.ResourceAttributes != nil {
					metrics.WebhookSARDecisions.WithLabelValues(
						s.clusterLabel, "denied", "cluster-missing").Inc()
				}
				s.reqLog.Warnw("Cluster not registered for Breakglass", "cluster", s.clusterName)
				c.JSON(http.StatusOK, &SubjectAccessReviewResponse{
					ApiVersion: s.sar.APIVersion,
					Kind:       s.sar.Kind,
					Status: SubjectAccessReviewResponseStatus{
						Allowed: false,
						Reason:  reason,
					},
				})
				return false
			}
			s.reqLog.With("error", cfgErr.Error()).Error("Failed to load ClusterConfig for SAR validation")
			s.countRequest()
			c.Status(http.StatusInternalServerError)
			return false
		}
		s.clusterCfg = cfg

		// The cluster is registered, so its name is operator-controlled and bounded:
		// promote the metric label from the placeholder to the real name. Every
		// metric emitted from here on is attributed to the actual cluster.
		s.clusterLabel = metrics.ResolvedClusterLabel(s.clusterName)
		s.phases.setClusterLabel(s.clusterLabel)
	}

	// The label is now final for the rest of the request, so the request counter
	// can be attributed to the real cluster.
	s.countRequest()

	s.phases.EndPhase(PhaseClusterConfig) // End cluster_config phase
	return true
}

// logSARAction emits structured logging and metrics for the requested API action
// and extracts the OIDC issuer for multi-IDP session filtering.
func (wc *WebhookController) logSARAction(s *authorizeState) {
	// Emit the actual requested API action (from SAR) at Info level for observability.
	// This includes resource attributes (verb, group, resource, namespace, name, subresource)
	// or non-resource attributes (path, verb) when present.
	if s.sar.Spec.ResourceAttributes != nil {
		ra := s.sar.Spec.ResourceAttributes
		// Increment action-based request metric (omit name to reduce cardinality)

		// Build a small structured action for log ingestion systems
		action := map[string]string{
			"verb":        ra.Verb,
			"apiGroup":    ra.Group,
			"resource":    ra.Resource,
			"namespace":   ra.Namespace,
			"name":        ra.Name,
			"subresource": ra.Subresource,
		}
		s.reqLog.Infow("SubjectAccessReview requested action",
			"verb", ra.Verb,
			"apiGroup", ra.Group,
			"resource", ra.Resource,
			"namespace", ra.Namespace,
			"name", ra.Name,
			"subresource", ra.Subresource,
			"action", action,
		)
	} else if s.sar.Spec.NonResourceAttributes != nil {
		nra := s.sar.Spec.NonResourceAttributes

		action := map[string]string{
			"path": nra.Path,
			"verb": nra.Verb,
		}
		s.reqLog.Infow("SubjectAccessReview requested non-resource action",
			"path", nra.Path,
			"verb", nra.Verb,
			"action", action,
		)
	} else {
		s.reqLog.Infow("SubjectAccessReview contains no resource or non-resource attributes")
	}

	// Extract issuer from SAR for multi-IDP session filtering
	if s.sar.Spec.Extra != nil {
		issuerValues := s.sar.Spec.Extra["identity.t-caas.telekom.com/issuer"]
		if len(issuerValues) > 0 {
			s.issuer = issuerValues[0]
			s.reqLog.Debugw("Extracted issuer from SAR for session matching", "issuer", s.issuer)
		}
	}
}

// loadSessionsAndGroups retrieves user groups, active sessions, IDP mismatches,
// and tenant for the target cluster. Returns ok=false on internal error.
func (wc *WebhookController) loadSessionsAndGroups(c *gin.Context, s *authorizeState) bool {
	s.phases.StartPhase() // Start sessions phase
	var err error
	s.idpName, s.idpLookupOK = "", true
	if s.issuer != "" {
		s.idpName, s.idpLookupOK = wc.resolveIdentityProviderName(s.ctx, s.issuer, s.reqLog)
	}
	s.groups, s.sessions, s.idpMismatches, s.tenant, err = wc.getUserGroupsAndSessionsWithIDPInfo(
		s.ctx, s.sar.Spec.User, s.clusterName, s.issuer, s.clusterCfg)
	if err != nil {
		s.reqLog.With("error", err.Error()).Error("Failed to retrieve user groups for cluster")
		c.Status(http.StatusInternalServerError)
		return false
	}
	s.sessions, s.idpMismatches = filterSessionsForAuthorizationWithProvider(
		append(append([]breakglassv1alpha1.BreakglassSession{}, s.sessions...), s.idpMismatches...),
		s.issuer, s.idpName, s.idpLookupOK, time.Now(),
	)
	s.groups = grantedGroupsFromSessions(s.sessions)
	if len(s.sessions) > 0 || len(s.idpMismatches) > 0 {
		candidates := append(append([]breakglassv1alpha1.BreakglassSession{}, s.sessions...), s.idpMismatches...)
		if refreshed, ok, refreshErr := wc.sesManager.RefreshClusterUserBreakglassSessionsWithCached(
			s.ctx, s.clusterName, s.sar.Spec.User, candidates,
		); refreshErr == nil && ok {
			s.sessions, s.idpMismatches = filterSessionsForAuthorizationWithProvider(
				refreshed, s.issuer, s.idpName, s.idpLookupOK, time.Now(),
			)
			s.groups = grantedGroupsFromSessions(s.sessions)
		}
	}
	s.phases.EndPhase(PhaseSessions) // End sessions phase
	s.reqLog.With("groupCount", len(s.groups), "sessions", len(s.sessions),
		"tenant", s.tenant, "idpMismatches", len(s.idpMismatches)).
		Debug("Retrieved user groups for cluster")
	return true
}

// checkEarlyDebugSession checks if a pod operation is allowed by a debug session
// before deny-policy evaluation. Returns handled=true if an allow response was written.
// This must be checked BEFORE deny policy evaluation to ensure debug sessions work correctly.
// Supports named pod GET preflights and configured exec, attach, portforward, and log subresources.
func (wc *WebhookController) checkEarlyDebugSession(c *gin.Context, s *authorizeState) bool {
	s.phases.StartPhase() // Start debug_session phase (may be brief if no check needed)
	if s.sar.Spec.ResourceAttributes != nil {
		ra := s.sar.Spec.ResourceAttributes
		if isDebugSessionPodRequest(ra) {
			if debugSession, debugReason := wc.findDebugSessionAccessForAuthorizeState(s, ra); debugSession != nil {
				if terminalRecordingRequired(debugSession, ra.Subresource) {
					s.allowed = false
					s.reason = debugReason
					s.debugSessionNamespace = debugSession.Namespace
					s.debugSessionName = debugSession.Name
					s.debugSessionUID = string(debugSession.UID)
					s.phases.EndPhase(PhaseDebugSession)
					return true
				}
				s.allowed = true
				s.allowSource = "debug-session"
				s.allowDetail = fmt.Sprintf("session=%s", debugSession.Name)
				s.reason = debugReason
				s.debugSessionNamespace = debugSession.Namespace
				s.debugSessionName = debugSession.Name
				s.debugSessionUID = string(debugSession.UID)
				s.phases.EndPhase(PhaseDebugSession) // End debug_session phase
				s.phases.LogSummary()                // Log timing summary
				s.reqLog.Infow("Debug session authorizing pod operation (bypassing deny policies)",
					"session", debugSession.Name, "pod", ra.Name,
					"namespace", ra.Namespace, "operation", debugSessionPodOperation(ra))
				return true
			}
		}
	}
	s.phases.EndPhase(PhaseDebugSession) // End debug_session phase (even if no early return)
	return false
}

func (wc *WebhookController) findDebugSessionAccessForAuthorizeState(s *authorizeState, ra *authorizationv1.ResourceAttributes) (*breakglassv1alpha1.DebugSession, string) {
	if s.debugSessionLookupDone {
		return s.debugSessionCandidate, s.debugSessionReason
	}
	s.debugSessionLookupDone = true
	namespace := ""
	if s.clusterCfg != nil {
		namespace = s.clusterCfg.Namespace
	}
	s.debugSessionCandidate, s.debugSessionReason = wc.findDebugSessionAccessForProviderInNamespace(
		s.ctx, s.sar.Spec.User, s.clusterName, s.issuer, s.idpName, s.idpLookupOK,
		namespace, ra, s.reqLog)
	return s.debugSessionCandidate, s.debugSessionReason
}

// evaluateDenyPolicies runs global and per-session deny-policy evaluation.
// Returns handled=true if a deny response was written.
func (wc *WebhookController) evaluateDenyPolicies(c *gin.Context, s *authorizeState) bool {
	s.phases.StartPhase() // Start deny_policy phase
	if s.sar.Spec.ResourceAttributes == nil {
		s.phases.EndPhase(PhaseDenyPolicy)
		return false
	}
	ra := s.sar.Spec.ResourceAttributes

	// Get PodSecurityOverrides from user's active session escalation (if any)
	podSecurityOverrides := wc.getPodSecurityOverridesFromSessions(s.ctx, s.sessions, s.reqLog)
	podSecurityOverrideApproved := podSecurityOverrides != nil

	act := policy.Action{
		Verb:                        ra.Verb,
		APIGroup:                    ra.Group,
		Resource:                    ra.Resource,
		Namespace:                   ra.Namespace,
		Name:                        ra.Name,
		Subresource:                 ra.Subresource,
		ClusterID:                   s.clusterName,
		Tenant:                      s.tenant,
		PodSecurityOverrides:        podSecurityOverrides,
		PodSecurityOverrideApproved: podSecurityOverrideApproved,
	}

	// Share one live lookup across global and session selectors, never across requests.
	var loadLabels func() (map[string]string, error)
	if act.Namespace != "" {
		loadLabels = sync.OnceValues(func() (map[string]string, error) {
			labels, err := wc.fetchNamespaceLabels(s.ctx, s.clusterName, ra.Namespace)
			if err != nil {
				s.reqLog.Debugw("Failed to fetch namespace labels for DenyPolicy evaluation",
					"error", err.Error(), "namespace", ra.Namespace)
			}
			return labels, err
		})
	}

	// Fetch pod spec for exec/attach/portforward requests to enable security evaluation
	if act.Resource == "pods" && isExecSubresource(act.Subresource) && act.Name != "" {
		pod, err := wc.fetchPodFromCluster(s.ctx, s.clusterName, act.Namespace, act.Name)
		if err != nil {
			s.reqLog.Warnw("Failed to fetch pod for security evaluation",
				"error", err.Error(), "pod", act.Name, "namespace", act.Namespace)
			// Pod will be nil; policy failMode determines behavior
		} else {
			act.Pod = pod
			s.reqLog.Debugw("Fetched pod for security evaluation",
				"pod", pod.Name, "namespace", pod.Namespace)
		}
	}

	// Global deny-policy evaluation
	if denied, pol, podSecResult, derr := wc.denyEval.MatchWithNamespaceLabels(s.ctx, act, loadLabels); derr != nil {
		s.reqLog.With("error", derr.Error(), "action", act).Error("deny evaluation error")
		return wc.denyPolicyEvaluationFailure(c, s, act, "global", derr)
	} else {
		// Emit pod security audit event if we have a result
		if podSecResult != nil {
			wc.emitPodSecurityAudit(s.ctx, s.sar.Spec.User, s.groups, s.clusterName, &s.sar, pol, podSecResult)
		}
		if denied {
			// Log detailed rejection info at INFO level for observability
			s.reqLog.Infow("Request denied by global/cluster DenyPolicy",
				"policy", pol,
				"verb", act.Verb,
				"apiGroup", act.APIGroup,
				"resource", act.Resource,
				"namespace", act.Namespace,
				"resourceName", act.Name,
				"subresource", act.Subresource,
				"cluster", s.clusterName,
				"tenant", s.tenant,
				"username", s.sar.Spec.User,
				"activeSessions", len(s.sessions),
			)
			// Emit denied metric for global policy short-circuit
			metrics.WebhookSARDenied.WithLabelValues(s.clusterLabel).Inc()
			metrics.WebhookSARDecisions.WithLabelValues(
				s.clusterLabel, "denied", "global").Inc()
			metrics.WebhookSARDuration.WithLabelValues(s.clusterLabel, "denied").
				Observe(time.Since(s.startTime).Seconds())
			s.reqLog.Debugw("Global denyEval matched", "policy", pol, "action", act)

			// Emit audit event for policy denial
			wc.emitPolicyDenialAudit(s.ctx, s.sar.Spec.User, s.groups, s.clusterName, &s.sar, pol, "global")

			reason := wc.buildDenyPolicyReason(s, pol)
			s.phases.EndPhase(PhaseDenyPolicy)
			s.phases.LogSummary()
			c.JSON(http.StatusOK, &SubjectAccessReviewResponse{
				ApiVersion: s.sar.APIVersion,
				Kind:       s.sar.Kind,
				Status:     SubjectAccessReviewResponseStatus{Allowed: false, Reason: reason},
			})
			return true
		}
	}

	// Session-scoped deny-policy evaluation
	for _, sess := range s.sessions {
		act.Session = sess.Name
		if denied, pol, podSecResult, derr := wc.denyEval.MatchWithNamespaceLabels(s.ctx, act, loadLabels); derr != nil {
			s.reqLog.With("error", derr.Error(), "session", sess.Name, "action", act).
				Error("deny evaluation error for session")
			return wc.denyPolicyEvaluationFailure(c, s, act, "session", derr)
		} else {
			// Emit pod security audit event if we have a result
			if podSecResult != nil {
				wc.emitPodSecurityAudit(s.ctx, s.sar.Spec.User, s.groups, s.clusterName, &s.sar, pol, podSecResult)
			}
			if denied {
				// Log detailed rejection info at INFO level for observability
				s.reqLog.Infow("Request denied by session-scoped DenyPolicy",
					"policy", pol,
					"session", sess.Name,
					"sessionGroup", system.RedactGroupName(sess.Spec.GrantedGroup),
					"verb", act.Verb,
					"apiGroup", act.APIGroup,
					"resource", act.Resource,
					"namespace", act.Namespace,
					"resourceName", act.Name,
					"subresource", act.Subresource,
					"cluster", s.clusterName,
					"username", s.sar.Spec.User,
				)
				// Emit denied metric for session-scoped policy short-circuit
				metrics.WebhookSARDenied.WithLabelValues(s.clusterLabel).Inc()
				metrics.WebhookSARDecisions.WithLabelValues(
					s.clusterLabel, "denied", "session").Inc()
				metrics.WebhookSARDuration.WithLabelValues(s.clusterLabel, "denied").
					Observe(time.Since(s.startTime).Seconds())
				s.reqLog.Debugw("Session denyEval matched", "policy", pol, "session", sess.Name, "action", act)

				// Emit audit event for session-scoped policy denial
				wc.emitPolicyDenialAudit(s.ctx, s.sar.Spec.User, s.groups, s.clusterName, &s.sar, pol, "session:"+sess.Name)

				reason := wc.buildDenyPolicyReason(s, pol)
				s.phases.EndPhase(PhaseDenyPolicy) // End deny_policy phase (early exit)
				s.phases.LogSummary()              // Log timing summary
				c.JSON(http.StatusOK, &SubjectAccessReviewResponse{
					ApiVersion: s.sar.APIVersion,
					Kind:       s.sar.Kind,
					Status:     SubjectAccessReviewResponseStatus{Allowed: false, Reason: reason},
				})
				return true
			}
		}
	}

	s.phases.EndPhase(PhaseDenyPolicy) // End deny_policy phase
	return false
}

func (wc *WebhookController) denyPolicyEvaluationFailure(
	c *gin.Context,
	s *authorizeState,
	act policy.Action,
	scope string,
	err error,
) bool {
	s.reqLog.With("error", err.Error(), "scope", scope, "action", act).
		Error("deny policy evaluation failed closed")
	metrics.WebhookSARDenied.WithLabelValues(s.clusterLabel).Inc()
	metrics.WebhookSARDecisions.WithLabelValues(
		s.clusterLabel, "denied", "policy-error").Inc()
	metrics.WebhookSARDuration.WithLabelValues(s.clusterLabel, "denied").
		Observe(time.Since(s.startTime).Seconds())

	reason := wc.finalizeReason("DenyPolicy evaluation failed; request denied fail-closed", false, s.clusterName)
	s.phases.EndPhase(PhaseDenyPolicy)
	s.phases.LogSummary()
	c.JSON(http.StatusOK, &SubjectAccessReviewResponse{
		ApiVersion: s.sar.APIVersion,
		Kind:       s.sar.Kind,
		Status:     SubjectAccessReviewResponseStatus{Allowed: false, Reason: reason},
	})
	return true
}

// buildDenyPolicyReason constructs the deny reason including escalation availability and IDP hint.
func (wc *WebhookController) buildDenyPolicyReason(s *authorizeState, pol string) string {
	// Determine if any escalation paths exist for this user (use groups from sessions plus system:authenticated)
	uniqueGroups := append([]string{}, s.groups...)
	uniqueGroups = append(uniqueGroups, "system:authenticated")
	ug := dedupeStrings(uniqueGroups)
	escals, eerr := wc.escalManager.GetClusterGroupBreakglassEscalations(s.ctx, s.clusterName, ug)
	count := 0
	if eerr != nil {
		s.reqLog.With("error", eerr.Error()).Error("Failed to count escalations for deny response")
	} else {
		count = len(escals)
	}

	var reason string
	if count > 0 {
		reason = fmt.Sprintf("Denied by policy %s; %d breakglass escalation(s) available", pol, count)
	} else {
		reason = fmt.Sprintf("Denied by policy %s; No breakglass flow available for your user", pol)
	}
	// Add IDP hint if available
	if hint := wc.getIDPHintFromIssuer(s.ctx, &s.sar, s.reqLog); hint != "" {
		reason = fmt.Sprintf("%s %s", reason, hint)
	}
	return wc.finalizeReason(reason, false, s.clusterName)
}

// performRBACCheck runs the standard RBAC check against the target cluster.
// Returns ok=false on fatal internal error.
func (wc *WebhookController) performRBACCheck(c *gin.Context, s *authorizeState) bool {
	// Perform standard RBAC check against target cluster (not hub) using its kubeconfig
	s.phases.StartPhase() // Start rbac_check phase
	var clients *cluster.WebhookClients
	var rbacConfig *rest.Config
	var rerr error
	// Log input to RBAC check for easier debugging
	s.reqLog.Debugw("Invoking RBAC canDoFn",
		"groupCount", len(s.groups), "resourceAttributes", s.sar.Spec.ResourceAttributes,
		"cluster", s.clusterName)

	if wc.ccProvider != nil {
		if wc.canDoFn != nil {
			rbacConfig, rerr = wc.ccProvider.GetRESTConfig(s.ctx, s.clusterName)
		} else {
			clients, rerr = wc.ccProvider.GetWebhookClients(s.ctx, s.clusterName)
		}
		if rerr != nil && !errors.Is(rerr, cluster.ErrWebhookClientBuild) {
			// downgrade to info; this will commonly happen if RBAC does not yet allow clusterconfig get
			s.reqLog.With("error", rerr).Info(
				"Failed to get REST config for standard RBAC check; using legacy fallback")
			// Record that session SAR checks will be skipped because we couldn't load REST config
			s.sessionSARSkipErr = rerr
		}
	}
	check := func(groups []string) (bool, error) {
		if wc.canDoFn != nil {
			return wc.canDoFn(s.ctx, rbacConfig, groups, s.sar, s.clusterName)
		}
		if errors.Is(rerr, cluster.ErrWebhookClientBuild) {
			return false, rerr
		}
		allowed, err := breakglass.CanGroupsDoWithClients(s.ctx, clients, groups, s.sar, s.clusterName, s.clusterCfg)
		if !errors.Is(err, remoteclient.ErrSuperseded) || s.ctx.Err() != nil {
			return allowed, err
		}
		// A privileged refresh can replace even an unchanged client. Retry
		// once with fresh credentials, still bound to the original ClusterConfig.
		clients, err = wc.ccProvider.GetWebhookClients(s.ctx, s.clusterName)
		if err != nil {
			return false, err
		}
		return breakglass.CanGroupsDoWithClients(s.ctx, clients, groups, s.sar, s.clusterName, s.clusterCfg)
	}
	can, rbacErr := check(s.groups)
	s.phases.EndPhase(PhaseRBAC) // End rbac_check phase

	if rbacErr != nil {
		msg := rbacErr.Error()
		// Treat missing rest config or legacy context absence as denial (not internal error).
		// Also treat authorization/impersonation errors as denial - this happens when using
		// OIDC-authenticated ClusterConfigs where the service account may lack impersonation
		// permissions on the target cluster. In these cases, we should fall through to
		// session-based authorization rather than returning an internal server error.
		if msg == "rest config is nil" ||
			strings.Contains(msg, "does not exist") ||
			strings.Contains(msg, "no such file") ||
			strings.Contains(msg, "is forbidden") ||
			strings.Contains(msg, "cannot impersonate") ||
			strings.Contains(msg, "Forbidden") {
			s.reqLog.With("error", rbacErr).Warn(
				"RBAC check failed (infrastructure unavailable or forbidden); treating as denied and falling through to session-based authorization")
			can = false
		} else {
			s.reqLog.With("error", rbacErr).Error("RBAC canDoFn error")
			c.Status(http.StatusInternalServerError)
			return false
		}
	}
	s.reqLog.Debugw("RBAC check result", "allowed", can, "groupCount", len(s.groups))

	if can {
		// The synthetic probe receives only active-session granted groups. A
		// positive result with such groups is therefore session-derived and must
		// pass the final live fence. Ordinary user/OIDC RBAC is evaluated by the
		// apiserver before this webhook and does not enter this path.
		s.sessionDerivedRBAC = len(s.sessions) > 0
		if s.sessionDerivedRBAC {
			// The aggregate probe may combine groups from several sessions. Attribute
			// the positive result to a session before the final fence so an unrelated
			// expired session does not revoke a still-valid grant. If no individual
			// session group reproduces the result (for example, a role requires a
			// combination of groups), leave the candidate unset and conservatively
			// require every contributing session to remain live.
			for i := range s.sessions {
				session := &s.sessions[i]
				if session.Spec.GrantedGroup == "" {
					continue
				}
				// A successful probe with exactly this group already proves attribution.
				if len(s.groups) != 1 || s.groups[0] != session.Spec.GrantedGroup {
					individual, individualErr := check([]string{session.Spec.GrantedGroup})
					if individualErr != nil || !individual {
						continue
					}
				}
				s.allowedSessions = append(s.allowedSessions, sessionAuthorizationCandidate{
					namespace: session.Namespace, name: session.Name, uid: string(session.UID),
					user: session.Spec.User, cluster: session.Spec.Cluster, grantedGroup: session.Spec.GrantedGroup,
					identityProviderName: session.Spec.IdentityProviderName,
				})
			}
			if len(s.allowedSessions) > 0 {
				s.allowedSession = &s.allowedSessions[0]
			}
		}
		s.reqLog.Info("User authorized through regular RBAC permissions")
		s.allowed = true
		s.allowSource = "rbac"
		s.allowDetail = fmt.Sprintf("groupCount=%d", len(s.groups))
	}
	return true
}

// resolveSessionAuthorization performs session-based authorization, debug-session fallback,
// and escalation discovery when RBAC denied the request. Returns ok=false on fatal error.
func (wc *WebhookController) resolveSessionAuthorization(c *gin.Context, s *authorizeState) bool {
	username := s.sar.Spec.User
	s.reqLog.Debug("User not authorized through regular RBAC, checking for breakglass escalations")

	// Session SAR checks: attempt authorization impersonating each granted group via admin kubeconfig.
	// This handles both resource and non-resource attributes.
	s.phases.StartPhase() // Start session_sars phase
	if len(s.sessions) > 0 && wc.ccProvider != nil && (s.sar.Spec.ResourceAttributes != nil || s.sar.Spec.NonResourceAttributes != nil) {
		if clients, err := wc.ccProvider.GetWebhookClients(s.ctx, s.clusterName); err != nil {
			s.reqLog.With("error", err.Error()).Warn(
				"Unable to load target cluster rest.Config for SAR; skipping session SAR checks")
			// mark that we skipped session SAR checks for diagnostics
			s.sessionSARSkipErr = err
		} else if allowedSession, grp, sesName, impersonated, candidates := wc.authorizeViaSessionsWithCandidates(
			s.ctx, clients.Authorization.SubjectAccessReviews(), s.sessions, s.sar, s.clusterName, s.reqLog); allowedSession {
			s.reqLog.With("sessionGroup", system.RedactGroupName(grp), "session", sesName, "impersonationGroup", system.RedactGroupName(impersonated)).
				Debug("Authorized via breakglass session group on target cluster")
			s.allowed = true
			s.allowSource = "session"
			s.allowedSessions = candidates
			if len(s.allowedSessions) > 0 {
				s.allowedSession = &s.allowedSessions[0]
			}
			s.allowDetail = fmt.Sprintf("session=%s sessionGroup=%s impersonationGroup=%s", sesName, system.RedactGroupName(grp), system.RedactGroupName(impersonated))
			// Emit a single correlated info log showing the final accepted impersonated group for observability
			s.reqLog.Infow("Final accepted impersonated group",
				"username", username, "cluster", s.clusterName,
				"sessionGroup", system.RedactGroupName(grp), "session", sesName, "impersonationGroup", system.RedactGroupName(impersonated))

			// Defer session activity until sendAuthorizationResponse has passed the
			// final live expiry/revocation fence. A request that crosses the expiry
			// boundary must not create an allow-side effect.
			s.sessionActivityName = sesName
			s.sessionActivityGroup = grp
		}
	}
	s.phases.EndPhase(PhaseSessionSARs) // End session_sars phase

	// Debug session pod exec check: allow exec into debug pods if user is a session participant
	if !s.allowed && s.sar.Spec.ResourceAttributes != nil {
		ra := s.sar.Spec.ResourceAttributes
		if debugSession, debugReason := wc.findDebugSessionAccessForAuthorizeState(s, ra); debugSession != nil {
			if terminalRecordingRequired(debugSession, ra.Subresource) {
				s.allowed = false
				s.reason = debugReason
				s.debugSessionNamespace = debugSession.Namespace
				s.debugSessionName = debugSession.Name
				s.debugSessionUID = string(debugSession.UID)
				s.phases.EndPhase(PhaseSessionSARs)
				s.phases.LogSummary()
				wc.buildFinalReason(s)
				wc.sendAuthorizationResponse(c, s)
				return true
			}
			s.allowed = true
			s.allowSource = "debug-session"
			s.allowDetail = fmt.Sprintf("session=%s", debugSession.Name)
			s.reason = debugReason
			s.debugSessionNamespace = debugSession.Namespace
			s.debugSessionName = debugSession.Name
			s.debugSessionUID = string(debugSession.UID)
		}
	}

	// Get user groups from active sessions
	// Pass empty issuer string since we're just counting available escalations, not filtering by IDP
	s.phases.StartPhase() // Start escalations phase
	activeUserGroups, _, _, err := wc.getUserGroupsAndSessions(s.ctx, username, s.clusterName, "", s.clusterCfg)
	if err != nil {
		s.reqLog.With("error", err.Error()).Error("Failed to retrieve user groups for cluster")
		c.Status(http.StatusInternalServerError)
		return false
	}
	s.reqLog.With("activeUserGroupCount", len(activeUserGroups)).Debug("Retrieved user groups from active sessions")

	// Include groups from the incoming SAR (user's JWT/OIDC groups) so escalation discovery
	// works even when the user has no active session. Without this, users whose Keycloak groups
	// match an escalation's Allowed.Groups see zero available escalations and a misleading
	// "no breakglass path" message instead of the correct breakglass UI link.
	sarGroups := s.sar.Spec.Groups
	if len(sarGroups) > 0 && len(wc.config.Kubernetes.OIDCPrefixes) > 0 {
		sarGroups = breakglass.StripOIDCPrefixes(sarGroups, wc.config.Kubernetes.OIDCPrefixes)
	}

	// Add basic user groups that all authenticated users should have
	allUserGroups := append(activeUserGroups, sarGroups...)
	allUserGroups = append(allUserGroups, "system:authenticated")
	uniqueGroups := dedupeStrings(allUserGroups)
	s.reqLog.Debugw("Escalation lookup groups",
		"cluster", s.clusterName,
		"sessionGroupCount", len(activeUserGroups),
		"sarGroupCount", len(sarGroups),
		"totalUniqueGroupCount", len(uniqueGroups))

	// Check for group-based escalations
	var escalErr error
	s.escals, escalErr = wc.escalManager.GetClusterGroupBreakglassEscalations(s.ctx, s.clusterName, uniqueGroups)
	if escalErr != nil {
		s.reqLog.With("error", escalErr.Error()).Error("Failed to retrieve group escalations")
		c.Status(http.StatusInternalServerError)
		return false
	}
	s.reqLog.With("escalationsCount", len(s.escals)).Debug("Retrieved group-specific escalations")

	// Check for target group escalations if we have a specific group request
	var groupescals []breakglassv1alpha1.BreakglassEscalation
	// SECURITY FIX: Check if ResourceAttributes is not nil before accessing its fields
	if s.sar.Spec.ResourceAttributes != nil && s.sar.Spec.ResourceAttributes.Group != "" {
		var groupErr error
		groupescals, groupErr = wc.escalManager.GetClusterGroupTargetBreakglassEscalation(s.ctx,
			s.clusterName,
			uniqueGroups,
			s.sar.Spec.ResourceAttributes.Group,
		)
		if groupErr != nil {
			s.reqLog.With("error", groupErr.Error()).Error("Failed to retrieve target group escalations")
			c.Status(http.StatusInternalServerError)
			return false
		}
	}
	s.reqLog.With("groupEscalationsCount", len(groupescals)).Debug("Retrieved target group escalations")

	s.escals = append(s.escals, groupescals...)
	s.reqLog.With("totalEscalations", len(s.escals)).Debug("Total available escalation paths")

	// Filter escalations based on requestor's IDP (multi-IDP awareness)
	// If an escalation has AllowedIdentityProvidersForRequests, the requestor's IDP must be in that list
	matchedIDPName, lookupOK := s.idpName, s.idpLookupOK
	if matchedIDPName == "" && lookupOK && s.issuer == "" {
		lookupOK = true
	}
	var idpFilteredEscals []breakglassv1alpha1.BreakglassEscalation
	for _, esc := range s.escals {
		if wc.isRequestFromAllowedIDPResolved(s.issuer, matchedIDPName, lookupOK, &esc, s.reqLog) {
			idpFilteredEscals = append(idpFilteredEscals, esc)
		}
	}

	if len(idpFilteredEscals) < len(s.escals) {
		s.reqLog.Debugw("Escalations filtered by requestor IDP",
			"beforeFilter", len(s.escals), "afterFilter", len(idpFilteredEscals), "issuer", s.issuer)
	}
	s.escals = idpFilteredEscals
	s.phases.EndPhase(PhaseEscalations) // End escalations phase

	if len(s.escals) > 0 {
		s.reqLog.Debugw("Escalation paths available", "count", len(s.escals))
		// Only set the deny reason when the request was not already allowed
		// (session or debug-session checks may have allowed it earlier).
		if !s.allowed {
			s.reason = fmt.Sprintf(denyReasonMessage,
				wc.config.Frontend.BaseURL, url.QueryEscape(s.clusterName))
		}
	} else {
		s.reqLog.Debugw("No escalation paths for user", "username", username)
	}
	s.reqLog.With("escalationCount", len(s.escals)).Debug("Available escalation paths for user")
	return true
}

// buildFinalReason populates the positive reason for allowed decisions and appends
// diagnostic notes for denials (session SAR skip, IDP mismatch, IDP hint).
func (wc *WebhookController) buildFinalReason(s *authorizeState) {
	if s.allowed && s.reason == "" { // populate positive reason
		switch s.allowSource {
		case "rbac":
			s.reason = fmt.Sprintf("Allowed by RBAC (%s)", s.allowDetail)
		case "session":
			s.reason = fmt.Sprintf("Allowed by breakglass session (%s)", s.allowDetail)
		}
	}

	// If we denied the request but the user has active sessions and we were unable to
	// perform session SAR checks (for example because the cluster kubeconfig is
	// missing), append a helpful note so callers and users know why a valid session
	// didn't result in an allow decision.
	if !s.allowed && len(s.sessions) > 0 {
		// If we recorded a skip for session SAR checks, add a diagnostic note to the reason
		if s.sessionSARSkipErr != nil {
			metrics.WebhookSessionSARSSkipped.WithLabelValues(s.clusterLabel).Inc()
			// Collect session names and granted groups for the diagnostic message
			sessInfo := make([]string, 0, len(s.sessions))
			for _, sess := range s.sessions {
				sessInfo = append(sessInfo, sess.Name+"("+system.RedactGroupName(sess.Spec.GrantedGroup)+")")
			}
			diag := fmt.Sprintf(
				"Note: %d active breakglass session(s) found: %v. "+
					"Session-level authorization checks were skipped due to cluster validation error: %s. "+
					"If you believe you have valid access, ensure the platform has the cluster kubeconfig configured.",
				len(s.sessions), sessInfo, s.sessionSARSkipErr.Error())
			if s.reason == "" {
				s.reason = diag
			} else {
				s.reason = s.reason + " " + diag
			}
			// Also log this at info so admins see the mismatch between session state and SAR capabilities
			s.reqLog.With("sessionCount", len(sessInfo), "sessionDetails", sessInfo, "error", s.sessionSARSkipErr.Error()).
				Info("Active sessions present but unable to validate them against target cluster")
		}
	}

	// If we denied the request and there are sessions with IDP issuer mismatches,
	// provide a helpful error message indicating the user has sessions but from a different IDP
	if !s.allowed && len(s.idpMismatches) > 0 && s.issuer != "" {
		// Collect the IDPs from the mismatched sessions (show which IDP should have been used)
		idpSet := make(map[string]bool)
		for _, sess := range s.idpMismatches {
			if sess.Spec.IdentityProviderName != "" {
				idpSet[sess.Spec.IdentityProviderName] = true
			}
		}
		var idpNames []string
		for idp := range idpSet {
			idpNames = append(idpNames, idp)
		}

		if len(idpNames) > 0 {
			idpList := strings.Join(idpNames, ", ")
			diag := fmt.Sprintf(
				"Note: %d breakglass session(s) found but from different identity provider(s): %s. "+
					"Your current token is from a different identity provider. "+
					"For access with your current identity provider, open a new breakglass request.",
				len(s.idpMismatches), idpList)
			if s.reason == "" {
				s.reason = diag
			} else {
				s.reason = s.reason + " " + diag
			}
			// Log this at info level so admins can see IDP mismatches
			s.reqLog.With("currentIssuer", s.issuer,
				"sessionsWithMismatch", len(s.idpMismatches),
				"sessionIDPs", idpNames).
				Info("User has valid sessions but from different identity provider")
		}
	}

	// Add IDP hint to denial reasons (helps users understand which provider authenticated them)
	if !s.allowed {
		if hint := wc.getIDPHintFromIssuer(s.ctx, &s.sar, s.reqLog); hint != "" {
			if s.reason == "" {
				s.reason = hint
			} else {
				s.reason = fmt.Sprintf("%s %s", s.reason, hint)
			}
		}
	}

	// Ensure the reason always includes a helpful link to the breakglass UI
	s.reason = wc.finalizeReason(s.reason, s.allowed, s.clusterName)
}

// sendAuthorizationResponse emits final metrics, builds the SAR response, logs
// denial diagnostics, and writes the JSON response.
func (wc *WebhookController) sendAuthorizationResponse(c *gin.Context, s *authorizeState) {
	username := s.sar.Spec.User

	// Namespace-label enrichment may call the spoke API and block. Complete it
	// before the last live authorization fence so time spent enriching the audit
	// event can never consume the remaining lease after the allow decision.
	if wc.auditService != nil && wc.auditService.IsEnabled() {
		s.auditTarget, _, _, _ = wc.auditTargetFromSAR(s.ctx, s.clusterName, &s.sar)
	}

	sessionDerivedAllow := s.allowSource == "session" || (s.allowSource == "rbac" && s.sessionDerivedRBAC)
	if s.allowed && wc.ccProvider != nil && s.clusterCfg != nil && !wc.isClusterConfigStillActive(s.ctx, s.clusterCfg) {
		s.allowed = false
		s.allowSource = ""
		s.reason = wc.finalizeReason("Breakglass cluster configuration was removed or replaced before authorization completed", false, s.clusterName)
	}

	if s.allowed && s.allowSource == "debug-session" {
		var ra *authorizationv1.ResourceAttributes
		if s.sar.Spec.ResourceAttributes != nil {
			ra = s.sar.Spec.ResourceAttributes
		}
		if ok, reason := wc.liveDebugSessionAccessForProvider(s.ctx, username, s.issuer, s.idpName, s.idpLookupOK, s.clusterName, ra,
			s.debugSessionNamespace, s.debugSessionName, s.debugSessionUID); !ok {
			s.allowed = false
			s.allowSource = ""
			s.reason = wc.finalizeReason("Debug session expired, was revoked, or no longer authorizes this pod operation", false, s.clusterName)
		} else {
			s.reason = wc.finalizeReason(reason, true, s.clusterName)
		}
	}

	if s.allowed && sessionDerivedAllow {
		liveCandidates := wc.liveSessionAuthorizationCandidates(s.ctx, s.sessions, s.allowedSessions)
		if len(liveCandidates) == 0 {
			s.allowed = false
			s.allowSource = ""
			s.reason = wc.finalizeReason("Breakglass session expired or was revoked before authorization completed", false, s.clusterName)
		} else {
			s.allowedSessions = liveCandidates
			s.allowedSession = &s.allowedSessions[0]
		}
	}
	if s.allowed && s.allowSource == "debug-session" {
		ra := s.sar.Spec.ResourceAttributes
		if ok, reason := wc.liveDebugSessionAccessForProvider(s.ctx, username, s.issuer, s.idpName, s.idpLookupOK, s.clusterName, ra, s.debugSessionNamespace, s.debugSessionName, s.debugSessionUID); !ok {
			s.allowed = false
			s.allowSource = ""
			s.reason = wc.finalizeReason("Debug session expired, was revoked, or no longer authorizes this pod operation", false, s.clusterName)
		} else {
			s.reason = wc.finalizeReason(reason, true, s.clusterName)
		}
		if s.allowed && s.debugSessionIdleTrackingRequired() {
			// Take a live authorization fence before recording activity. The
			// status writer below has its own active/expiry and resource-version
			// checks; the decision is rechecked after that blocking write.
			if ok, reason := wc.liveDebugSessionAccessForProvider(s.ctx, username, s.issuer, s.idpName, s.idpLookupOK, s.clusterName, ra, s.debugSessionNamespace, s.debugSessionName, s.debugSessionUID); !ok {
				s.allowed = false
				s.allowSource = ""
				s.reason = wc.finalizeReason("Debug session expired, was revoked, or no longer authorizes this pod operation", false, s.clusterName)
			} else {
				s.reason = wc.finalizeReason(reason, true, s.clusterName)
			}
			if s.allowed {
				if err := wc.recordDebugSessionActivity(s.ctx, s.debugSessionNamespace, s.debugSessionName, types.UID(s.debugSessionUID)); err != nil {
					s.allowed = false
					s.allowSource = ""
					s.reason = wc.finalizeReason("Debug session activity could not be persisted before authorization completed", false, s.clusterName)
				} else if ok, reason := wc.liveDebugSessionAccessForProvider(s.ctx, username, s.issuer, s.idpName, s.idpLookupOK, s.clusterName, ra, s.debugSessionNamespace, s.debugSessionName, s.debugSessionUID); !ok {
					s.allowed = false
					s.allowSource = ""
					s.reason = wc.finalizeReason("Debug session expired, was revoked, or no longer authorizes this pod operation", false, s.clusterName)
				} else {
					s.reason = wc.finalizeReason(reason, true, s.clusterName)
				}
			}
		}
	}

	response := SubjectAccessReviewResponse{
		ApiVersion: s.sar.APIVersion,
		Kind:       s.sar.Kind,
		Status: SubjectAccessReviewResponseStatus{
			Allowed: s.allowed,
			Reason:  s.reason,
		},
	}
	// There must be no blocking work between the last live fence and writing the
	// response. Audit delivery and detailed logging happen after c.JSON has
	// committed the decision to the caller.
	if cidv, ok := c.Get("cid"); ok {
		if cidstr, ok2 := cidv.(string); ok2 && cidstr != "" {
			c.Writer.Header().Set("X-Request-ID", cidstr)
		}
	}
	c.JSON(http.StatusOK, &response)

	// All allow-side effects are deliberately after the final live fence and
	// response. This includes audit/impersonation accounting and idle activity.
	wc.noteImpersonationOutcome(s)
	if s.allowed && s.allowSource == "session" && s.sessionActivityName != "" {
		// If the first SAR winner expired during the request, attribute activity
		// to the first candidate that survived the final live fence instead.
		if len(s.allowedSessions) > 0 {
			s.sessionActivityName = s.allowedSessions[0].name
			s.sessionActivityGroup = s.allowedSessions[0].grantedGroup
		}
		wc.recordSessionActivity(s.sessions, s.sessionActivityName, s.clusterName, s.sessionActivityGroup)
	}

	if s.allowed {
		if s.allowSource == "session" {
			for _, candidate := range s.allowedSessions {
				metrics.WebhookSessionSARsAllowed.WithLabelValues(s.clusterName).Inc()
				if candidate.identityProviderName != "" {
					metrics.EscalationIDPAuthorizationChecks.WithLabelValues(candidate.grantedGroup, candidate.identityProviderName, "allowed").Inc()
				}
			}
		}
		metrics.WebhookSARAllowed.WithLabelValues(s.clusterLabel).Inc()
		// Emit action-based allow metrics only after the final live fence. This
		// prevents a session-derived RBAC result revoked during the request from
		// leaving a misleading positive metric.
		if s.sar.Spec.ResourceAttributes != nil && (s.allowSource == "session" || s.allowSource == "rbac") {
			metrics.WebhookSARDecisions.WithLabelValues(
				s.clusterLabel, "allowed", s.allowSource).Inc()
		}
		if s.sar.Spec.ResourceAttributes != nil && s.allowSource == "debug-session" {
			metrics.WebhookSARDecisions.WithLabelValues(
				s.clusterLabel, "allowed", "debug-session").Inc()
		}
	} else {
		metrics.WebhookSARDenied.WithLabelValues(s.clusterLabel).Inc()
		if s.sar.Spec.ResourceAttributes != nil {
			metrics.WebhookSARDecisions.WithLabelValues(
				s.clusterLabel, "denied", "final").Inc()
		}
	}

	s.reqLog.Debugw("Authorization decision",
		"allowed", s.allowed, "reason", s.reason,
		"sessionCount", len(s.sessions), "source", s.allowSource)

	// Log detailed denial summary at INFO level for easier debugging
	if !s.allowed {
		denialDetails := map[string]interface{}{
			"username":             username,
			"cluster":              s.clusterName,
			"activeSessions":       len(s.sessions),
			"idpMismatches":        len(s.idpMismatches),
			"escalationsAvailable": len(s.escals),
		}
		if s.sar.Spec.ResourceAttributes != nil {
			ra := s.sar.Spec.ResourceAttributes
			denialDetails["verb"] = ra.Verb
			denialDetails["apiGroup"] = ra.Group
			denialDetails["resource"] = ra.Resource
			denialDetails["namespace"] = ra.Namespace
			denialDetails["resourceName"] = ra.Name
			denialDetails["subresource"] = ra.Subresource
		}
		if s.sar.Spec.NonResourceAttributes != nil {
			nra := s.sar.Spec.NonResourceAttributes
			denialDetails["nonResourcePath"] = nra.Path
			denialDetails["nonResourceVerb"] = nra.Verb
		}
		if s.sessionSARSkipErr != nil {
			denialDetails["sessionSARSkipped"] = true
			denialDetails["sessionSARSkipReason"] = s.sessionSARSkipErr.Error()
		}
		// Collect session info for debugging
		if len(s.sessions) > 0 {
			sessNames := make([]string, len(s.sessions))
			for i, sess := range s.sessions {
				sessNames[i] = sess.Name + "(" + system.RedactGroupName(sess.Spec.GrantedGroup) + ")"
			}
			denialDetails["sessionDetails"] = sessNames
		}
		s.reqLog.Infow("SAR request DENIED - summary", "details", denialDetails, "finalReason", s.reason)
	}

	// Marshal response to log exact bytes sent to caller for debugging malformation issues
	respBytes, merr := json.Marshal(response)
	respLog := ""
	if merr != nil {
		s.reqLog.With("error", merr.Error()).Error("Failed to marshal SubjectAccessReview response for debug logging")
	} else {
		respLog = string(respBytes)
		if len(respLog) > 8192 {
			respLog = respLog[:8192] + "...(truncated)"
		}
		s.reqLog.Debugw("Returning SubjectAccessReview response (raw)", "body", respLog)
	}

	// c.JSON sets Content-Type automatically; just log for correlation
	s.reqLog.Debug("Sending JSON response via c.JSON")

	// Also emit an Info-level summary with the key decision and a truncated raw response
	respLogForInfo := ""
	if respLog != "" {
		respLogForInfo = respLog
		if len(respLogForInfo) > 512 {
			respLogForInfo = respLogForInfo[:512] + "...(truncated)"
		}
	}
	s.reqLog.Infow("SubjectAccessReview processed",
		"username", username, "cluster", s.clusterName,
		"allowed", s.allowed, "reason", s.reason, "response", respLogForInfo)

	// Hand off debug_session.attached first: it never blocks and is stamped
	// with the decision time, before the access-decision enqueue below can
	// wait for a full audit queue.
	if s.allowed && s.allowSource == "debug-session" {
		wc.emitDebugSessionAttachedAudit(s.ctx, username, s.sar.Spec.Groups, s.clusterName, &s.sar, s.auditTarget,
			s.debugSessionNamespace, s.debugSessionName, s.debugSessionUID)
	}
	// Emit the already-enriched audit event without another spoke lookup after
	// the final live fence.
	wc.emitAccessDecisionAuditWithTarget(s.ctx, username, s.sar.Spec.Groups,
		&s.sar, s.auditTarget, s.allowed, s.allowSource, s.reason)

	// Record total SAR processing duration
	decision := "allowed"
	if !s.allowed {
		decision = "denied"
	}
	metrics.WebhookSARDuration.WithLabelValues(s.clusterLabel, decision).
		Observe(time.Since(s.startTime).Seconds())

	s.reqLog.Debug("Authorization handler completed successfully")
}

func (s *authorizeState) debugSessionIdleTrackingRequired() bool {
	return s.debugSessionCandidate != nil && s.debugSessionCandidate.Status.ResolvedTemplate != nil && s.debugSessionCandidate.Status.ResolvedTemplate.Constraints != nil && s.debugSessionCandidate.Status.ResolvedTemplate.Constraints.IdleTimeout != ""
}

// recordDebugSessionActivity durably advances the idle clock. DebugSession
// activity cannot use the optional buffered BreakglassSession tracker because
// expiry is a security deadline.
func (wc *WebhookController) recordDebugSessionActivity(ctx context.Context, namespace, name string, uid types.UID) error {
	if wc.sesManager == nil || uid == "" {
		return fmt.Errorf("debug session activity writer is unavailable")
	}
	_, err := sharedpatch.Status(ctx, wc.sesManager, wc.sesManager.Reader(), retry.DefaultRetry,
		client.ObjectKey{Namespace: namespace, Name: name},
		func() *breakglassv1alpha1.DebugSession { return &breakglassv1alpha1.DebugSession{} },
		func(session *breakglassv1alpha1.DebugSession) (bool, error) {
			if session.UID != uid {
				return false, fmt.Errorf("debug session UID changed")
			}
			now := time.Now()
			if !session.DeletionTimestamp.IsZero() || session.Status.State != breakglassv1alpha1.DebugSessionStateActive || session.Status.ExpiresAt == nil || !now.Before(session.Status.ExpiresAt.Time) {
				return false, fmt.Errorf("debug session is no longer active")
			}
			if session.Status.ResolvedTemplate == nil || session.Status.ResolvedTemplate.Constraints == nil || session.Status.ResolvedTemplate.Constraints.IdleTimeout == "" {
				return false, nil
			}
			if breakglass.DebugSessionIdleExpired(session, now) {
				return false, fmt.Errorf("debug session is no longer active")
			}
			session.Status.ActivityCount++
			nowMeta := metav1.NewTime(now)
			if session.Status.LastActivity == nil || session.Status.LastActivity.Before(&nowMeta) {
				session.Status.LastActivity = &nowMeta
			}
			return true, nil
		})
	return err
}
