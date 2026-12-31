package breakglass

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/mail"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/quotas"
	"github.com/telekom/k8s-breakglass/pkg/ratelimit"
	"github.com/telekom/k8s-breakglass/pkg/system"
	"go.uber.org/zap"
	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// unverifiedGroupsCacheSuffix marks the per-request gin context key recording
// that the cluster-side approver group lookup already failed for this
// (cluster, user) pair, so repeated authorization checks within one request do
// not retry a known-failing spoke and do not silently regain "verified" status.
const unverifiedGroupsCacheSuffix = "_unverified"

// recordUnverifiedApproverGroupsDecision makes a fail-open approval decision
// observable: it emits a dedicated audit event and increments a dedicated
// metric whenever an approval was granted on unverified JWT-claim groups because
// the cluster-verified group lookup failed.
//
// This deliberately does NOT change the decision. Breakglass is an
// emergency-access tool with asymmetric failure modes: a wrong deny locks
// operators out of production during an incident, which is generally worse than
// a wrong allow that is fully attributed and alertable. So the weaker basis is
// surfaced rather than enforced.
func (wc *BreakglassSessionController) recordUnverifiedApproverGroupsDecision(
	ctx context.Context,
	session *breakglassv1alpha1.BreakglassSession,
	approver, matchedGroup, identityProvider string,
	reqLog *zap.SugaredLogger,
) {
	metrics.ApprovalUnverifiedGroupDecisions.WithLabelValues(session.Spec.Cluster).Inc()

	reqLog.Warnw("Approval authorized on UNVERIFIED groups: cluster group lookup failed and the JWT-claim group fallback was load-bearing for this decision",
		"session", session.Name,
		"cluster", session.Spec.Cluster,
		"approver", approver,
		"matchedGroup", system.RedactGroupName(matchedGroup),
		"identityProvider", identityProvider,
		"remediation", "verify spoke cluster reachability and credentials; review this approval")

	if wc.auditService == nil || !wc.auditService.IsEnabled() {
		return
	}
	wc.auditService.Emit(ctx, &audit.Event{
		Type:      audit.EventSessionApprovalUnverifiedGroups,
		Severity:  audit.SeverityWarning,
		Timestamp: time.Now().UTC(),
		Actor: audit.Actor{
			User:             approver,
			IdentityProvider: identityProvider,
		},
		Target: audit.Target{
			UID:       string(session.UID),
			Kind:      "BreakglassSession",
			Name:      session.Name,
			Namespace: session.Namespace,
			Cluster:   session.Spec.Cluster,
		},
		RequestContext: audit.SessionRequestContext(session),
		Details: map[string]interface{}{
			"message":        "Approval authorization used unverified JWT-claim groups because the cluster-side group lookup failed",
			"cluster":        session.Spec.Cluster,
			"grantedGroup":   session.Spec.GrantedGroup,
			"matchedGroup":   matchedGroup,
			"groupBasis":     "unverified_request_context",
			"loadBearing":    true,
			"authorization":  "allowed",
			"ticketSystemID": session.Spec.TicketSystemID,
		},
	})
}

// checkApprovalAuthorization performs a detailed check of whether the current user can approve/reject a session.
// It returns an ApprovalCheckResult with specific denial reasons instead of a simple boolean.
func (wc *BreakglassSessionController) checkApprovalAuthorization(c *gin.Context, session breakglassv1alpha1.BreakglassSession) ApprovalCheckResult {
	reqLog := system.GetReqLogger(c, wc.log)

	email, emailErr := wc.identityProvider.GetEmail(c)
	// Email is optional for OIDC: kube-apiserver can authenticate a token whose
	// mapped username is the only usable principal. Keep email empty so domain
	// restrictions and mail delivery cannot accidentally treat that username as
	// an email address.
	approverName := email
	if approverName == "" {
		approverName = firstNonEmpty(c.GetString("authenticated_username"), c.GetString("username"), c.GetString("user_id"))
	}
	if approverName == "" {
		reqLog.Error("Unable to identify approver", zap.Error(emailErr))
		return ApprovalCheckResult{Allowed: false, Reason: ApprovalDenialUnauthenticated, Message: "Unable to verify user identity"}
	}
	if emailErr != nil {
		reqLog.Debugw("Approver email unavailable; using authenticated username", "username", approverName, "error", emailErr)
	}
	reqLog.Debugw("Approver identity verified", "email", email, "username", approverName, "cluster", session.Spec.Cluster)
	ctx := c.Request.Context()
	approverID := ClusterUserGroup{Username: approverName, Clustername: session.Spec.Cluster}
	requestContextGroups := approverGroupsFromRequestContext(c)
	approverIdentityProvider := c.GetString("identity_provider_name")

	// Base defaults for escalation evaluation
	var baseBlockSelfApproval bool
	var baseAllowedApproverDomains []string
	if wc.clusterConfigManager != nil && wc.clusterConfigManager.hasClient() {
		if cc, cerr := wc.clusterConfigManager.GetClusterConfigByName(ctx, session.Spec.Cluster); cerr == nil && cc != nil {
			baseBlockSelfApproval = cc.Spec.BlockSelfApproval
			baseAllowedApproverDomains = cc.Spec.AllowedApproverDomains
		} else if cerr != nil && errors.Is(cerr, errClusterConfigNameNotUnique) {
			reqLog.Warnw("Unable to resolve unique ClusterConfig for approval policy", "cluster", session.Spec.Cluster, "error", cerr)
			return ApprovalCheckResult{
				Allowed: false,
				Reason:  ApprovalDenialClusterApprovalPolicyAmbiguous,
				Message: "Cluster approval policy is ambiguous",
			}
		} else if cerr != nil && !apierrors.IsNotFound(cerr) {
			reqLog.Warnw("Unable to look up ClusterConfig for approval policy", "cluster", session.Spec.Cluster, "error", cerr)
			return ApprovalCheckResult{
				Allowed: false,
				Reason:  ApprovalDenialClusterApprovalPolicyLookupFailed,
				Message: "Cluster approval policy could not be resolved",
			}
		} else if cerr != nil {
			reqLog.Debugw("No ClusterConfig found for approval policy, continuing with defaults", "cluster", session.Spec.Cluster, "error", cerr)
		}
	}

	// Gather approver groups with caching
	cacheKey := fmt.Sprintf("approverGroups_%q_%q", session.Spec.Cluster, approverName)
	var approverGroups []string
	lookupApproverGroups := true
	if cached, ok := c.Get(cacheKey); ok {
		if groups, ok := cached.([]string); ok {
			approverGroups = groups
			lookupApproverGroups = false
		} else {
			reqLog.Debugw("Ignoring approver group cache entry with unexpected type",
				"cacheKey", cacheKey, "cachedType", fmt.Sprintf("%T", cached))
		}
	}
	// groupsUnverified records that the cluster-side group lookup failed, so no
	// cluster-verified groups are available for this decision. It does NOT by
	// itself deny: see the fallback handling below.
	groupsUnverified := false
	if lookupApproverGroups {
		if cachedUnverified, ok := c.Get(cacheKey + unverifiedGroupsCacheSuffix); ok {
			if flag, ok := cachedUnverified.(bool); ok && flag {
				// A previous authorization check in this same request already
				// observed the lookup failure; do not hammer the spoke again.
				groupsUnverified = true
				lookupApproverGroups = false
			}
		}
	}
	if lookupApproverGroups {
		verifiedGroups, gerr := wc.getUserGroupsFn(ctx, approverID)
		if gerr != nil {
			// FAIL-OPEN GUARD: previously the JWT-derived request-context groups
			// were substituted into approverGroups wholesale, silently
			// downgrading a cluster-verified group check to an unverified one on
			// any transient spoke error. Instead, treat the lookup failure as
			// "no verified groups" and let the pre-existing, explicitly-scoped
			// request-context fallback below decide. That keeps the outcome
			// identical for callers who would have been authorized anyway, while
			// making the unverified path observable and attributable.
			//
			// Always log the underlying error at Error level, not only when the
			// fallback is empty — a failing spoke lookup is an operational fault
			// regardless of whether it changed the outcome.
			reqLog.Errorw("Failed to retrieve cluster-verified approver groups; approval will be evaluated without verified groups",
				"cluster", session.Spec.Cluster,
				"approver", email,
				"requestContextGroupCount", len(requestContextGroups),
				"error", gerr)
			metrics.ApprovalGroupLookupFailures.WithLabelValues(session.Spec.Cluster).Inc()
			groupsUnverified = true
			approverGroups = nil
			c.Set(cacheKey+unverifiedGroupsCacheSuffix, true)

			if len(requestContextGroups) == 0 {
				// No verified groups and no unverified groups either: nothing to
				// evaluate. This is the pre-existing deny and is unchanged.
				return ApprovalCheckResult{
					Allowed: false,
					Reason:  ApprovalDenialUnauthenticated,
					Message: "Unable to retrieve user groups",
				}
			}
		} else {
			approverGroups = verifiedGroups
			c.Set(cacheKey, approverGroups)
		}
	}

	escalations, err := wc.escalationManager.GetClusterBreakglassEscalations(ctx, session.Spec.Cluster)
	if err != nil {
		reqLog.Error("Error listing cluster escalations for approval", zap.Error(err))
		return ApprovalCheckResult{
			Allowed: false,
			Reason:  ApprovalDenialNoMatchingEscalation,
			Message: "Error retrieving escalation configuration",
		}
	}

	// Track the most specific denial reason encountered during evaluation.
	// Priority: SelfApprovalBlocked > DomainNotAllowed > IdentityProviderNotAllowed
	// until a matching escalation allows the approver identity provider. If that
	// escalation still does not list the caller as an approver, NotAnApprover
	// replaces IdentityProviderNotAllowed. NoMatchingEscalation is returned only
	// when no escalation matches the session's granted group.
	var mostSpecificDenial ApprovalCheckResult
	foundMatchingEscalation := false
	foundMatchingEscalationWithAllowedApproverIDP := false

	reqLog.Debugw("Approver evaluation context", "session", session.Name, "sessionGroup", system.RedactGroupName(session.Spec.GrantedGroup), "candidateEscalationCount", len(escalations), "approverEmail", email)
	for _, esc := range escalations {
		if esc.Spec.EscalatedGroup != session.Spec.GrantedGroup {
			continue
		}
		if sessionHasEscalationOwner(session) && !sessionOwnedByEscalation(session, esc) {
			reqLog.Debugw("Skipping escalation that does not own the session", "session", session.Name, "escalation", esc.Name)
			continue
		}
		foundMatchingEscalation = true
		reqLog.Debugw("Evaluating matching escalation", "escalation", esc.Name, "users", len(esc.Spec.Approvers.Users), "groups", len(esc.Spec.Approvers.Groups))

		// Determine effective settings for this escalation
		effectiveBlockSelf := baseBlockSelfApproval
		effectiveAllowedDomains := baseAllowedApproverDomains
		if esc.Spec.BlockSelfApproval != nil {
			effectiveBlockSelf = *esc.Spec.BlockSelfApproval
		}
		if len(esc.Spec.AllowedApproverDomains) > 0 {
			effectiveAllowedDomains = esc.Spec.AllowedApproverDomains
		}

		// Check self-approval restriction
		if effectiveBlockSelf && sessionRequesterMatches(c, session.Spec) {
			reqLog.Debugw("Self-approval blocked by escalation/cluster setting", "escalation", esc.Name, "approver", email)
			// Track this as the most specific denial (highest priority)
			mostSpecificDenial = ApprovalCheckResult{
				Allowed: false,
				Reason:  ApprovalDenialSelfApprovalBlocked,
				Message: "Self-approval is not allowed for this cluster/escalation. Please ask another approver to approve your request.",
			}
			continue
		}

		// Check domain restrictions
		if len(effectiveAllowedDomains) > 0 {
			allowed := false
			for _, domain := range effectiveAllowedDomains {
				if strings.HasSuffix(strings.ToLower(email), "@"+strings.ToLower(domain)) {
					allowed = true
					break
				}
			}
			if !allowed {
				reqLog.Warnw("Approver email does not match allowed domains for escalation", "escalation", esc.Name, "approver", email, "allowedDomains", effectiveAllowedDomains)
				// Only update if we haven't seen a more specific denial (self-approval blocked)
				if mostSpecificDenial.Reason != ApprovalDenialSelfApprovalBlocked {
					mostSpecificDenial = ApprovalCheckResult{
						Allowed: false,
						Reason:  ApprovalDenialDomainNotAllowed,
						Message: fmt.Sprintf("Your email domain is not in the list of allowed approver domains: %v", effectiveAllowedDomains),
					}
				}
				continue
			}
		}

		if !isApproverIdentityProviderAllowed(approverIdentityProvider, esc.Spec.AllowedIdentityProvidersForApprovers) {
			reqLog.Warnw("Approver authenticated with disallowed identity provider",
				"escalation", esc.Name,
				"approver", email,
				"identityProvider", approverIdentityProvider,
				"allowedIdentityProviderCount", len(esc.Spec.AllowedIdentityProvidersForApprovers))
			if !foundMatchingEscalationWithAllowedApproverIDP &&
				mostSpecificDenial.Reason != ApprovalDenialSelfApprovalBlocked &&
				mostSpecificDenial.Reason != ApprovalDenialDomainNotAllowed {
				mostSpecificDenial = ApprovalCheckResult{
					Allowed: false,
					Reason:  ApprovalDenialIdentityProviderNotAllowed,
					Message: "Your identity provider is not allowed to approve this escalation",
				}
			}
			continue
		}
		foundMatchingEscalationWithAllowedApproverIDP = true

		// Direct user approver check
		if slices.Contains(esc.Spec.Approvers.Users, approverName) {
			reqLog.Debugw("User is session approver (direct user)", "session", session.Name, "escalation", esc.Name, "user", approverName)
			return ApprovalCheckResult{Allowed: true}
		}

		// Multi-IDP aware group checking
		approverGroupsToCheck := esc.Spec.Approvers.Groups
		var dedupMembers []string
		fallbackApproverGroups := approverGroupsToCheck

		if esc.Status.ApproverGroupMembers != nil {
			fallbackApproverGroups = nil
			for _, g := range approverGroupsToCheck {
				if members, ok := esc.Status.ApproverGroupMembers[g]; ok {
					dedupMembers = append(dedupMembers, members...)
					reqLog.Debugw("Using resolved approver group members from escalation status",
						"escalation", esc.Name, "group", system.RedactGroupName(g), "memberCount", len(members))
				} else {
					fallbackApproverGroups = append(fallbackApproverGroups, g)
				}
			}

			legacyHierarchy := len(esc.Status.IDPGroupMemberships) == 0 || (len(esc.Status.IDPGroupMemberships) == 1 && esc.Status.IDPGroupMemberships[""] != nil)
			if c.GetBool("legacy_identity_allowed") && (approverIdentityProvider == "" || legacyHierarchy) {
				for _, member := range dedupMembers {
					if identityMatchesContext(c, member, approverName) {
						reqLog.Debugw("User is session approver (resolved group member)",
							"session", session.Name, "escalation", esc.Name, "member", email)
						return ApprovalCheckResult{Allowed: true}
					}
				}
			}
			if approverIdentityProvider != "" && len(esc.Status.IDPGroupMemberships) > 0 {
				for _, g := range approverGroupsToCheck {
					// Per-IdP memberships are only authoritative while they are
					// part of the group's current resolution: the aggregate entry
					// is rewritten on every sync, per-IdP entries may be stale
					// (for example after a fallback to legacy mode).
					current, resolved := esc.Status.ApproverGroupMembers[g]
					if !resolved {
						continue
					}
					for _, member := range esc.Status.IDPGroupMemberships[approverIdentityProvider][g] {
						// Match the caller first; scan the aggregate only for that member.
						if identityMatchesContext(c, member, approverName) && containsFold(current, member) {
							return ApprovalCheckResult{Allowed: true}
						}
					}
				}
			}
		}

		if len(fallbackApproverGroups) > 0 {
			if matchedGroup, ok := firstMatchingApproverGroup(approverGroups, fallbackApproverGroups); ok {
				if wc.requireSyncedApproverGroups {
					mostSpecificDenial = unsyncedApproverGroupDenial(mostSpecificDenial, reqLog, session.Name, esc.Name, matchedGroup)
					continue
				}
				reqLog.Debugw("User is session approver (target cluster group)",
					"session", session.Name, "escalation", esc.Name, "group", system.RedactGroupName(matchedGroup))
				return ApprovalCheckResult{Allowed: true}
			}
			if shouldUseRequestContextApproverGroups(approverGroups, requestContextGroups) {
				if matchedGroup, ok := firstMatchingApproverGroup(requestContextGroups, fallbackApproverGroups); ok {
					if wc.requireSyncedApproverGroups {
						mostSpecificDenial = unsyncedApproverGroupDenial(mostSpecificDenial, reqLog, session.Name, esc.Name, matchedGroup)
						continue
					}
					if groupsUnverified {
						// The approval is load-bearing on unverified (JWT-claim)
						// groups because the cluster-side lookup failed. Allow it
						// — denying here would create a new lockout path during
						// exactly the kind of spoke outage breakglass exists to
						// resolve — but make it loudly observable.
						wc.recordUnverifiedApproverGroupsDecision(ctx, &session, email, matchedGroup, approverIdentityProvider, reqLog)
					}
					reqLog.Debugw("User is session approver (request identity group fallback)",
						"session", session.Name, "escalation", esc.Name, "group", system.RedactGroupName(matchedGroup))
					return ApprovalCheckResult{Allowed: true}
				}
			}
		}

		// Not an approver for this escalation
		if len(esc.Spec.AllowedIdentityProvidersForApprovers) > 0 {
			reqLog.Debugw("Escalation found but user not in deduplicated approvers (continuing)",
				"session", session.Name, "escalation", esc.Name, "user", email, "dedupMemberCount", len(dedupMembers))
		} else {
			reqLog.Debugw("Escalation found but user not in approvers (continuing)",
				"session", session.Name, "escalation", esc.Name, "user", email, "userGroupCount", len(approverGroups), "approverUserCount", len(esc.Spec.Approvers.Users), "approverGroupCount", len(esc.Spec.Approvers.Groups))
		}
		// Track not-an-approver as lowest priority denial
		if mostSpecificDenial.Reason == ApprovalDenialNone ||
			mostSpecificDenial.Reason == ApprovalDenialIdentityProviderNotAllowed {
			mostSpecificDenial = ApprovalCheckResult{
				Allowed: false,
				Reason:  ApprovalDenialNotAnApprover,
				Message: "You are not in an approver group for this escalation",
			}
		}
	}

	// Return the most specific denial reason found, or no-matching-escalation if none found
	if !foundMatchingEscalation {
		reqLog.Debugw("No escalation with matching granted group for approval", "session", session.Name, "approverEmail", email, "approverGroupCount", len(approverGroups))
		return ApprovalCheckResult{
			Allowed: false,
			Reason:  ApprovalDenialNoMatchingEscalation,
			Message: "No matching escalation found for the session's granted group",
		}
	}

	return mostSpecificDenial
}

// unsyncedApproverGroupDenial records that --require-synced-approver-groups
// blocked an approval by a group that has no approverGroupMembers entry yet
// (no successful sync). It does not override a more specific earlier denial.
func unsyncedApproverGroupDenial(current ApprovalCheckResult, reqLog *zap.SugaredLogger, session, escalation, group string) ApprovalCheckResult {
	reqLog.Warnw("Approval by an unsynced approver group denied (--require-synced-approver-groups)",
		"session", session, "escalation", escalation, "group", system.RedactGroupName(group))
	switch current.Reason {
	case ApprovalDenialNone, ApprovalDenialIdentityProviderNotAllowed, ApprovalDenialNotAnApprover:
		return ApprovalCheckResult{
			Allowed: false,
			Reason:  ApprovalDenialApproverGroupsNotSynced,
			Message: "Approver group members for this escalation have not been synced yet; approval by group is available after the first successful sync",
		}
	}
	return current
}

func sessionHasEscalationOwner(session breakglassv1alpha1.BreakglassSession) bool {
	for _, ownerRef := range session.OwnerReferences {
		if ownerRef.APIVersion == breakglassv1alpha1.GroupVersion.String() &&
			ownerRef.Kind == "BreakglassEscalation" &&
			ownerRef.Controller != nil &&
			*ownerRef.Controller {
			return true
		}
	}
	return false
}

func sessionOwnedByEscalation(session breakglassv1alpha1.BreakglassSession, esc breakglassv1alpha1.BreakglassEscalation) bool {
	for _, ownerRef := range session.OwnerReferences {
		if ownerRef.APIVersion == breakglassv1alpha1.GroupVersion.String() &&
			ownerRef.Kind == "BreakglassEscalation" &&
			ownerRef.Name == esc.Name &&
			ownerRef.Controller != nil &&
			*ownerRef.Controller {
			return ownerRef.UID != "" && esc.UID != "" && ownerRef.UID == esc.UID
		}
	}
	return false
}

func approverGroupsFromRequestContext(c *gin.Context) []string {
	raw, ok := c.Get("groups")
	if !ok {
		return nil
	}
	groups, ok := raw.([]string)
	if !ok {
		return nil
	}
	return slices.Clone(groups)
}

func firstMatchingApproverGroup(userGroups, approverGroups []string) (string, bool) {
	for _, g := range approverGroups {
		if slices.Contains(userGroups, g) {
			return g, true
		}
	}
	return "", false
}

func shouldUseRequestContextApproverGroups(targetClusterGroups, requestContextGroups []string) bool {
	if len(requestContextGroups) == 0 {
		return false
	}
	for _, group := range targetClusterGroups {
		if group != "" && !strings.HasPrefix(group, "system:") {
			return false
		}
	}
	return true
}

func isApproverIdentityProviderAllowed(identityProvider string, allowedIdentityProviders []string) bool {
	if len(allowedIdentityProviders) == 0 {
		return true
	}
	if identityProvider == "" {
		return false
	}
	return slices.Contains(allowedIdentityProviders, identityProvider)
}

// isSessionApprover returns true if the current user is authorized to approve/reject the session.
// For detailed denial reasons, use checkApprovalAuthorization instead.
func (wc *BreakglassSessionController) isSessionApprover(c *gin.Context, session breakglassv1alpha1.BreakglassSession) bool {
	result := wc.checkApprovalAuthorization(c, session)
	return result.Allowed
}

// IsTerminalSessionState returns true for states from which sessions cannot transition.
func IsTerminalSessionState(state breakglassv1alpha1.BreakglassSessionState) bool {
	return IsSessionTerminalState(state)
}

// IsSessionRetained checks if a terminal session should be removed.
func IsSessionRetained(session breakglassv1alpha1.BreakglassSession) bool {
	if !IsTerminalSessionState(session.Status.State) {
		return false
	}
	if session.Status.RetainedUntil.IsZero() {
		return false
	}
	return time.Now().After(session.Status.RetainedUntil.Time)
}

// IsSessionAuthorizationEligible reports whether a session can currently grant access.
func IsSessionAuthorizationEligible(session breakglassv1alpha1.BreakglassSession, now time.Time) bool {
	if IsSessionRetained(session) ||
		session.Status.State != breakglassv1alpha1.SessionStateApproved ||
		!session.Status.RejectedAt.IsZero() ||
		session.Status.ExpiresAt.IsZero() ||
		!session.Status.ExpiresAt.After(now) {
		return false
	}
	return true
}

func collectAuthIdentifiers(email, username, userID string) []string {
	identifiers := make([]string, 0, 3)
	if email != "" {
		identifiers = append(identifiers, email)
	}
	if username != "" {
		identifiers = append(identifiers, username)
	}
	if userID != "" {
		identifiers = append(identifiers, userID)
	}
	return identifiers
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func sessionRequesterMatches(c *gin.Context, spec breakglassv1alpha1.BreakglassSessionSpec) bool {
	if spec.RequesterSubject != "" {
		// A subject is only unique within an issuer/provider. New snapshots without
		// provenance must not silently fall back to a cross-provider subject match.
		if spec.IdentityProviderName == "" && spec.IdentityProviderIssuer == "" {
			return false
		}
		return c.GetString("user_id") == spec.RequesterSubject &&
			sessionIdentityProviderMatches(c, spec.IdentityProviderName, spec.IdentityProviderIssuer, false)
	}
	if spec.RequesterUsername != "" {
		current := c.GetString("authenticated_username")
		if current == "" {
			current = firstNonEmpty(c.GetString("username"), c.GetString("email"), c.GetString("user_id"))
		}
		if current != spec.RequesterUsername {
			return false
		}
		if spec.IdentityProviderName == "" && spec.IdentityProviderIssuer == "" {
			return c.GetBool("legacy_identity_allowed")
		}
		return sessionIdentityProviderMatches(c, spec.IdentityProviderName, spec.IdentityProviderIssuer, false)
	}
	identifiers := collectAuthIdentifiers(c.GetString("email"), c.GetString("username"), c.GetString("user_id"))
	return matchesAuthIdentifier(spec.User, identifiers) &&
		sessionIdentityProviderMatches(c, spec.IdentityProviderName, spec.IdentityProviderIssuer, spec.AllowIDPMismatch)
}

func sessionRequesterEmail(session breakglassv1alpha1.BreakglassSession) string {
	if session.Spec.RequesterSubject != "" || session.Spec.RequesterUsername != "" {
		return session.Spec.RequesterEmail
	}
	return session.Spec.User
}

func matchesAuthIdentifier(value string, identifiers []string) bool {
	if value == "" {
		return false
	}
	for _, id := range identifiers {
		if id == "" {
			continue
		}
		if strings.EqualFold(id, value) {
			return true
		}
	}
	return false
}

func matchesAuthIdentifierForContext(c *gin.Context, value string, identifiers []string) bool {
	if c.GetString("email") == "" && c.GetString("authenticated_username") != "" {
		for _, id := range identifiers {
			if id != "" && id == value {
				return true
			}
		}
		return false
	}
	return matchesAuthIdentifier(value, identifiers)
}

func identityMatchesContext(c *gin.Context, stored, current string) bool {
	if c.GetString("email") == "" && c.GetString("authenticated_username") != "" {
		return stored == current
	}
	return strings.EqualFold(stored, current)
}

// IsSessionRejected returns true if session is in Rejected state. Terminal
// state is checked before lease timestamps by the access predicates.
func IsSessionRejected(session breakglassv1alpha1.BreakglassSession) bool {
	// CRITICAL: Check terminal state first; timestamps cannot revive it.
	return session.Status.State == breakglassv1alpha1.SessionStateRejected
}

// IsSessionWithdrawn returns true if session is in Withdrawn state. Terminal
// state is checked before lease timestamps by the access predicates.
func IsSessionWithdrawn(session breakglassv1alpha1.BreakglassSession) bool {
	// CRITICAL: Check terminal state first; timestamps cannot revive it.
	return session.Status.State == breakglassv1alpha1.SessionStateWithdrawn
}

// IsSessionExpired returns true if session is in Expired state OR (state is Approved
// AND ExpiresAt is missing or has been reached).
// State-first: Check terminal Expired state first, then timestamp for Approved state.
func IsSessionExpired(session breakglassv1alpha1.BreakglassSession) bool {
	return isSessionExpiredAt(session, time.Now())
}

// isSessionExpiredAt is the clock-injectable implementation of IsSessionExpired.
// An Approved session without an expiry is invalid and must fail closed: approval
// alone never grants unbounded access. The expiry boundary is inclusive, so an
// ExpiresAt equal to now is already expired.
func isSessionExpiredAt(session breakglassv1alpha1.BreakglassSession, now time.Time) bool {
	// CRITICAL: Check STATE FIRST
	// If state is explicitly Expired, it is definitely expired
	if session.Status.State == breakglassv1alpha1.SessionStateExpired {
		return true
	}

	// For Approved state, a missing timestamp is invalid and the expiry boundary
	// is inclusive (timestamp is secondary check).
	if session.Status.State == breakglassv1alpha1.SessionStateApproved {
		return session.Status.ExpiresAt.IsZero() || !now.Before(session.Status.ExpiresAt.Time)
	}

	// All other states (terminal or non-Approved) are not considered expired by this function
	// Expired state is explicitly set via Status.State
	return false
}

// IsSessionTerminalState returns true when a session state is terminal and must
// not be transitioned by user actions.
func IsSessionTerminalState(state breakglassv1alpha1.BreakglassSessionState) bool {
	switch state {
	case breakglassv1alpha1.SessionStateRejected,
		breakglassv1alpha1.SessionStateWithdrawn,
		breakglassv1alpha1.SessionStateExpired,
		breakglassv1alpha1.SessionStateIdleExpired,
		breakglassv1alpha1.SessionStateTimeout:
		return true
	default:
		return false
	}
}

func IsSessionValid(session breakglassv1alpha1.BreakglassSession) bool {
	return isSessionValidAt(session, time.Now())
}

func isSessionValidAt(session breakglassv1alpha1.BreakglassSession, now time.Time) bool {
	if session.Annotations[quotas.AdmissionAnnotation] == quotas.Pending {
		return false
	}
	if session.Status.State == "" {
		return false
	}
	// CRITICAL: Check terminal states FIRST. Even if timestamps suggest validity,
	// terminal states are never valid.
	if IsSessionTerminalState(session.Status.State) {
		return false
	}

	// Session is not valid if it's in WaitingForScheduledTime state
	// (i.e., scheduled but not yet activated)
	if session.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime {
		return false
	}

	// Session is not valid if it has a scheduled start time in the future
	if session.Spec.ScheduledStartTime != nil && !session.Spec.ScheduledStartTime.IsZero() {
		if now.Before(session.Spec.ScheduledStartTime.Time) {
			return false
		}
	}

	// Only now check if it has expired based on ExpiresAt timestamp. Approved
	// sessions without ExpiresAt fail closed in IsSessionExpired.
	if session.Status.State == breakglassv1alpha1.SessionStateApproved && isSessionExpiredAt(session, now) {
		return false
	}

	return true
}

// IsSessionActive returns whether the session can be approved or was already
// approved. An Approved session is active only while its non-zero lease is
// strictly in the future; terminal state always takes precedence.
func IsSessionActive(session breakglassv1alpha1.BreakglassSession) bool {
	// CRITICAL: Check terminal states FIRST; timestamps cannot revive a terminal state.
	if IsSessionTerminalState(session.Status.State) {
		return false
	}

	// Use general validity check for other state-based rules
	return IsSessionValid(session)
}

// IsSessionOccupyingSlot returns true when a session should block duplicate
// requests and count against active-session limits.
//
// WaitingForScheduledTime sessions deliberately remain invalid for access, but
// they reserve capacity after approval until their scheduled activation window
// expires.
func IsSessionOccupyingSlot(session breakglassv1alpha1.BreakglassSession) bool {
	if !session.DeletionTimestamp.IsZero() {
		return false
	}
	switch session.Status.State {
	case breakglassv1alpha1.SessionStatePending:
		return IsSessionPendingApproval(session)
	case breakglassv1alpha1.SessionStateApproved:
		return IsSessionActive(session)
	case breakglassv1alpha1.SessionStateWaitingForScheduledTime:
		// A malformed scheduled session without an expiry must not reserve a
		// slot indefinitely. Exact-boundary expiry is inactive as well.
		return !session.Status.ExpiresAt.IsZero() && time.Now().Before(session.Status.ExpiresAt.Time)
	default:
		return false
	}
}

// IsSessionAccessActive returns true when a session is currently granting
// breakglass access. Unlike IsSessionActive, it does not include pending
// requests that still occupy session-limit slots.
func IsSessionAccessActive(session breakglassv1alpha1.BreakglassSession) bool {
	return isSessionAccessActiveAt(session, time.Now())
}

// IsSessionAccessActiveAt evaluates access using the supplied decision time.
// Callers making a multi-step authorization decision can use one timestamp for
// all final expiry checks.
func IsSessionAccessActiveAt(session breakglassv1alpha1.BreakglassSession, now time.Time) bool {
	return isSessionAccessActiveAt(session, now)
}

func isSessionAccessActiveAt(session breakglassv1alpha1.BreakglassSession, now time.Time) bool {
	if !session.DeletionTimestamp.IsZero() || session.Status.State != breakglassv1alpha1.SessionStateApproved {
		return false
	}
	return isSessionValidAt(session, now)
}

func isSessionTokenValid(session breakglassv1alpha1.BreakglassSession) bool {
	return isSessionTokenValidAt(session, time.Now())
}

func isSessionTokenValidAt(session breakglassv1alpha1.BreakglassSession, now time.Time) bool {
	if session.Annotations[quotas.AdmissionAnnotation] == quotas.Pending {
		return false
	}
	if session.Status.State == "" {
		return false
	}
	if IsSessionTerminalState(session.Status.State) {
		return false
	}
	if isSessionApprovalTimedOutAt(session, now) {
		return false
	}
	return session.Status.State != breakglassv1alpha1.SessionStateApproved || !isSessionExpiredAt(session, now)
}

// isOwnedByEscalation checks if a session is owned by the given escalation by matching
// the owner reference UID. This ensures sessions from different escalations that grant
// the same group are counted separately.
func isOwnedByEscalation(session *breakglassv1alpha1.BreakglassSession, escalation *breakglassv1alpha1.BreakglassEscalation) bool {
	for _, ownerRef := range session.GetOwnerReferences() {
		if ownerRef.UID == escalation.UID {
			return true
		}
	}
	return false
}

func NewBreakglassSessionController(log *zap.SugaredLogger,
	cfg config.Config,
	sessionManager *SessionManager,
	escalationManager EscalationLookup,
	middleware gin.HandlerFunc,
	configPath string,
	ccProvider interface {
		GetRESTConfig(ctx context.Context, name string) (*rest.Config, error)
	},
	clusterConfigClient client.Client,
	disableEmail ...bool,
) *BreakglassSessionController {
	ip := KeycloakIdentityProvider{log: log}

	// Check if disableEmail flag is provided
	disableEmailFlag := false
	if len(disableEmail) > 0 {
		disableEmailFlag = disableEmail[0]
	}

	// NOTE: mail field is left nil by default. Use WithMailService() to configure email sending
	// via the MailProvider CRD (preferred), or WithQueue() for legacy queue support.
	// Tests can set mail directly via struct initialization with &FakeMailSender{}.

	ctrl := &BreakglassSessionController{
		log:                    log,
		config:                 cfg,
		sessionManager:         sessionManager,
		escalationManager:      escalationManager,
		middleware:             middleware,
		identityProvider:       ip,
		mail:                   nil, // Do not create stub sender; use mailService via WithMailService()
		mailQueue:              nil,
		disableEmail:           disableEmailFlag,
		configPath:             configPath,
		configLoader:           config.NewCachedLoader(configPath, 5*time.Second), // Cache config, check file every 5s
		ccProvider:             ccProvider,
		clusterConfigManager:   NewClusterConfigManager(clusterConfigClient, WithClusterConfigLogger(log)),
		inFlightCreates:        &sync.Map{},
		sessionCreationLimiter: ratelimit.New(ratelimit.DefaultSessionCreationConfig()),
	}

	ctrl.getUserGroupsFn = func(ctx context.Context, cug ClusterUserGroup) ([]string, error) {
		if ctrl.ccProvider != nil {
			rc, err := ctrl.ccProvider.GetRESTConfig(ctx, cug.Clustername)
			if err != nil {
				return nil, fmt.Errorf("get spoke rest config for %s: %w", cug.Clustername, err)
			}
			if rc != nil {
				remote := rest.CopyConfig(rc)
				remote.Impersonate = rest.ImpersonationConfig{UserName: cug.Username}
				client, cerr := kubernetes.NewForConfig(remote)
				if cerr != nil {
					return nil, fmt.Errorf("remote client construction failed: %w", cerr)
				}
				res, rerr := client.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
				if rerr != nil {
					return nil, fmt.Errorf("remote SelfSubjectReview failed: %w", rerr)
				}
				ui := res.Status.UserInfo
				groups := ui.Groups
				// Use cached config loader for OIDC prefix stripping
				if ctrl.configLoader != nil {
					if cfgLoaded, lerr := ctrl.configLoader.Get(); lerr == nil && len(cfgLoaded.Kubernetes.OIDCPrefixes) > 0 {
						groups = StripOIDCPrefixes(groups, cfgLoaded.Kubernetes.OIDCPrefixes)
					}
				}
				log.Debugw("Resolved user groups via spoke cluster rest.Config", "cluster", cug.Clustername, "user", cug.Username, "groupCount", len(groups))
				return groups, nil
			}
			return nil, fmt.Errorf("get spoke rest config for %s: returned nil config", cug.Clustername)
		}
		return GetUserGroupsWithConfig(ctx, cug, ctrl.configPath)
	}

	return ctrl
}

// WithRequireSyncedApproverGroups denies approval by an approver group that
// has not completed a successful sync instead of falling back to token or
// cluster groups.
func (wc *BreakglassSessionController) WithRequireSyncedApproverGroups(require bool) *BreakglassSessionController {
	wc.requireSyncedApproverGroups = require
	return wc
}

func (wc *BreakglassSessionController) WithSessionCreationRateLimiter(rl *ratelimit.IPRateLimiter) *BreakglassSessionController {
	if wc.sessionCreationLimiter != nil && wc.sessionCreationLimiter != rl {
		wc.sessionCreationLimiter.Stop()
	}
	wc.sessionCreationLimiter = rl
	return wc
}

func (wc *BreakglassSessionController) Close() {
	if wc.sessionCreationLimiter != nil {
		wc.sessionCreationLimiter.Stop()
	}
}

// sendSessionApprovalEmail sends an approval notification to the requester
func (wc *BreakglassSessionController) sendSessionApprovalEmail(log *zap.SugaredLogger, session breakglassv1alpha1.BreakglassSession) bool {
	// Check if mail is available (either via service or legacy queue)
	mailEnabled := (wc.mailService != nil && wc.mailService.IsEnabled()) || wc.mailQueue != nil
	if !mailEnabled {
		log.Warnw("mail not available, cannot send approval email", "session", session.Name)
		return false
	}
	if sessionRequesterEmail(session) == "" {
		log.Warnw("requester email unavailable, cannot send approval email", "session", session.Name)
		return false
	}

	brandingName := "Breakglass"
	if wc.config.Frontend.BrandingName != "" {
		brandingName = wc.config.Frontend.BrandingName
	}

	// Determine if this is a scheduled session
	isScheduled := session.Spec.ScheduledStartTime != nil && !session.Spec.ScheduledStartTime.IsZero()

	// Determine activation time (either now or scheduled time)
	activationTime := time.Now().Format("2006-01-02 15:04:05")
	if isScheduled {
		activationTime = session.Spec.ScheduledStartTime.Format("2006-01-02 15:04:05")
	}

	// Prepare email parameters with comprehensive approval info
	params := mail.ApprovedMailParams{
		SubjectFullName: sessionRequesterEmail(session),
		SubjectEmail:    sessionRequesterEmail(session),
		RequestedRole:   session.Spec.GrantedGroup,
		ApproverFullName: func() string {
			// Try to extract approver name from email or use as-is
			if session.Status.Approver != "" {
				return session.Status.Approver
			}
			return "Approver"
		}(),
		ApproverEmail: session.Status.Approver,
		BrandingName:  brandingName,

		// Tracking and scheduling information
		ApprovedAt:     time.Now().Format("2006-01-02 15:04:05"),
		ActivationTime: activationTime,
		ExpirationTime: session.Status.ExpiresAt.Format("2006-01-02 15:04:05"),
		IsScheduled:    isScheduled,
		SessionID:      session.Name,
		Cluster:        session.Spec.Cluster,
		Username:       session.Spec.User,
		ApprovalReason: "", // Could be populated from session.Status.ApprovalReason if available

		// IDP information for multi-IDP setups
		IDPName:   session.Spec.IdentityProviderName,
		IDPIssuer: session.Spec.IdentityProviderIssuer,
	}

	// Render the approval email body using the enhanced template
	body, err := mail.RenderApproved(params)
	if err != nil {
		log.Errorw("failed to render approval email template", "error", err, "session", session.Name)
		return false
	}

	// Enqueue the email for sending via mail service (preferred) or legacy queue
	subject := fmt.Sprintf("Breakglass Access Approved - %s on %s", session.Spec.GrantedGroup, session.Spec.Cluster)
	sessionID := "session-approval-" + session.Name
	recipients := []string{sessionRequesterEmail(session)}

	// Prefer mail service if available
	if wc.mailService != nil && wc.mailService.IsEnabled() {
		if err := wc.mailService.Enqueue(sessionID, recipients, subject, body); err != nil {
			log.Errorw("failed to enqueue approval email via mail service", "error", err, "session", session.Name, "to", recipients[0])
			return false
		}
		log.Infow("approval email enqueued for sending", "session", session.Name, "to", recipients[0])
		return true
	}

	// Fallback to legacy queue
	if wc.mailQueue != nil {
		if err := wc.mailQueue.Enqueue(sessionID, recipients, subject, body); err != nil {
			log.Errorw("failed to enqueue approval email", "error", err, "session", session.Name, "to", recipients[0])
			return false
		}
		log.Infow("approval email enqueued for sending", "session", session.Name, "to", recipients[0])
		return true
	}
	return false
}

// sendSessionRejectionEmail sends a rejection notification to the requester
func (wc *BreakglassSessionController) sendSessionRejectionEmail(log *zap.SugaredLogger, session breakglassv1alpha1.BreakglassSession) {
	// Check if mail is available (either via service or legacy queue)
	mailEnabled := (wc.mailService != nil && wc.mailService.IsEnabled()) || wc.mailQueue != nil
	if !mailEnabled {
		log.Warnw("mail not available, cannot send rejection email", "session", session.Name)
		return
	}
	if sessionRequesterEmail(session) == "" {
		log.Warnw("requester email unavailable, cannot send rejection email", "session", session.Name)
		return
	}

	brandingName := "Breakglass"
	if wc.config.Frontend.BrandingName != "" {
		brandingName = wc.config.Frontend.BrandingName
	}

	// Prepare email parameters with rejection info
	params := mail.RejectedMailParams{
		SubjectFullName: sessionRequesterEmail(session),
		SubjectEmail:    sessionRequesterEmail(session),
		RequestedRole:   session.Spec.GrantedGroup,
		RejectorFullName: func() string {
			if session.Status.Approver != "" {
				return session.Status.Approver
			}
			return "Approver"
		}(),
		RejectorEmail:   session.Status.Approver,
		BrandingName:    brandingName,
		RejectedAt:      session.Status.RejectedAt.Format("2006-01-02 15:04:05"),
		RejectionReason: session.Status.ApprovalReason, // ApprovalReason is used for both approve and reject reasons
		SessionID:       session.Name,
		Cluster:         session.Spec.Cluster,
		Username:        session.Spec.User,
	}

	// Render the rejection email body using the template
	body, err := mail.RenderRejected(params)
	if err != nil {
		log.Errorw("failed to render rejection email template", "error", err, "session", session.Name)
		return
	}

	// Enqueue the email for sending via mail service (preferred) or legacy queue
	subject := fmt.Sprintf("Breakglass Access Rejected - %s on %s", session.Spec.GrantedGroup, session.Spec.Cluster)
	sessionID := "session-rejection-" + session.Name
	recipients := []string{sessionRequesterEmail(session)}

	// Prefer mail service if available
	if wc.mailService != nil && wc.mailService.IsEnabled() {
		if err := wc.mailService.Enqueue(sessionID, recipients, subject, body); err != nil {
			log.Errorw("failed to enqueue rejection email via mail service", "error", err, "session", session.Name, "to", recipients[0])
			return
		}
		log.Infow("rejection email enqueued for sending", "session", session.Name, "to", recipients[0])
		return
	}

	// Fallback to legacy queue
	if wc.mailQueue != nil {
		if err := wc.mailQueue.Enqueue(sessionID, recipients, subject, body); err != nil {
			log.Errorw("failed to enqueue rejection email", "error", err, "session", session.Name, "to", recipients[0])
			return
		}
		log.Infow("rejection email enqueued for sending", "session", session.Name, "to", recipients[0])
	}
}

// WithQueue sets the mail queue for asynchronous email sending
// Deprecated: Use WithMailService instead for hot-reload support
func (b *BreakglassSessionController) WithQueue(mailQueue *mail.Queue) *BreakglassSessionController {
	b.mailQueue = mailQueue
	return b
}

// WithMailService sets the mail service for asynchronous email sending with hot-reload support
func (b *BreakglassSessionController) WithMailService(mailService MailEnqueuer) *BreakglassSessionController {
	b.mailService = mailService
	return b
}

// WithAuditService sets the audit service for emitting audit events
func (b *BreakglassSessionController) WithAuditService(auditService AuditEmitter) *BreakglassSessionController {
	b.auditService = auditService
	return b
}

// emitSessionAuditEvent emits an audit event for session lifecycle changes
func (b *BreakglassSessionController) emitSessionAuditEvent(ctx context.Context, eventType audit.EventType, session *breakglassv1alpha1.BreakglassSession, user string, message string) {
	if b.auditService == nil || !b.auditService.IsEnabled() {
		return
	}

	event := &audit.Event{
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Actor: audit.Actor{
			User: user,
		},
		Target: audit.Target{
			UID:       string(session.UID),
			Kind:      "BreakglassSession",
			Name:      session.Name,
			Namespace: session.Namespace,
			Cluster:   session.Spec.Cluster,
		},
		RequestContext: audit.SessionRequestContext(session),
		Details: map[string]interface{}{
			"message":        message,
			"cluster":        session.Spec.Cluster,
			"grantedGroup":   session.Spec.GrantedGroup,
			"state":          string(session.Status.State),
			"ticketSystemID": session.Spec.TicketSystemID,
			"user":           session.Spec.User,
		},
	}

	b.auditService.Emit(ctx, event)
}

// emitSessionExpiredAuditEvent emits an audit event when a session expires
func (b *BreakglassSessionController) emitSessionExpiredAuditEvent(ctx context.Context, session *breakglassv1alpha1.BreakglassSession, reason string) {
	emitSessionExpired(ctx, b.auditService, session, reason)
}

// emitSessionExpired is shared with the scheduled session activator, which
// expires sessions that were never activated.
func emitSessionExpired(ctx context.Context, emitter AuditEmitter, session *breakglassv1alpha1.BreakglassSession, reason string) {
	if emitter == nil || !emitter.IsEnabled() {
		return
	}

	message := "Session expired"
	switch reason {
	case "timeExpired":
		message = "Session validity period has ended"
	case "approvalTimeout":
		message = "Session approval timed out before being approved"
	}

	event := &audit.Event{
		Type:      audit.EventSessionExpired,
		Severity:  audit.SeverityInfo,
		Timestamp: time.Now().UTC(),
		Actor: audit.Actor{
			User: "system", // System-initiated expiration
		},
		Target: audit.Target{
			UID:       string(session.UID),
			Kind:      "BreakglassSession",
			Name:      session.Name,
			Namespace: session.Namespace,
			Cluster:   session.Spec.Cluster,
		},
		RequestContext: audit.SessionRequestContext(session),
		Details: map[string]interface{}{
			"message":          message,
			"expirationReason": reason,
			"ticketSystemID":   session.Spec.TicketSystemID,
			"cluster":          session.Spec.Cluster,
			"grantedGroup":     session.Spec.GrantedGroup,
			"user":             session.Spec.User,
		},
	}

	emitter.Emit(ctx, event)
}

// Handlers returns the middleware(s) for this controller (required by APIController interface)
func (b *BreakglassSessionController) Handlers() []gin.HandlerFunc {
	return []gin.HandlerFunc{b.middleware}
}

// dropK8sInternalFields removes K8s internal fields from BreakglassSession for API response
func dropK8sInternalFieldsSession(s *breakglassv1alpha1.BreakglassSession) {
	if s == nil {
		return
	}
	s.ManagedFields = nil
	s.UID = ""
	s.ResourceVersion = ""
	s.Generation = 0
	if s.Annotations != nil {
		delete(s.Annotations, "kubectl.kubernetes.io/last-applied-configuration")
	}
}

func dropK8sInternalFieldsSessionList(list []breakglassv1alpha1.BreakglassSession) []breakglassv1alpha1.BreakglassSession {
	for i := range list {
		dropK8sInternalFieldsSession(&list[i])
	}
	return list
}

type sessionStatePredicate func(breakglassv1alpha1.BreakglassSession) bool

var sessionStateFilterPredicates = map[string]sessionStatePredicate{
	"all": nil,
	"pending": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStatePending
	},
	"approved": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateApproved
	},
	"active": func(session breakglassv1alpha1.BreakglassSession) bool {
		return IsSessionAccessActive(session)
	},
	"waiting": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime
	},
	"waitingforscheduledtime": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime
	},
	"scheduled": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateWaitingForScheduledTime
	},
	"rejected": func(session breakglassv1alpha1.BreakglassSession) bool {
		return IsSessionRejected(session)
	},
	"withdrawn": func(session breakglassv1alpha1.BreakglassSession) bool {
		return IsSessionWithdrawn(session)
	},
	"expired": func(session breakglassv1alpha1.BreakglassSession) bool {
		return IsSessionExpired(session)
	},
	"idleexpired": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateIdleExpired
	},
	"timeout": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateTimeout
	},
	"approvaltimeout": func(session breakglassv1alpha1.BreakglassSession) bool {
		return session.Status.State == breakglassv1alpha1.SessionStateTimeout
	},
}

var supportedSessionStateFilterTokens = sortedSessionStateFilterTokens()

func sortedSessionStateFilterTokens() []string {
	tokens := make([]string, 0, len(sessionStateFilterPredicates))
	for token := range sessionStateFilterPredicates {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	return tokens
}

func ParseBoolQuery(value string, defaultVal bool) bool {
	if value == "" {
		return defaultVal
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return defaultVal
	}
	return parsed
}

func normalizeStateFilters(c *gin.Context) []string {
	rawValues := c.QueryArray("state")
	if len(rawValues) == 0 {
		if single := c.Query("state"); single != "" {
			rawValues = append(rawValues, single)
		}
	}
	normalized := make([]string, 0, len(rawValues))
	for _, value := range rawValues {
		parts := strings.Split(value, ",")
		for _, part := range parts {
			token := normalizeStateToken(part)
			if token != "" {
				normalized = append(normalized, token)
			}
		}
	}
	return normalized
}

func normalizeStateToken(value string) string {
	trimmed := strings.TrimSpace(strings.ToLower(value))
	if trimmed == "" {
		return ""
	}
	replacer := strings.NewReplacer("-", "", "_", "")
	return replacer.Replace(trimmed)
}

func validateStateFilterTokens(tokens []string) []string {
	if len(tokens) == 0 {
		return nil
	}
	invalidSet := make(map[string]struct{})
	for _, token := range tokens {
		if _, supported := sessionStateFilterPredicates[token]; !supported {
			invalidSet[token] = struct{}{}
		}
	}
	if len(invalidSet) == 0 {
		return nil
	}
	invalid := make([]string, 0, len(invalidSet))
	for token := range invalidSet {
		invalid = append(invalid, token)
	}
	sort.Strings(invalid)
	return invalid
}

func buildStateFilterPredicates(tokens []string) []sessionStatePredicate {
	if len(tokens) == 0 {
		return nil
	}
	predicates := make([]sessionStatePredicate, 0, len(tokens))
	for _, token := range tokens {
		predicate, supported := sessionStateFilterPredicates[token]
		if !supported {
			continue
		}
		if predicate == nil {
			return nil
		}
		predicates = append(predicates, predicate)
	}
	return predicates
}

func userHasApprovedSessionForProvider(session breakglassv1alpha1.BreakglassSession, email, provider string, legacyAllowed bool) bool {
	return userHasApprovedSessionForIdentity(session, email, provider, legacyAllowed, false)
}

// userHasApprovedSessionForContext preserves case-insensitive matching for
// historical email identities, while treating mapped Kubernetes usernames as
// opaque, case-sensitive principals.
func userHasApprovedSessionForContext(c *gin.Context, session breakglassv1alpha1.BreakglassSession) bool {
	if email := c.GetString("email"); email != "" {
		return userHasApprovedSessionForProvider(session, email, c.GetString("identity_provider_name"), c.GetBool("legacy_identity_allowed"))
	}
	username := c.GetString("authenticated_username")
	if username == "" {
		return false
	}
	return userHasApprovedSessionForIdentity(session, username, c.GetString("identity_provider_name"), c.GetBool("legacy_identity_allowed"), true)
}

func userHasApprovedSessionForIdentity(session breakglassv1alpha1.BreakglassSession, identity, provider string, legacyAllowed, caseSensitive bool) bool {
	equal := func(stored string) bool {
		if caseSensitive {
			return stored == identity
		}
		return strings.EqualFold(stored, identity)
	}
	for i, approver := range session.Status.Approvers {
		storedProvider := ""
		if i < len(session.Status.ApproverIdentityProviders) {
			storedProvider = session.Status.ApproverIdentityProviders[i]
		}
		if equal(approver) && ((storedProvider != "" && storedProvider == provider) || (storedProvider == "" && legacyAllowed)) {
			return true
		}
	}
	return equal(session.Status.Approver) && ((session.Status.ApproverIdentityProvider != "" && session.Status.ApproverIdentityProvider == provider) || (session.Status.ApproverIdentityProvider == "" && legacyAllowed))
}

func sessionIdentityProviderMatches(c *gin.Context, provider, issuer string, _ bool) bool {
	// AllowIDPMismatch governs spoke authorization compatibility, not ownership:
	// accepting multiple providers never makes their principals interchangeable.
	if provider == "" && issuer == "" {
		return c.GetBool("legacy_identity_allowed")
	}
	// Provider-aware ownership is scoped to the complete identity-provider
	// tuple. A name-only or issuer-only snapshot is ambiguous and must not
	// authorize a requester across providers.
	if provider == "" || issuer == "" {
		return false
	}
	if provider != "" && c.GetString("identity_provider_name") != provider {
		return false
	}
	return issuer == "" || strings.TrimRight(c.GetString("issuer"), "/") == strings.TrimRight(issuer, "/")
}

func recordApprover(status *breakglassv1alpha1.BreakglassSessionStatus, identity, provider string) {
	recordApproverWithComparison(status, identity, provider, false)
}

func recordApproverForContext(c *gin.Context, status *breakglassv1alpha1.BreakglassSessionStatus, identity, provider string) {
	recordApproverWithComparison(status, identity, provider, c.GetString("email") == "" && c.GetString("authenticated_username") != "")
}

func recordApproverWithComparison(status *breakglassv1alpha1.BreakglassSessionStatus, identity, provider string, caseSensitive bool) {
	// Preserve unknown historical slots; never attribute them to a later signer.
	if len(status.ApproverIdentityProviders) > len(status.Approvers) {
		status.ApproverIdentityProviders = status.ApproverIdentityProviders[:len(status.Approvers)]
	}
	for len(status.ApproverIdentityProviders) < len(status.Approvers) {
		status.ApproverIdentityProviders = append(status.ApproverIdentityProviders, "")
	}
	for i, existing := range status.Approvers {
		equal := existing == identity
		if !caseSensitive {
			equal = strings.EqualFold(existing, identity)
		}
		if equal && status.ApproverIdentityProviders[i] == provider {
			return
		}
	}
	status.Approvers = append(status.Approvers, identity)
	status.ApproverIdentityProviders = append(status.ApproverIdentityProviders, provider)
}

// containsFold reports whether values contains value, ignoring case and
// surrounding whitespace (status member lists are normalized to lowercase).
func containsFold(values []string, value string) bool {
	value = strings.TrimSpace(value)
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), value) {
			return true
		}
	}
	return false
}
