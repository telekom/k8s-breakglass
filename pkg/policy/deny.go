package policy

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"text/template"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/utils"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

// Action represents attributes of an attempted request for deny evaluation.
type Action struct {
	Verb        string
	APIGroup    string
	Resource    string
	Namespace   string
	Name        string
	Subresource string
	ClusterID   string
	Tenant      string
	Session     string
	// NamespaceLabels contains labels of the namespace for label selector matching.
	// If nil, DenyPolicy SelectorTerms cannot be evaluated and will be skipped.
	// Use MatchWithNamespaceLabels to fetch required labels during evaluation.
	NamespaceLabels map[string]string
	// Pod is populated for exec/attach/portforward requests to enable security evaluation.
	// If nil and podSecurityRules are configured, behavior depends on failMode.
	Pod *corev1.Pod
	// PodSecurityOverrides contains escalation-level overrides for pod security evaluation.
	// If non-nil, these override the default pod security thresholds/factors.
	PodSecurityOverrides *breakglassv1alpha1.PodSecurityOverrides
	// PodSecurityOverrideApproved is set only after the webhook verifies the
	// escalation's additional approval policy.
	PodSecurityOverrideApproved bool
}

// PodSecurityResult contains the outcome of pod security evaluation.
type PodSecurityResult struct {
	Denied          bool
	Reason          string
	Score           int
	Factors         []string
	Action          string // "allow", "warn", "deny"
	OverrideApplied bool   // true if escalation overrides were applied
}

// Evaluator evaluates DenyPolicy rules against actions.
// It uses the controller-runtime cache for efficient, event-driven policy lookups.
// The cache is automatically kept in sync with the API server by the controller-runtime
// informer machinery, eliminating the need for manual TTL-based caching.
type Evaluator struct {
	c   ctrlclient.Client
	log *zap.SugaredLogger
}

// NewEvaluator creates a new policy evaluator using the provided controller-runtime client.
// The client should be a cached client (e.g., from manager.GetClient()) for optimal performance.
// Controller-runtime's cache automatically syncs with the API server via informers.
func NewEvaluator(c ctrlclient.Client, log *zap.SugaredLogger) *Evaluator {
	return &Evaluator{c: c, log: log}
}

// listPolicies retrieves all DenyPolicies using the controller-runtime cache.
// The cache is automatically kept in sync by informers, providing:
// - Event-driven updates (no polling delay)
// - Reduced API server load
// - Consistent reads within a reconciliation cycle
func (e *Evaluator) listPolicies(ctx context.Context) ([]breakglassv1alpha1.DenyPolicy, error) {
	list := breakglassv1alpha1.DenyPolicyList{}
	if err := e.c.List(ctx, &list); err != nil {
		return nil, err
	}
	return list.Items, nil
}

// Match iterates all DenyPolicies (initial naive implementation). Returns (denied, policyName, error).
func (e *Evaluator) Match(ctx context.Context, act Action) (bool, string, error) {
	policies, err := e.listPolicies(ctx)
	if err != nil {
		return false, "", err
	}
	sortPoliciesByPrecedence(policies)
	for _, pol := range policies {
		if !scopeMatches(pol.Spec.AppliesTo, act) {
			continue
		}
		// Check resource/verb rules first
		for _, r := range pol.Spec.Rules {
			if ruleMatches(r, act) {
				// Increment pod security denied metric for policy-based denial
				metrics.PodSecurityDenied.WithLabelValues(act.ClusterID, pol.Name).Inc()
				return true, pol.Name, nil
			}
		}
		// Check pod security rules for exec/attach/portforward
		if pol.Spec.PodSecurityRules != nil {
			result := e.evaluatePodSecurity(act, pol.Spec.PodSecurityRules)
			// Record metrics for pod security evaluation
			metrics.PodSecurityEvaluations.WithLabelValues(act.ClusterID, pol.Name, result.Action).Inc()
			if len(result.Factors) > 0 {
				for _, factor := range result.Factors {
					// Extract factor name before colon (e.g., "privilegedContainer:nginx" -> "privilegedContainer")
					factorName := factor
					if idx := strings.Index(factor, ":"); idx > 0 {
						factorName = factor[:idx]
					}
					metrics.PodSecurityFactors.WithLabelValues(act.ClusterID, factorName).Inc()
				}
				metrics.PodSecurityRiskScore.WithLabelValues(act.ClusterID).Observe(float64(result.Score))
			}
			if result.Denied {
				metrics.PodSecurityDenied.WithLabelValues(act.ClusterID, pol.Name).Inc()
				return true, fmt.Sprintf("%s (pod-security: %s)", pol.Name, result.Reason), nil
			}
			if result.Action == "warn" {
				metrics.PodSecurityWarnings.WithLabelValues(act.ClusterID, pol.Name).Inc()
			}
		}
	}
	return false, "", nil
}

// MatchWithDetails is like Match but also returns pod security evaluation details.
// It evaluates policies by precedence and returns on the first denial.
// Warning results are collected until a denial short-circuits policy evaluation.
func (e *Evaluator) MatchWithDetails(ctx context.Context, act Action) (denied bool, policyName string, podSecResult *PodSecurityResult, err error) {
	return e.MatchWithNamespaceLabels(ctx, act, nil)
}

// MatchWithNamespaceLabels loads missing labels only when a rule in the
// evaluated policy list needs them. A lookup error aborts the evaluation.
func (e *Evaluator) MatchWithNamespaceLabels(ctx context.Context, act Action, load func() (map[string]string, error)) (denied bool, policyName string, podSecResult *PodSecurityResult, err error) {
	policies, err := e.listPolicies(ctx)
	if err != nil {
		return false, "", nil, err
	}
	sortPoliciesByPrecedence(policies)

	// Track the first warning result to return if no denial occurs
	var warnResult *PodSecurityResult

	for _, pol := range policies {
		if !scopeMatches(pol.Spec.AppliesTo, act) {
			continue
		}
		// Check resource/verb rules first
		for _, r := range pol.Spec.Rules {
			if load != nil && act.Namespace != "" && act.NamespaceLabels == nil && ruleRequiresNamespaceLabels(r, act) {
				act.NamespaceLabels, err = load()
				if err != nil {
					return false, "", nil, fmt.Errorf("load namespace labels for policy %s: %w", pol.Name, err)
				}
				if act.NamespaceLabels == nil {
					act.NamespaceLabels = map[string]string{}
				}
			}
			if ruleMatches(r, act) {
				metrics.PodSecurityDenied.WithLabelValues(act.ClusterID, pol.Name).Inc()
				return true, pol.Name, nil, nil
			}
		}
		// Check pod security rules for exec/attach/portforward
		if pol.Spec.PodSecurityRules != nil {
			result := e.evaluatePodSecurity(act, pol.Spec.PodSecurityRules)
			// Record metrics for pod security evaluation
			metrics.PodSecurityEvaluations.WithLabelValues(act.ClusterID, pol.Name, result.Action).Inc()
			if len(result.Factors) > 0 {
				for _, factor := range result.Factors {
					factorName := factor
					if idx := strings.Index(factor, ":"); idx > 0 {
						factorName = factor[:idx]
					}
					metrics.PodSecurityFactors.WithLabelValues(act.ClusterID, factorName).Inc()
				}
				metrics.PodSecurityRiskScore.WithLabelValues(act.ClusterID).Observe(float64(result.Score))
			}
			if result.Denied {
				metrics.PodSecurityDenied.WithLabelValues(act.ClusterID, pol.Name).Inc()
				return true, pol.Name, &result, nil
			}
			if result.Action == "warn" {
				metrics.PodSecurityWarnings.WithLabelValues(act.ClusterID, pol.Name).Inc()
				// Capture warning result but continue checking remaining policies
				// A later policy might still deny the action
				if warnResult == nil {
					warnResult = &result
				}
			}
		}
	}
	// Return warning result (if any) after confirming no policy denied
	return false, "", warnResult, nil
}

// RequiresNamespaceLabels reports whether any supplied action could be denied by
// a DenyPolicy namespace selector and therefore needs namespace labels for a
// complete evaluation. Pattern-only matches do not require labels.
func (e *Evaluator) RequiresNamespaceLabels(ctx context.Context, actions ...Action) (bool, error) {
	policies, err := e.listPolicies(ctx)
	if err != nil {
		return false, err
	}
	sortPoliciesByPrecedence(policies)

	for _, act := range actions {
		if act.Namespace == "" {
			continue
		}
		for _, pol := range policies {
			if !scopeMatches(pol.Spec.AppliesTo, act) {
				continue
			}
			for _, rule := range pol.Spec.Rules {
				if ruleRequiresNamespaceLabels(rule, act) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func sortPoliciesByPrecedence(policies []breakglassv1alpha1.DenyPolicy) {
	sort.SliceStable(policies, func(i, j int) bool {
		return denyPolicyPrecedence(policies[i]) < denyPolicyPrecedence(policies[j])
	})
}

func denyPolicyPrecedence(policy breakglassv1alpha1.DenyPolicy) int32 {
	if policy.Spec.Precedence == nil {
		return 100
	}
	return *policy.Spec.Precedence
}

// evaluatePodSecurity checks if the action should be denied based on pod security rules.
func (e *Evaluator) evaluatePodSecurity(act Action, rules *breakglassv1alpha1.PodSecurityRules) PodSecurityResult {
	// Check if this subresource should be evaluated
	if !e.shouldEvaluateSubresource(act.Subresource, rules.AppliesTo) {
		return PodSecurityResult{Denied: false, Action: "allow"}
	}

	// Check if pod is available
	if act.Pod == nil {
		failMode := rules.FailMode
		if failMode == "" {
			failMode = "closed" // default to secure
		}
		if failMode == "closed" {
			return PodSecurityResult{
				Denied: true,
				Reason: "pod spec unavailable for security evaluation (fail-closed)",
				Action: "deny",
			}
		}
		// fail-open: allow without evaluation
		e.log.Warnw("Pod security evaluation skipped: pod spec unavailable (fail-open)",
			"namespace", act.Namespace, "name", act.Name, "cluster", act.ClusterID)
		return PodSecurityResult{Denied: false, Action: "allow"}
	}

	// Check exemptions
	if e.isPodExempt(act.Pod, rules.Exemptions) {
		e.log.Debugw("Pod exempt from security evaluation",
			"pod", act.Pod.Name, "namespace", act.Pod.Namespace)
		return PodSecurityResult{Denied: false, Action: "allow"}
	}

	// Check escalation-level overrides
	overrides := act.PodSecurityOverrides
	if overrides != nil && overrides.Enabled {
		// Check namespace scope for overrides
		nsMatcher := utils.NewNamespaceMatcher(overrides.NamespaceScope)
		if !overrides.NamespaceScope.IsEmpty() && !nsMatcher.Matches(act.Pod.Namespace) {
			e.log.Debugw("Pod security overrides not applicable: namespace not in scope",
				"pod", act.Pod.Name, "namespace", act.Pod.Namespace, "namespaceScope", overrides.NamespaceScope)
			// Continue with normal evaluation - overrides don't apply to this namespace
			overrides = nil
		}
		if overrides != nil && overrides.RequireApproval && !act.PodSecurityOverrideApproved {
			overrides = nil // Unapproved relaxation must not change normal policy evaluation.
		}
	}

	// Detect risk factors
	factors := e.detectRiskFactors(act.Pod, rules.RiskFactors)

	// Check block factors (immediate deny if any present, unless exempted by override)
	exemptFactors := make(map[string]bool)
	if overrides != nil && overrides.Enabled {
		for _, f := range overrides.ExemptFactors {
			exemptFactors[f] = true
		}
	}

	for _, blocked := range rules.BlockFactors {
		// Skip if factor is exempted by escalation override
		if exemptFactors[blocked] {
			e.log.Debugw("Blocked factor exempted by escalation override",
				"factor", blocked, "pod", act.Pod.Name)
			continue
		}

		for _, detected := range factors {
			// Match the factor name (before any colon suffix like "privilegedContainer:nginx")
			factorName := detected
			if idx := strings.Index(detected, ":"); idx > 0 {
				factorName = detected[:idx]
			}
			if factorName == blocked {
				return PodSecurityResult{
					Denied:  true,
					Reason:  fmt.Sprintf("blocked security factor detected: %s", detected),
					Score:   0,
					Factors: factors,
					Action:  "deny",
				}
			}
		}
	}

	// Calculate risk score
	score := e.calculateRiskScore(act.Pod, rules.RiskFactors)

	// Check if escalation override allows higher score
	if overrides != nil && overrides.Enabled && overrides.MaxAllowedScore != nil {
		if score <= *overrides.MaxAllowedScore {
			e.log.Infow("Pod access allowed via escalation override",
				"score", score, "maxAllowed", *overrides.MaxAllowedScore,
				"pod", act.Pod.Name, "namespace", act.Pod.Namespace, "factors", factors)
			return PodSecurityResult{
				Denied:          false,
				Score:           score,
				Factors:         factors,
				Action:          "allow",
				Reason:          fmt.Sprintf("allowed by escalation override (score %d <= %d)", score, *overrides.MaxAllowedScore),
				OverrideApplied: true,
			}
		}
	}

	// Apply thresholds (evaluated in order)
	for _, t := range rules.Thresholds {
		if score <= t.MaxScore {
			result := PodSecurityResult{
				Score:   score,
				Factors: factors,
				Action:  t.Action,
			}
			switch t.Action {
			case "deny":
				result.Denied = true
				result.Reason = e.renderReason(t.Reason, score, factors, act.Pod)
				if result.Reason == "" {
					result.Reason = fmt.Sprintf("pod security risk score %d exceeds threshold", score)
				}
			case "warn":
				result.Denied = false
				// Render reason for audit events and structured logging
				result.Reason = e.renderReason(t.Reason, score, factors, act.Pod)
				if result.Reason == "" {
					result.Reason = fmt.Sprintf("pod security risk score %d triggered warning threshold", score)
				}
				e.log.Warnw("High-risk pod access allowed (warn threshold)",
					"score", score, "factors", factors, "reason", result.Reason,
					"pod", act.Pod.Name, "namespace", act.Pod.Namespace, "cluster", act.ClusterID)
			default: // allow
				result.Denied = false
			}
			return result
		}
	}

	// Score exceeds all thresholds - deny by default
	return PodSecurityResult{
		Denied:  true,
		Reason:  fmt.Sprintf("risk score %d exceeds all configured thresholds", score),
		Score:   score,
		Factors: factors,
		Action:  "deny",
	}
}

// shouldEvaluateSubresource checks if the given subresource should trigger pod security evaluation.
func (e *Evaluator) shouldEvaluateSubresource(subresource string, scope *breakglassv1alpha1.PodSecurityScope) bool {
	defaultSubresources := []string{"exec", "attach", "portforward"}
	subresources := defaultSubresources
	if scope != nil && len(scope.Subresources) > 0 {
		subresources = scope.Subresources
	}
	for _, s := range subresources {
		if s == subresource {
			return true
		}
	}
	return false
}

// isPodExempt checks if a pod is exempt from security evaluation.
func (e *Evaluator) isPodExempt(pod *corev1.Pod, exemptions *breakglassv1alpha1.PodSecurityExemptions) bool {
	if exemptions == nil {
		return false
	}
	// Check namespace exemption using NamespaceMatcher
	nsMatcher := utils.NewNamespaceMatcher(exemptions.Namespaces)
	if nsMatcher.Matches(pod.Namespace) {
		return true
	}
	// Check label exemption (all labels must match)
	if len(exemptions.PodLabels) > 0 {
		allMatch := true
		for k, v := range exemptions.PodLabels {
			labelValue, exists := pod.Labels[k]
			if !exists || labelValue != v {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

// allPodContainers flattens every container the pod runs into a single slice:
// regular containers, init containers AND ephemeral containers.
//
// Ephemeral containers matter specifically here: injecting one is the primary
// debug primitive this operator exposes, so a DenyPolicy that ignored them
// would exempt exactly the workload it is meant to guard. corev1.EphemeralContainer
// wraps an EphemeralContainerCommon with a field-for-field identical layout to
// corev1.Container (it exists only to forbid a few fields at the API level), so
// the risk-relevant fields — SecurityContext, VolumeMounts, Name — can be
// projected onto corev1.Container for uniform evaluation.
func allPodContainers(pod *corev1.Pod) []corev1.Container {
	if pod == nil {
		return nil
	}
	spec := pod.Spec
	out := make([]corev1.Container, 0,
		len(spec.Containers)+len(spec.InitContainers)+len(spec.EphemeralContainers))
	out = append(out, spec.Containers...)
	out = append(out, spec.InitContainers...)
	for _, ec := range spec.EphemeralContainers {
		out = append(out, corev1.Container(ec.EphemeralContainerCommon))
	}
	return out
}

// detectRiskFactors returns a list of detected risk factor names.
func (e *Evaluator) detectRiskFactors(pod *corev1.Pod, rf breakglassv1alpha1.RiskFactors) []string {
	factors := []string{}

	if pod.Spec.HostNetwork {
		factors = append(factors, "hostNetwork")
	}
	if pod.Spec.HostPID {
		factors = append(factors, "hostPID")
	}
	if pod.Spec.HostIPC {
		factors = append(factors, "hostIPC")
	}

	// Check all containers (regular, init AND ephemeral)
	allContainers := allPodContainers(pod)

	for _, c := range allContainers {
		if effectiveRunAsUser(pod, c) == 0 {
			factors = append(factors, fmt.Sprintf("runAsRoot:%s", c.Name))
		}
		if c.SecurityContext != nil {
			if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				factors = append(factors, fmt.Sprintf("privilegedContainer:%s", c.Name))
			}
			// Check capabilities
			if c.SecurityContext.Capabilities != nil {
				for _, capability := range c.SecurityContext.Capabilities.Add {
					if _, ok := rf.Capabilities[string(capability)]; ok {
						factors = append(factors, fmt.Sprintf("capability:%s:%s", capability, c.Name))
					}
				}
			}
		}
	}

	// Check for hostPath volumes
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil {
			if e.isHostPathWritable(pod, v.Name) {
				factors = append(factors, fmt.Sprintf("hostPathWritable:%s", v.Name))
			} else {
				factors = append(factors, fmt.Sprintf("hostPathReadOnly:%s", v.Name))
			}
		}
	}

	return factors
}

// calculateRiskScore computes the total risk score based on detected factors.
func (e *Evaluator) calculateRiskScore(pod *corev1.Pod, rf breakglassv1alpha1.RiskFactors) int {
	score := 0

	if pod.Spec.HostNetwork && rf.HostNetwork > 0 {
		score += rf.HostNetwork
	}
	if pod.Spec.HostPID && rf.HostPID > 0 {
		score += rf.HostPID
	}
	if pod.Spec.HostIPC && rf.HostIPC > 0 {
		score += rf.HostIPC
	}

	// Check all containers (regular, init AND ephemeral)
	allContainers := allPodContainers(pod)

	privilegedCount := 0
	rootCount := 0
	for _, c := range allContainers {
		if effectiveRunAsUser(pod, c) == 0 {
			rootCount++
		}
		if c.SecurityContext != nil {
			if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
				privilegedCount++
			}
			// Add capability scores
			if c.SecurityContext.Capabilities != nil {
				for _, capability := range c.SecurityContext.Capabilities.Add {
					if capScore, ok := rf.Capabilities[string(capability)]; ok {
						score += capScore
					}
				}
			}
		}
	}

	// Add privileged container score (once per pod, not per container)
	if privilegedCount > 0 && rf.PrivilegedContainer > 0 {
		score += rf.PrivilegedContainer
	}
	// Add runAsRoot score
	if rootCount > 0 && rf.RunAsRoot > 0 {
		score += rf.RunAsRoot
	}

	// Check hostPath volumes
	for _, v := range pod.Spec.Volumes {
		if v.HostPath != nil {
			if e.isHostPathWritable(pod, v.Name) {
				score += rf.HostPathWritable
			} else {
				score += rf.HostPathReadOnly
			}
		}
	}

	return score
}

func effectiveRunAsUser(pod *corev1.Pod, container corev1.Container) int64 {
	if container.SecurityContext != nil && container.SecurityContext.RunAsUser != nil {
		return *container.SecurityContext.RunAsUser
	}
	if pod != nil && pod.Spec.SecurityContext != nil && pod.Spec.SecurityContext.RunAsUser != nil {
		return *pod.Spec.SecurityContext.RunAsUser
	}
	return -1
}

// isHostPathWritable checks if a hostPath volume is mounted as writable by any container.
func (e *Evaluator) isHostPathWritable(pod *corev1.Pod, volumeName string) bool {
	// Regular, init AND ephemeral containers: a writable hostPath mount in an
	// injected ephemeral container is as dangerous as one in a regular container.
	allContainers := allPodContainers(pod)

	for _, c := range allContainers {
		for _, vm := range c.VolumeMounts {
			if vm.Name == volumeName {
				// ReadOnly defaults to false if not specified
				if !vm.ReadOnly {
					return true
				}
			}
		}
	}
	return false
}

// renderReason applies template variables to the reason string.
func (e *Evaluator) renderReason(reasonTmpl string, score int, factors []string, pod *corev1.Pod) string {
	if reasonTmpl == "" {
		return ""
	}

	tmpl, err := template.New("reason").Parse(reasonTmpl)
	if err != nil {
		e.log.Warnw("Failed to parse reason template", "error", err, "template", reasonTmpl)
		return reasonTmpl
	}

	data := map[string]interface{}{
		"Score":     score,
		"Factors":   strings.Join(factors, ", "),
		"Pod":       pod.Name,
		"Namespace": pod.Namespace,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		e.log.Warnw("Failed to render reason template", "error", err)
		return reasonTmpl
	}
	return buf.String()
}

func scopeMatches(s *breakglassv1alpha1.DenyPolicyScope, act Action) bool {
	if s == nil {
		return true
	}
	if len(s.Clusters) > 0 && !contains(s.Clusters, act.ClusterID) {
		return false
	}
	if len(s.Tenants) > 0 && !contains(s.Tenants, act.Tenant) {
		return false
	}
	if len(s.Sessions) > 0 && !contains(s.Sessions, act.Session) {
		return false
	}
	return true
}

func ruleMatches(r breakglassv1alpha1.DenyRule, act Action) bool {
	if !contains(r.Verbs, act.Verb) {
		return false
	}
	if !contains(r.APIGroups, act.APIGroup) {
		return false
	}
	if !contains(r.Resources, act.Resource) {
		return false
	}
	if len(r.Subresources) > 0 && !contains(r.Subresources, act.Subresource) && !contains(r.Subresources, "*") {
		return false
	}
	// Namespace-less list and watch requests can overlap any namespace filter.
	if !r.Namespaces.IsEmpty() && (act.Namespace != "" || (act.Verb != "list" && act.Verb != "watch")) {
		nsMatcher := utils.NewNamespaceMatcher(r.Namespaces)
		if act.NamespaceLabels != nil {
			if !nsMatcher.MatchesWithLabels(act.Namespace, act.NamespaceLabels) {
				return false
			}
		} else {
			// Without labels, only patterns can match.
			if r.Namespaces.HasSelectorTerms() && !r.Namespaces.HasPatterns() {
				return false
			}
			if !nsMatcher.Matches(act.Namespace) {
				return false
			}
		}
	}
	return ruleMatchesResourceName(r, act)
}

func ruleMatchesResourceName(r breakglassv1alpha1.DenyRule, act Action) bool {
	if len(r.ResourceNames) == 0 || act.Verb == "deletecollection" ||
		(act.Name == "" && (act.Verb == "list" || act.Verb == "watch")) {
		return true
	}
	return matchAny(r.ResourceNames, act.Name)
}

func ruleRequiresNamespaceLabels(r breakglassv1alpha1.DenyRule, act Action) bool {
	if !contains(r.Verbs, act.Verb) {
		return false
	}
	if !contains(r.APIGroups, act.APIGroup) {
		return false
	}
	if !contains(r.Resources, act.Resource) {
		return false
	}
	if len(r.Subresources) > 0 && !contains(r.Subresources, act.Subresource) && !contains(r.Subresources, "*") {
		return false
	}
	if !ruleMatchesResourceName(r, act) {
		return false
	}
	if r.Namespaces == nil || r.Namespaces.IsEmpty() || !r.Namespaces.HasSelectorTerms() {
		return false
	}
	if r.Namespaces.HasPatterns() && utils.NewNamespaceMatcher(r.Namespaces).Matches(act.Namespace) {
		return false
	}
	return true
}

func contains(sl []string, v string) bool {
	for _, s := range sl {
		if s == v || s == "*" {
			return true
		}
	}
	return false
}

// matchAny supports shell style * wildcard using filepath.Match
func matchAny(patterns []string, value string) bool {
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		ok, _ := filepath.Match(p, value)
		if ok {
			return true
		}
		if strings.Contains(p, "*") && value == "" {
			continue
		}
	}
	return false
}
