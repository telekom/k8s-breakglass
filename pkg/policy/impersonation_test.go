// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/impersonation"
)

// identityAction builds an identity-check action for tests.
func identityAction(verb, resource, name string) ImpersonationAction {
	return ImpersonationAction{
		Verb:             impersonation.ParseVerb(verb),
		IdentityResource: resource,
		Identity:         name,
	}
}

// actionCheck builds an action-check action for tests.
func actionCheck(verb, targetResource, targetGroup string) ImpersonationAction {
	return ImpersonationAction{
		Verb:           impersonation.ParseVerb(verb),
		TargetResource: targetResource,
		TargetAPIGroup: targetGroup,
	}
}

// TestImpersonationRuleMatches_EmptyRuleDeniesEverything asserts the documented
// "no impersonation on this cluster at all" form.
func TestImpersonationRuleMatches_EmptyRuleDeniesEverything(t *testing.T) {
	empty := breakglassv1alpha1.ImpersonationDenyRule{}

	actions := []ImpersonationAction{
		identityAction("impersonate", "users", "jane"),
		identityAction("impersonate:user-info", "users", "jane"),
		identityAction("impersonate:serviceaccount", "serviceaccounts", "probe"),
		identityAction("impersonate:arbitrary-node", "nodes", "worker-1"),
		identityAction("impersonate:associated-node", "nodes", "*"),
		actionCheck("impersonate-on:user-info:list", "pods", ""),
		// Even a verb we cannot parse must be caught by a rule that constrains nothing.
		identityAction("impersonate:some-future-mode", "users", "jane"),
	}

	for _, act := range actions {
		t.Run(act.Verb.Raw, func(t *testing.T) {
			if got, err := impersonationRuleMatches(empty, act); err != nil || !got {
				t.Errorf("empty rule did not match %q", act.Verb.Raw)
			}
		})
	}
}

func TestImpersonationRuleMatches_ModeScoping(t *testing.T) {
	tests := []struct {
		name      string
		modes     []breakglassv1alpha1.ImpersonationMode
		verb      string
		wantMatch bool
	}{
		{"user-info rule vs user-info check", []breakglassv1alpha1.ImpersonationMode{"user-info"}, "impersonate:user-info", true},
		{"user-info rule vs serviceaccount check", []breakglassv1alpha1.ImpersonationMode{"user-info"}, "impersonate:serviceaccount", false},
		{"legacy rule vs legacy check", []breakglassv1alpha1.ImpersonationMode{"legacy"}, "impersonate", true},
		{"legacy rule vs constrained check", []breakglassv1alpha1.ImpersonationMode{"legacy"}, "impersonate:user-info", false},
		{"constrained rule vs legacy check", []breakglassv1alpha1.ImpersonationMode{"user-info"}, "impersonate", false},
		{
			"multi-mode rule including legacy",
			[]breakglassv1alpha1.ImpersonationMode{"user-info", "legacy"},
			"impersonate", true,
		},
		{"node modes", []breakglassv1alpha1.ImpersonationMode{"arbitrary-node", "associated-node"}, "impersonate:arbitrary-node", true},
		{"node modes vs user-info", []breakglassv1alpha1.ImpersonationMode{"arbitrary-node", "associated-node"}, "impersonate:user-info", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule := breakglassv1alpha1.ImpersonationDenyRule{Modes: tc.modes}
			act := identityAction(tc.verb, "users", "jane")

			if got, err := impersonationRuleMatches(rule, act); err != nil || got != tc.wantMatch {
				t.Errorf("match = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

// TestImpersonationRuleMatches_LegacyFallbackEscapeHatch is the scenario the
// feature exists to close: denying only the constrained modes leaves legacy open.
func TestImpersonationRuleMatches_LegacyFallbackEscapeHatch(t *testing.T) {
	constrainedOnly := breakglassv1alpha1.ImpersonationDenyRule{
		Modes: []breakglassv1alpha1.ImpersonationMode{
			"user-info", "serviceaccount", "arbitrary-node", "associated-node",
		},
	}
	legacyCheck := identityAction("impersonate", "users", "jane")

	if got, err := impersonationRuleMatches(constrainedOnly, legacyCheck); err != nil || got {
		t.Fatal("a constrained-only rule matched the legacy check; the test's premise is wrong")
	}

	// Adding legacy closes the hatch.
	withLegacy := constrainedOnly
	withLegacy.Modes = append(append([]breakglassv1alpha1.ImpersonationMode{}, constrainedOnly.Modes...), "legacy")

	if got, err := impersonationRuleMatches(withLegacy, legacyCheck); err != nil || !got {
		t.Error("adding legacy to modes did not catch the legacy fallback check")
	}
}

func TestImpersonationRuleMatches_IdentityResourceScoping(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		IdentityResources: []string{"groups", "uids"},
	}

	tests := []struct {
		resource  string
		wantMatch bool
	}{
		{"groups", true},
		{"uids", true},
		{"users", false},
		{"nodes", false},
		{"serviceaccounts", false},
		{"userextras", false},
		// "*" is not a legal identityResources value, so it must not act as a wildcard.
		{"*", false},
	}

	for _, tc := range tests {
		t.Run(tc.resource, func(t *testing.T) {
			act := identityAction("impersonate:user-info", tc.resource, "x")
			if got, err := impersonationRuleMatches(rule, act); err != nil || got != tc.wantMatch {
				t.Errorf("match for resource %q = %v, want %v", tc.resource, got, tc.wantMatch)
			}
		})
	}
}

func TestImpersonationRuleMatches_IdentityGlobs(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		IdentityResources: []string{"users"},
		Identities:        []string{"admin-*", "root"},
	}

	tests := []struct {
		identity  string
		wantMatch bool
	}{
		{"admin-jane", true},
		{"admin-", true},
		{"root", true},
		{"jane", false},
		{"superadmin-jane", false},
		{"", false},
	}

	for _, tc := range tests {
		t.Run(tc.identity, func(t *testing.T) {
			act := identityAction("impersonate:user-info", "users", tc.identity)
			if got, err := impersonationRuleMatches(rule, act); err != nil || got != tc.wantMatch {
				t.Errorf("match for identity %q = %v, want %v", tc.identity, got, tc.wantMatch)
			}
		})
	}
}

// TestImpersonationRuleMatches_WildcardCollapseCannotBypass covers the apiserver's
// hardcoded behaviour of collapsing >= 4 per-item checks into a single "*" check.
//
// Without special handling, a policy listing specific usernames would be silently
// bypassed by requesting four identities at once.
func TestImpersonationRuleMatches_WildcardCollapseCannotBypass(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		IdentityResources: []string{"groups"},
		Identities:        []string{"cluster-admins"},
	}

	// The apiserver sends name="*" once the request names 4+ groups.
	collapsed := identityAction("impersonate:user-info", "groups", "*")

	if got, err := impersonationRuleMatches(rule, collapsed); err != nil || !got {
		t.Fatal("a wildcard-collapsed check bypassed a rule naming specific identities: " +
			"requesting 4+ groups at once would evade the policy entirely")
	}

	// A concrete non-matching identity must still not match.
	other := identityAction("impersonate:user-info", "groups", "devs")
	if got, err := impersonationRuleMatches(rule, other); err != nil || got {
		t.Error("rule matched an identity it does not name")
	}
}

func TestImpersonationRuleMatches_ActionVerbScoping(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		ActionVerbs: []string{"delete", "deletecollection"},
	}

	tests := []struct {
		name      string
		act       ImpersonationAction
		wantMatch bool
	}{
		{"delete matches", actionCheck("impersonate-on:user-info:delete", "pods", ""), true},
		{"deletecollection matches", actionCheck("impersonate-on:user-info:deletecollection", "pods", ""), true},
		{"list does not match", actionCheck("impersonate-on:user-info:list", "pods", ""), false},
		// An action-verb rule must not fire on an identity check.
		{"identity check does not match", identityAction("impersonate:user-info", "users", "jane"), false},
		{"legacy check does not match", identityAction("impersonate", "users", "jane"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := impersonationRuleMatches(rule, tc.act); err != nil || got != tc.wantMatch {
				t.Errorf("match = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

func TestImpersonationRuleMatches_ActionVerbWildcard(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{ActionVerbs: []string{"*"}}

	for _, verb := range []string{"get", "list", "create", "delete", "patch"} {
		act := actionCheck("impersonate-on:user-info:"+verb, "pods", "")
		if got, err := impersonationRuleMatches(rule, act); err != nil || !got {
			t.Errorf("wildcard actionVerbs did not match %q", verb)
		}
	}
}

func TestImpersonationRuleMatches_TargetScoping(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		ActionVerbs:     []string{"get", "list"},
		TargetResources: []string{"secrets"},
		TargetAPIGroups: []string{""},
	}

	tests := []struct {
		name      string
		act       ImpersonationAction
		wantMatch bool
	}{
		{"core secrets get", actionCheck("impersonate-on:user-info:get", "secrets", ""), true},
		{"core secrets list", actionCheck("impersonate-on:user-info:list", "secrets", ""), true},
		{"core pods get", actionCheck("impersonate-on:user-info:get", "pods", ""), false},
		{"other group secrets", actionCheck("impersonate-on:user-info:get", "secrets", "apps"), false},
		{"core secrets delete", actionCheck("impersonate-on:user-info:delete", "secrets", ""), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := impersonationRuleMatches(rule, tc.act); err != nil || got != tc.wantMatch {
				t.Errorf("match = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

func TestImpersonationRuleMatches_ExtraKeys(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		IdentityResources: []string{"userextras"},
		ExtraKeys:         []string{"example.com/*"},
	}

	tests := []struct {
		extraKey  string
		wantMatch bool
	}{
		{"example.com/scopes", true},
		{"example.com/", true},
		{"other.com/scopes", false},
		{"", false},
	}

	for _, tc := range tests {
		t.Run(tc.extraKey, func(t *testing.T) {
			act := identityAction("impersonate:user-info", "userextras", "value")
			act.ExtraKey = tc.extraKey
			if got, err := impersonationRuleMatches(rule, act); err != nil || got != tc.wantMatch {
				t.Errorf("match for extraKey %q = %v, want %v", tc.extraKey, got, tc.wantMatch)
			}
		})
	}
}

func TestImpersonationRuleMatches_ServiceAccountNamespaces(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		IdentityResources: []string{"serviceaccounts"},
		Namespaces: &breakglassv1alpha1.NamespaceFilter{
			Patterns: []string{"kube-*"},
		},
	}

	tests := []struct {
		namespace string
		wantMatch bool
	}{
		{"kube-system", true},
		{"kube-public", true},
		{"default", false},
		{"my-kube-system", false},
	}

	for _, tc := range tests {
		t.Run(tc.namespace, func(t *testing.T) {
			act := identityAction("impersonate:serviceaccount", "serviceaccounts", "sa")
			act.IdentityNamespace = tc.namespace
			if got, err := impersonationRuleMatches(rule, act); err != nil || got != tc.wantMatch {
				t.Errorf("match for namespace %q = %v, %v; want %v, nil", tc.namespace, got, err, tc.wantMatch)
			}
		})
	}
}

func TestImpersonationSelectorDistinguishesUnavailableAndUnlabeled(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		Namespaces: &breakglassv1alpha1.NamespaceFilter{SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{
			MatchExpressions: []breakglassv1alpha1.NamespaceSelectorRequirement{{
				Key: "trusted", Operator: breakglassv1alpha1.NamespaceSelectorOpDoesNotExist,
			}},
		}}},
	}
	act := identityAction("impersonate:serviceaccount", "serviceaccounts", "worker")
	act.IdentityNamespace = "team"
	if _, err := impersonationRuleMatches(rule, act); err == nil {
		t.Fatal("missing labels and no loader must fail evaluation")
	}
	act.LoadNamespaceLabels = func() (map[string]string, error) { return nil, nil }
	if matched, err := impersonationRuleMatches(rule, act); err != nil || !matched {
		t.Fatalf("unlabeled namespace must match DoesNotExist: %v, %v", matched, err)
	}
	act.NamespaceLabels = map[string]string{"trusted": "true"}
	if matched, err := impersonationRuleMatches(rule, act); err != nil || matched {
		t.Fatalf("existing labels must take precedence: %v, %v", matched, err)
	}
}

func TestImpersonationNamespaceRuleMatches(t *testing.T) {
	rule := breakglassv1alpha1.ImpersonationDenyRule{
		Namespaces: &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"*"}},
	}
	user := identityAction("impersonate:user-info", "users", "target")
	if matched, err := impersonationRuleMatches(rule, user); err != nil || !matched {
		t.Fatalf("stored wildcard rule lost its denial of a user: %v, %v", matched, err)
	}
	named := breakglassv1alpha1.ImpersonationDenyRule{Namespaces: &breakglassv1alpha1.NamespaceFilter{
		Patterns:      []string{"prod"},
		SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"env": "prod"}}},
	}}
	if matched, err := impersonationRuleMatches(named, user); err != nil || matched {
		t.Fatalf("named namespace matched a user: %v, %v", matched, err)
	}
	sa := identityAction("impersonate", "serviceaccounts", "worker")
	sa.IdentityNamespace = "prod"
	if matched, err := impersonationRuleMatches(rule, sa); err != nil || !matched {
		t.Fatalf("legacy service account did not match: %v, %v", matched, err)
	}
	action := actionCheck("impersonate-on:serviceaccount:get", "pods", "")
	if matched, err := impersonationRuleMatches(rule, action); err != nil || matched {
		t.Errorf("namespace-only rule affected an action: %v, %v", matched, err)
	}
	rule.ActionVerbs = []string{"get"}
	if matched, err := impersonationRuleMatches(rule, sa); err != nil || matched {
		t.Errorf("mixed rule matched identity %q: %v, %v", sa.Verb.Raw, matched, err)
	}
	if matched, err := impersonationRuleMatches(rule, action); err == nil || matched {
		t.Errorf("mixed rule matching action = (%v, %v), want (false, error)", matched, err)
	}
	rule.Namespaces = &breakglassv1alpha1.NamespaceFilter{}
	if matched, err := impersonationRuleMatches(rule, action); err != nil || !matched {
		t.Errorf("empty namespace filter blocked an action rule: %v, %v", matched, err)
	}
}

// TestImpersonationRuleMatches_MalformedVerbOnlyMatchesBroadRules asserts we do
// not evaluate attributes parsed out of a verb we already know is bogus.
func TestImpersonationRuleMatches_MalformedVerbOnlyMatchesBroadRules(t *testing.T) {
	malformed := identityAction("impersonate:some-future-mode", "users", "jane")

	if got, err := impersonationRuleMatches(breakglassv1alpha1.ImpersonationDenyRule{}, malformed); err != nil || !got {
		t.Error("empty rule did not match a malformed verb")
	}

	narrow := []breakglassv1alpha1.ImpersonationDenyRule{
		{Modes: []breakglassv1alpha1.ImpersonationMode{"user-info"}},
		{IdentityResources: []string{"users"}},
		{Identities: []string{"jane"}},
		{ActionVerbs: []string{"list"}},
	}
	for i, rule := range narrow {
		if got, err := impersonationRuleMatches(rule, malformed); err != nil || got {
			t.Errorf("narrow rule %d matched a malformed verb; its attributes are not trustworthy", i)
		}
	}
}

func TestDefaultImpersonationDenyReason(t *testing.T) {
	tests := []struct {
		name     string
		act      ImpersonationAction
		wantSubs []string
	}{
		{
			"legacy",
			identityAction("impersonate", "users", "jane"),
			[]string{"legacy", "unconstrained", "users", "jane"},
		},
		{
			"identity",
			identityAction("impersonate:user-info", "groups", "cluster-admins"),
			[]string{"constrained", "user-info", "groups", "cluster-admins"},
		},
		{
			"action",
			actionCheck("impersonate-on:user-info:delete", "secrets", ""),
			[]string{"delete", "user-info", "secrets"},
		},
		{
			"malformed",
			identityAction("impersonate:future", "users", "jane"),
			[]string{"unrecognised", "impersonate:future"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := defaultImpersonationDenyReason(tc.act)
			for _, sub := range tc.wantSubs {
				if !strings.Contains(got, sub) {
					t.Errorf("reason %q does not contain %q", got, sub)
				}
			}
		})
	}
}

func TestDefaultImpersonationDenyReason_EmptyFieldsRenderReadably(t *testing.T) {
	act := identityAction("impersonate:user-info", "", "")
	got := defaultImpersonationDenyReason(act)

	if strings.Contains(got, `""`) && !strings.Contains(got, "(any)") {
		t.Errorf("reason %q renders empty fields as bare quotes rather than (any)", got)
	}
}

func TestImpersonationRuleMatches_ExactFieldsAndIdentityWildcard(t *testing.T) {
	tests := []struct {
		name string
		rule breakglassv1alpha1.ImpersonationDenyRule
		act  ImpersonationAction
		want bool
	}{
		{
			name: "asterisk is not a mode wildcard",
			rule: breakglassv1alpha1.ImpersonationDenyRule{Modes: []breakglassv1alpha1.ImpersonationMode{"*"}},
			act:  identityAction("impersonate:user-info", "users", "jane"),
		},
		{
			name: "asterisk is not an identity-resource wildcard",
			rule: breakglassv1alpha1.ImpersonationDenyRule{IdentityResources: []string{"*"}},
			act:  identityAction("impersonate:user-info", "users", "jane"),
		},
		{
			name: "asterisk remains an identity wildcard",
			rule: breakglassv1alpha1.ImpersonationDenyRule{Identities: []string{"*"}},
			act:  identityAction("impersonate:user-info", "users", "jane"),
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := impersonationRuleMatches(tc.rule, tc.act); err != nil || got != tc.want {
				t.Errorf("impersonationRuleMatches() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsUnconstrainedRule(t *testing.T) {
	if !isUnconstrainedRule(breakglassv1alpha1.ImpersonationDenyRule{}) {
		t.Error("empty rule not reported as unconstrained")
	}
	// Reason is metadata, not a constraint, so it must not make a rule narrow.
	if !isUnconstrainedRule(breakglassv1alpha1.ImpersonationDenyRule{Reason: "nope"}) {
		t.Error("a rule with only a reason was reported as constrained")
	}

	narrow := []breakglassv1alpha1.ImpersonationDenyRule{
		{Modes: []breakglassv1alpha1.ImpersonationMode{"user-info"}},
		{IdentityResources: []string{"users"}},
		{Identities: []string{"jane"}},
		{ExtraKeys: []string{"k"}},
		{ActionVerbs: []string{"get"}},
		{TargetResources: []string{"pods"}},
		{TargetAPIGroups: []string{""}},
		{Namespaces: &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"x"}}},
	}
	for i, rule := range narrow {
		if isUnconstrainedRule(rule) {
			t.Errorf("narrow rule %d reported as unconstrained", i)
		}
	}
}
