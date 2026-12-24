// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDenyPolicy_ValidateCreate_Valid(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "valid-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	warnings, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDenyPolicy_ValidateCreate_MissingVerbs(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{}, // missing
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing verbs")
	}
}

func TestDenyPolicy_ValidateCreate_MissingAPIGroups(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{}, // missing
					Resources: []string{"pods"},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing apiGroups")
	}
}

func TestDenyPolicy_ValidateCreate_MissingResources(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{}, // missing
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing resources")
	}
}

func TestDenyPolicy_ValidateCreate_NegativeMaxScore(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
			PodSecurityRules: &breakglassv1alpha1.PodSecurityRules{
				Thresholds: []breakglassv1alpha1.RiskThreshold{
					{
						MaxScore: -10, // negative
					},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("ValidateCreate() expected error for negative maxScore")
	}
}

func TestDenyPolicy_ValidateCreate_MultipleRules(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "multi-rule-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
				{
					Verbs:     []string{"patch"},
					APIGroups: []string{"apps"},
					Resources: []string{"deployments"},
				},
			},
		},
	}

	warnings, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDenyPolicy_ValidateUpdate(t *testing.T) {
	ctx := context.Background()
	oldPolicy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}
	newPolicy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete", "patch"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	warnings, err := (&DenyPolicyCustomValidator{}).ValidateUpdate(ctx, oldPolicy, newPolicy)
	if err != nil {
		t.Errorf("ValidateUpdate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateUpdate() unexpected warnings: %v", warnings)
	}
}

func TestDenyPolicy_ValidateDelete(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "policy",
		},
	}

	warnings, err := (&DenyPolicyCustomValidator{}).ValidateDelete(ctx, policy)
	if err != nil {
		t.Errorf("ValidateDelete() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateDelete() unexpected warnings: %v", warnings)
	}
}

func TestDenyPolicy_ValidateCreate_InvalidSpec(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "policy"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					APIGroups: []string{""},
					Resources: []string{"pods"},
					// missing verbs
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing rules")
	}
}

func TestDenyPolicy_ValidateUpdate_InvalidSpec(t *testing.T) {
	ctx := context.Background()

	oldPolicy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	newPolicy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"get"},
					Resources: []string{"pods"},
					// missing apiGroups
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateUpdate(ctx, oldPolicy, newPolicy)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid new spec")
	}
}

func TestDenyPolicy_ValidateUpdate_Invalid(t *testing.T) {
	ctx := context.Background()

	oldPolicy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	newPolicy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{}, // empty - invalid
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateUpdate(ctx, oldPolicy, newPolicy)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid spec")
	}
}

func TestDenyPolicy_ValidateCreate_EmptyRules(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "empty-rules-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{}, // empty rules with no podSecurityRules is now invalid (also rejected by CEL rule at admission time)
		},
	}

	warnings, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Fatal("ValidateCreate() expected error for empty rules with no podSecurityRules")
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, "at least one deny rule, impersonationRules or podSecurityRules must be specified") {
		t.Errorf("ValidateCreate() error should mention the deny rule requirement, got: %s", errMsg)
	}
}

func TestDenyPolicy_ValidateCreate_WithScope(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "scoped-policy",
		},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			AppliesTo: &breakglassv1alpha1.DenyPolicyScope{
				Clusters: []string{"cluster-1"},
				Tenants:  []string{"tenant-a"},
			},
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	warnings, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDenyPolicy_ValidateCreate_EmptyAPIGroups(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "empty-apigroups"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{}, // empty
					Resources: []string{"pods"},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("expected error for empty apiGroups")
	}
}

func TestDenyPolicy_ValidateCreate_EmptyResourcesTwo(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "empty-resources"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{}, // empty
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("expected error for empty resources")
	}
}

func TestDenyPolicy_ValidateCreate_NegativePrecedence(t *testing.T) {
	ctx := context.Background()
	precedence := int32(-5)
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "negative-precedence"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Precedence: &precedence,
			Rules: []breakglassv1alpha1.DenyRule{
				{
					Verbs:     []string{"delete"},
					APIGroups: []string{""},
					Resources: []string{"pods"},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("expected error for negative precedence")
	}
}

func TestDenyPolicy_ValidateCreate_NegativeMaxScoreTwo(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "negative-score"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			PodSecurityRules: &breakglassv1alpha1.PodSecurityRules{
				Thresholds: []breakglassv1alpha1.RiskThreshold{
					{
						MaxScore: -5, // negative
						Action:   "warn",
					},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err == nil {
		t.Error("expected error for negative maxScore")
	}
}

func TestDenyPolicy_ValidateCreate_ValidPodSecurityRules(t *testing.T) {
	ctx := context.Background()
	policy := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "valid-psr"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			PodSecurityRules: &breakglassv1alpha1.PodSecurityRules{
				Thresholds: []breakglassv1alpha1.RiskThreshold{
					{
						MaxScore: 10,
						Action:   "deny",
					},
				},
			},
		},
	}

	_, err := (&DenyPolicyCustomValidator{}).ValidateCreate(ctx, policy)
	if err != nil {
		t.Errorf("unexpected error for valid podSecurityRules: %v", err)
	}
}

func TestDenyPolicy_MigrateNamespacedActionRule(t *testing.T) {
	ctx := context.Background()
	validator := &DenyPolicyCustomValidator{}
	stored := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "imp-action-policy"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			ImpersonationRules: []breakglassv1alpha1.ImpersonationDenyRule{{
				ActionVerbs: []string{"get"},
				Namespaces:  &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"prod"}},
			}},
		},
	}
	migrated := stored.DeepCopy()
	migrated.Spec.ImpersonationRules[0].Namespaces = nil
	if _, err := validator.ValidateCreate(ctx, stored); err == nil || !strings.Contains(err.Error(), "spec.impersonationRules[0].namespaces") {
		t.Errorf("expected create to reject the namespace filter, got %v", err)
	}
	if _, err := validator.ValidateUpdate(ctx, stored, migrated); err != nil {
		t.Errorf("migration was rejected: %v", err)
	}
	if _, err := validator.ValidateUpdate(ctx, migrated, stored); err == nil {
		t.Error("update reintroduced an identity namespace on an action rule")
	}
}
