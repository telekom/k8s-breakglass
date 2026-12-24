package v1alpha1

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBreakglassEscalationSetAndGetCondition(t *testing.T) {
	be := &BreakglassEscalation{}
	cond := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Init"}

	be.SetCondition(cond)
	if got := be.GetCondition("Ready"); got == nil || got.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready condition to be stored, got %#v", got)
	}

	updated := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "NotReady"}
	be.SetCondition(updated)
	got := be.GetCondition("Ready")
	if got == nil || got.Status != metav1.ConditionFalse || got.Reason != "NotReady" {
		t.Fatalf("expected updated Ready condition, got %#v", got)
	}
}

func TestBreakglassEscalationGetConditionMissing(t *testing.T) {
	be := &BreakglassEscalation{}
	if be.GetCondition("Unknown") != nil {
		t.Fatal("expected missing condition to return nil")
	}
}

func TestValidateBreakglassEscalationSpec_Nil(t *testing.T) {
	errs := validateBreakglassEscalationSpec(context.Background(), nil)
	if errs != nil {
		t.Fatalf("expected nil for nil escalation, got: %v", errs)
	}
}

func TestValidateBreakglassEscalationSpec_WithEscalation(t *testing.T) {
	// Test with valid escalation - needs escalatedGroup plus either allowed.clusters or clusterConfigRefs
	validEsc := &BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{Name: "valid-esc"},
		Spec: BreakglassEscalationSpec{
			EscalatedGroup:    "ops-team",
			ClusterConfigRefs: []string{"cluster-1"}, // Required: cluster targets
			Approvers: BreakglassEscalationApprovers{
				Users: []string{"approver@example.com"},
			},
		},
	}
	errs := validateBreakglassEscalationSpec(context.Background(), validEsc)
	if len(errs) != 0 {
		t.Fatalf("expected no errors for valid escalation, got: %v", errs)
	}

	// Test with invalid escalation (missing required fields)
	invalidEsc := &BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{Name: "invalid-esc"},
		Spec: BreakglassEscalationSpec{
			EscalatedGroup: "", // Empty - should fail
		},
	}
	errs = validateBreakglassEscalationSpec(context.Background(), invalidEsc)
	if len(errs) == 0 {
		t.Fatal("expected errors for invalid escalation with empty escalatedGroup")
	}
}
