// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func testKubectlOperation(id string, state breakglassv1alpha1.KubectlDebugOperationState) breakglassv1alpha1.KubectlDebugOperation {
	return breakglassv1alpha1.KubectlDebugOperation{
		ID: id, Kind: "ephemeral-container", State: state,
		TargetPod:          breakglassv1alpha1.KubectlDebugOperationTargetPod{Namespace: "default", Name: "pod", UID: types.UID("pod-uid")},
		EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{Name: "debugger", Image: "busybox", ContainerDigest: "container-digest", SecurityContextDigest: "security-digest"},
		RequestedBy:        "alice", PreparedAt: metav1.Now(),
	}
}

func validateOperationUpdate(t *testing.T, oldOperations, newOperations []breakglassv1alpha1.KubectlDebugOperation) error {
	t.Helper()
	oldSession := &breakglassv1alpha1.DebugSession{Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice"}, Status: breakglassv1alpha1.DebugSessionStatus{KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{Operations: oldOperations}}}
	newSession := oldSession.DeepCopy()
	newSession.Status.KubectlDebugStatus.Operations = newOperations
	_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), oldSession, newSession)
	return err
}

func TestDebugSessionValidateUpdateKubectlOperationsAdmission(t *testing.T) {
	prepared := testKubectlOperation("prepared", breakglassv1alpha1.KubectlDebugOperationPrepared)
	terminal := prepared
	terminal.State = breakglassv1alpha1.KubectlDebugOperationCompleted
	terminal.CompletedAt = ptrTime(metav1.Now())

	tests := []struct {
		name string
		old  []breakglassv1alpha1.KubectlDebugOperation
		new  []breakglassv1alpha1.KubectlDebugOperation
		want bool
	}{
		{"prepared deletion", []breakglassv1alpha1.KubectlDebugOperation{prepared}, nil, true},
		{"prepared intent mutation", []breakglassv1alpha1.KubectlDebugOperation{prepared}, []breakglassv1alpha1.KubectlDebugOperation{{ID: prepared.ID, Kind: prepared.Kind, State: breakglassv1alpha1.KubectlDebugOperationPrepared, TargetPod: prepared.TargetPod, EphemeralContainer: prepared.EphemeralContainer, RequestedBy: "mallory", PreparedAt: prepared.PreparedAt}}, true},
		{"new terminal", nil, []breakglassv1alpha1.KubectlDebugOperation{terminal}, true},
		{"duplicate IDs", []breakglassv1alpha1.KubectlDebugOperation{prepared}, []breakglassv1alpha1.KubectlDebugOperation{prepared, prepared}, true},
		{"valid completion", []breakglassv1alpha1.KubectlDebugOperation{prepared}, []breakglassv1alpha1.KubectlDebugOperation{terminal}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateOperationUpdate(t, tt.old, tt.new); (err != nil) != tt.want {
				t.Fatalf("ValidateUpdate() error = %v, want error %v", err, tt.want)
			}
		})
	}
}

func TestDebugSessionValidateUpdateKubectlOperationCompaction(t *testing.T) {
	old := make([]breakglassv1alpha1.KubectlDebugOperation, 0, breakglassv1alpha1.MaxKubectlDebugOperationHistory)
	for i := 0; i < breakglassv1alpha1.MaxKubectlDebugOperationHistory; i++ {
		old = append(old, testKubectlOperation(string(rune('a'+i)), breakglassv1alpha1.KubectlDebugOperationCompleted))
	}
	prepared := testKubectlOperation("prepared", breakglassv1alpha1.KubectlDebugOperationPrepared)
	old = append(old, prepared)
	completed := prepared
	completed.State = breakglassv1alpha1.KubectlDebugOperationCompleted
	completed.CompletedAt = ptrTime(metav1.Now())
	newOperations := append([]breakglassv1alpha1.KubectlDebugOperation{}, old[1:]...)
	newOperations[len(newOperations)-1] = completed
	if err := validateOperationUpdate(t, old, newOperations); err != nil {
		t.Fatalf("valid oldest-terminal compaction rejected: %v", err)
	}
	nonPrefix := append([]breakglassv1alpha1.KubectlDebugOperation{}, old[:1]...)
	nonPrefix = append(nonPrefix, old[2:]...)
	nonPrefix[len(nonPrefix)-1] = completed
	if err := validateOperationUpdate(t, old, nonPrefix); err == nil {
		t.Fatal("non-prefix terminal compaction accepted")
	}
}

func TestDebugSessionValidateUpdateKubectlOperationCleanupRaceResult(t *testing.T) {
	oldTerminals := make([]breakglassv1alpha1.KubectlDebugOperation, 0, breakglassv1alpha1.MaxKubectlDebugOperationHistory+1)
	for i := 0; i < breakglassv1alpha1.MaxKubectlDebugOperationHistory+1; i++ {
		oldTerminals = append(oldTerminals, testKubectlOperation("terminal-"+string(rune('a'+i)), breakglassv1alpha1.KubectlDebugOperationCompleted))
	}
	prepared := testKubectlOperation("prepared", breakglassv1alpha1.KubectlDebugOperationPrepared)
	completed := prepared
	completed.State = breakglassv1alpha1.KubectlDebugOperationCompleted
	completed.CompletedAt = ptrTime(metav1.Now())
	old := append(append([]breakglassv1alpha1.KubectlDebugOperation{}, oldTerminals...), prepared)
	current := append(append([]breakglassv1alpha1.KubectlDebugOperation{}, oldTerminals[2:]...), completed)
	if err := validateOperationUpdate(t, old, current); err != nil {
		t.Fatalf("cleanup race completion rejected: %v", err)
	}
	if err := validateOperationUpdate(t, old, append([]breakglassv1alpha1.KubectlDebugOperation{completed}, oldTerminals[2:]...)); err == nil {
		t.Fatal("cleanup race reordered retained terminal evidence")
	}
}

func ptrTime(value metav1.Time) *metav1.Time { return &value }

func TestDebugSessionValidateUpdateRejectsTerminalSwapWithoutCompaction(t *testing.T) {
	first := testKubectlOperation("first", breakglassv1alpha1.KubectlDebugOperationCompleted)
	second := testKubectlOperation("second", breakglassv1alpha1.KubectlDebugOperationCompleted)
	old := []breakglassv1alpha1.KubectlDebugOperation{first, second}
	if err := validateOperationUpdate(t, old, old); err != nil {
		t.Fatalf("unchanged history rejected: %v", err)
	}
	if err := validateOperationUpdate(t, old, []breakglassv1alpha1.KubectlDebugOperation{second, first}); err == nil {
		t.Fatal("retained terminal swap accepted without compaction")
	}
}

func TestDebugSessionValidateUpdateExpiredOperationOutcomeOnly(t *testing.T) {
	old := &breakglassv1alpha1.DebugSession{
		Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: ptrTime(metav1.NewTime(time.Now().Add(-time.Minute))),
			KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{
				testKubectlOperation("failed", breakglassv1alpha1.KubectlDebugOperationPrepared),
				testKubectlOperation("still-prepared", breakglassv1alpha1.KubectlDebugOperationPrepared),
			}},
		},
	}
	valid := old.DeepCopy()
	valid.Status.KubectlDebugStatus.Operations[0].State = breakglassv1alpha1.KubectlDebugOperationFailed
	valid.Status.KubectlDebugStatus.Operations[0].CompletedAt = ptrTime(metav1.Now())
	valid.Status.KubectlDebugStatus.Operations[0].Message = "expired before target write"
	tests := []struct {
		name   string
		mutate func(*breakglassv1alpha1.DebugSession)
	}{
		{"session message", func(s *breakglassv1alpha1.DebugSession) { s.Status.Message = "changed" }},
		{"expiry", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.ExpiresAt = ptrTime(metav1.NewTime(time.Now().Add(time.Hour)))
		}},
		{"participant", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.Participants = []breakglassv1alpha1.DebugSessionParticipant{{User: "mallory"}}
		}},
		{"subsecond expiry", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.ExpiresAt = ptrTime(metav1.NewTime(s.Status.ExpiresAt.Add(time.Nanosecond)))
		}},
		{"allowed pod", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.AllowedPods = []breakglassv1alpha1.AllowedPodRef{{Name: "another", Namespace: "default"}}
		}},
		{"injected reference", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.KubectlDebugStatus.EphemeralContainersInjected = []breakglassv1alpha1.EphemeralContainerRef{{ContainerName: "another"}}
		}},
		{"copied reference", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.KubectlDebugStatus.CopiedPods = []breakglassv1alpha1.CopiedPodRef{{}}
		}},
		{"new prepared", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.KubectlDebugStatus.Operations = append(s.Status.KubectlDebugStatus.Operations, testKubectlOperation("new", breakglassv1alpha1.KubectlDebugOperationPrepared))
		}},
		{"missing completion timestamp", func(s *breakglassv1alpha1.DebugSession) { s.Status.KubectlDebugStatus.Operations[0].CompletedAt = nil }},
		{"changed intent", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.KubectlDebugStatus.Operations[0].RequestedBy = "mallory"
		}},
		{"retained prepared message", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.KubectlDebugStatus.Operations[1].Message = "changed"
		}},
		{"retained prepared timestamp", func(s *breakglassv1alpha1.DebugSession) {
			s.Status.KubectlDebugStatus.Operations[1].CompletedAt = ptrTime(metav1.Now())
		}},
		{"spec", func(s *breakglassv1alpha1.DebugSession) { s.Spec.RequestedBy = "mallory" }},
	}
	for _, outcome := range []breakglassv1alpha1.KubectlDebugOperationState{breakglassv1alpha1.KubectlDebugOperationFailed, breakglassv1alpha1.KubectlDebugOperationUnknown, breakglassv1alpha1.KubectlDebugOperationCompleted} {
		candidate := valid.DeepCopy()
		candidate.Status.KubectlDebugStatus.Operations[0].State = outcome
		if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, candidate); err != nil {
			t.Fatalf("evidence-only %s rejected: %v", outcome, err)
		}
		if breakglassv1alpha1.AllowsExpiredActiveEphemeralOperationFailure(old.Status, candidate.Status, time.Now()) != (outcome == breakglassv1alpha1.KubectlDebugOperationFailed) {
			t.Fatal("failure-only compatibility predicate changed")
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			invalid := valid.DeepCopy()
			tt.mutate(invalid)
			if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, invalid); err == nil {
				t.Fatal("unrelated change accepted alongside expired operation failure")
			}
		})
	}
}

func TestDebugSessionValidateUpdateExpiredFailureCompaction(t *testing.T) {
	old := &breakglassv1alpha1.DebugSession{
		Spec:   breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: ptrTime(metav1.NewTime(time.Now().Add(-time.Minute))), KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{}},
	}
	for i := 0; i < breakglassv1alpha1.MaxKubectlDebugOperationHistory; i++ {
		old.Status.KubectlDebugStatus.Operations = append(old.Status.KubectlDebugStatus.Operations, testKubectlOperation(string(rune('a'+i)), breakglassv1alpha1.KubectlDebugOperationCompleted))
	}
	prepared := testKubectlOperation("prepared", breakglassv1alpha1.KubectlDebugOperationPrepared)
	old.Status.KubectlDebugStatus.Operations = append(old.Status.KubectlDebugStatus.Operations, prepared)
	valid := old.DeepCopy()
	valid.Status.KubectlDebugStatus.Operations = valid.Status.KubectlDebugStatus.Operations[1:]
	finalized := &valid.Status.KubectlDebugStatus.Operations[len(valid.Status.KubectlDebugStatus.Operations)-1]
	finalized.State = breakglassv1alpha1.KubectlDebugOperationFailed
	finalized.CompletedAt = ptrTime(metav1.Now())
	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, valid); err != nil {
		t.Fatalf("valid oldest-terminal compaction rejected: %v", err)
	}
	invalid := valid.DeepCopy()
	invalid.Status.KubectlDebugStatus.Operations[0], invalid.Status.KubectlDebugStatus.Operations[1] = invalid.Status.KubectlDebugStatus.Operations[1], invalid.Status.KubectlDebugStatus.Operations[0]
	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, invalid); err == nil {
		t.Fatal("terminal reorder accepted with expired operation failure")
	}
}
