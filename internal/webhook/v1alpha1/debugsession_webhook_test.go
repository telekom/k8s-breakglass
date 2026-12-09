// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDebugSession_ValidateCreate_Valid(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "valid-session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:           "production",
			TemplateRef:       "standard-debug",
			RequestedBy:       "user@example.com",
			RequestedDuration: "2h",
			Reason:            "Investigating issue",
		},
	}

	warnings, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugSession_ValidateCreate_MissingCluster(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "invalid-session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "", // missing
			TemplateRef: "template",
			RequestedBy: "user@example.com",
		},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing cluster")
	}
}

func TestDebugSession_ValidateCreate_MissingTemplateRef(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "invalid-session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "cluster",
			TemplateRef: "", // missing
			RequestedBy: "user@example.com",
		},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing templateRef")
	}
}

func TestDebugSession_ValidateCreate_MissingRequestedBy(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "invalid-session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "cluster",
			TemplateRef: "template",
			RequestedBy: "", // missing
		},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing requestedBy")
	}
}

func TestDebugSession_ValidateCreate_InvalidDuration(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "invalid-session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:           "cluster",
			TemplateRef:       "template",
			RequestedBy:       "user@example.com",
			RequestedDuration: "invalid", // invalid duration
		},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
	if err == nil {
		t.Error("ValidateCreate() expected error for invalid duration")
	}
}

func TestDebugSession_ValidateCreate_NonPositiveDuration(t *testing.T) {
	ctx := context.Background()
	for _, duration := range []string{"0", "-1h"} {
		t.Run(duration, func(t *testing.T) {
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "invalid-session",
					Namespace: "breakglass",
				},
				Spec: breakglassv1alpha1.DebugSessionSpec{
					Cluster:           "cluster",
					TemplateRef:       "template",
					RequestedBy:       "user@example.com",
					RequestedDuration: duration,
				},
			}

			_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
			if err == nil {
				t.Errorf("ValidateCreate() expected error for non-positive duration %q", duration)
			}
		})
	}
}

func TestDebugSession_ValidateCreate_ValidDurations(t *testing.T) {
	ctx := context.Background()
	validDurations := []string{"1h", "30m", "2h30m", "24h", "1h30m45s", ""}

	for _, duration := range validDurations {
		t.Run("duration_"+duration, func(t *testing.T) {
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "session",
					Namespace: "breakglass",
				},
				Spec: breakglassv1alpha1.DebugSessionSpec{
					Cluster:           "cluster",
					TemplateRef:       "template",
					RequestedBy:       "user@example.com",
					RequestedDuration: duration,
				},
			}

			_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
			if err != nil {
				t.Errorf("ValidateCreate() unexpected error for duration %q: %v", duration, err)
			}
		})
	}
}

func TestDebugSession_ValidateUpdate(t *testing.T) {
	ctx := context.Background()
	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "cluster",
			TemplateRef: "template",
			RequestedBy: "user@example.com",
		},
	}
	newSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "session",
			Namespace: "breakglass",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "cluster",
			TemplateRef: "template",
			RequestedBy: "user@example.com",
			Reason:      "Updated reason",
		},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(ctx, oldSession, newSession)
	if err == nil {
		t.Fatal("ValidateUpdate() expected error for immutable spec update")
	}
	if !strings.Contains(err.Error(), "spec is immutable") {
		t.Errorf("ValidateUpdate() expected immutable spec error, got: %v", err)
	}
}

func TestDebugSessionValidateUpdateKeepsTerminalStateAndElapsedExpiry(t *testing.T) {
	expiredAt := metav1.NewTime(time.Now().Add(-time.Minute))
	base := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateExpired,
			ExpiresAt: &expiredAt,
		},
	}
	resurrected := base.DeepCopy()
	resurrected.Status.State = breakglassv1alpha1.DebugSessionStateActive
	futureExpiry := metav1.NewTime(time.Now().Add(time.Hour))
	resurrected.Status.ExpiresAt = &futureExpiry
	resurrected.Status.RenewalCount = 1

	_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), base, resurrected)
	if err == nil {
		t.Fatal("expected terminal DebugSession resurrection to be rejected")
	}
}

func TestDebugSessionValidateUpdateProtectsCapturedGroupProvenance(t *testing.T) {
	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			AuthenticatedUserGroups:         []string{"trusted"},
			AuthenticatedUserGroupsCaptured: true,
		},
	}
	for name, mutate := range map[string]func(*breakglassv1alpha1.DebugSessionStatus){
		"groups": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.AuthenticatedUserGroups = []string{"attacker"}
		},
		"capture marker": func(status *breakglassv1alpha1.DebugSessionStatus) { status.AuthenticatedUserGroupsCaptured = false },
	} {
		t.Run(name, func(t *testing.T) {
			updated := oldSession.DeepCopy()
			mutate(&updated.Status)
			if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), oldSession, updated); err == nil {
				t.Fatalf("expected captured group provenance mutation to be rejected")
			}
		})
	}
}

func TestDebugSessionValidateUpdateProtectsPartialProvenance(t *testing.T) {
	base := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "requester"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedBindingSpec:     &apiextensionsv1.JSON{Raw: []byte(`{"extraDeployVariables":[]}`)},
			AuthenticatedUserGroups: []string{"trusted"},
		},
	}
	for name, mutate := range map[string]func(*breakglassv1alpha1.DebugSessionStatus){
		"template": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedTemplate = &breakglassv1alpha1.DebugSessionTemplateSpec{}
		},
		"groups": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.AuthenticatedUserGroups = []string{"attacker"}
		},
		"group capture promotion": func(status *breakglassv1alpha1.DebugSessionStatus) { status.AuthenticatedUserGroupsCaptured = true },
	} {
		t.Run(name, func(t *testing.T) {
			updated := base.DeepCopy()
			mutate(&updated.Status)
			if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), base, updated); err == nil {
				t.Fatalf("expected partial provenance mutation to be rejected")
			}
		})
	}
}

func TestDebugSessionValidateUpdateFreezesTemplateIdentityMarker(t *testing.T) {
	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{},
		},
	}
	updated := oldSession.DeepCopy()
	updated.Status.ResolvedTemplateIdentityCaptured = true
	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), oldSession, updated); err == nil {
		t.Fatal("expected template identity marker mutation to be rejected")
	}
}

func TestDebugSessionValidateUpdateFreezesBindingSnapshotAfterTemplatePersistence(t *testing.T) {
	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status:     breakglassv1alpha1.DebugSessionStatus{ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{}},
	}
	for name, mutate := range map[string]func(*breakglassv1alpha1.DebugSessionStatus){
		"capture marker": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedBindingSnapshotCaptured = true
		},
		"binding reference": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedBinding = &breakglassv1alpha1.ResolvedBindingRef{Name: "binding", Namespace: "breakglass"}
		},
		"binding spec": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedBindingSpec = &apiextensionsv1.JSON{Raw: []byte(`{"clusters":["cluster"]}`)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			updated := oldSession.DeepCopy()
			mutate(&updated.Status)
			if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), oldSession, updated); err == nil {
				t.Fatalf("expected binding snapshot mutation to be rejected")
			}
		})
	}
}

func TestDebugSessionValidateUpdateFreezesPartialBindingSpec(t *testing.T) {
	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedBindingSpec: &apiextensionsv1.JSON{Raw: []byte(`{"clusters":["cluster"]}`)},
		},
	}
	updated := oldSession.DeepCopy()
	updated.Status.ResolvedBindingSpec = nil
	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), oldSession, updated); err == nil {
		t.Fatal("expected partial binding snapshot mutation to be rejected")
	}
}

func TestDebugSessionValidateUpdateRejectsRejectedResurrection(t *testing.T) {
	base := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "rejected", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateRejected},
	}
	resurrected := base.DeepCopy()
	resurrected.Status.State = breakglassv1alpha1.DebugSessionStateActive
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	resurrected.Status.ExpiresAt = &expiresAt

	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), base, resurrected); err == nil {
		t.Fatal("expected rejected DebugSession resurrection to be rejected")
	}
}

func TestDebugSessionRejectsActiveStateWithoutExpiry(t *testing.T) {
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive},
	}
	if _, err := (&DebugSessionCustomValidator{}).ValidateCreate(context.Background(), session); err == nil {
		t.Fatal("expected active creation without expiry to be rejected")
	}

	addedExpiry := session.DeepCopy()
	future := metav1.NewTime(time.Now().Add(time.Hour))
	addedExpiry.Status.ExpiresAt = &future
	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), session, addedExpiry); err == nil {
		t.Fatal("expected a missing active expiry to remain missing")
	}

	failed := session.DeepCopy()
	failed.Status.State = breakglassv1alpha1.DebugSessionStateFailed
	if _, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), session, failed); err != nil {
		t.Fatalf("expected malformed active session to become failed: %v", err)
	}
}

func TestDebugSession_ValidateDelete(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "session",
			Namespace: "breakglass",
		},
	}

	warnings, err := (&DebugSessionCustomValidator{}).ValidateDelete(ctx, session)
	if err != nil {
		t.Errorf("ValidateDelete() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateDelete() unexpected warnings: %v", warnings)
	}
}

func TestDebugSession_ValidateCreate_InvalidSpec(t *testing.T) {
	ctx := context.Background()
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, session)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing required fields")
	}
}

func TestDebugSession_ValidateUpdate_InvalidSpec(t *testing.T) {
	ctx := context.Background()

	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "cluster",
			TemplateRef: "template",
			RequestedBy: "user@example.com",
		},
	}

	newSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(ctx, oldSession, newSession)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid new spec")
	}
}

func TestDebugSession_ValidateUpdate_Invalid(t *testing.T) {
	ctx := context.Background()

	oldSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "cluster",
			TemplateRef: "template",
			RequestedBy: "user@example.com",
		},
	}

	newSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:           "cluster",
			TemplateRef:       "", // missing - invalid
			RequestedBy:       "user@example.com",
			RequestedDuration: "invalid-duration",
		},
	}

	_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(ctx, oldSession, newSession)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid spec")
	}
}

func TestDebugSession_ValidateCreate_ValidDuration(t *testing.T) {
	session := &breakglassv1alpha1.DebugSession{
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:           "cluster",
			TemplateRef:       "template",
			RequestedBy:       "user@example.com",
			RequestedDuration: "2h",
		},
	}
	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err != nil {
		t.Errorf("expected success with valid duration, got %v", err)
	}
}

func TestDebugSessionValidateUpdateProtectsAdmissionPolicyVersion(t *testing.T) {
	for _, oldVersion := range []string{"", "approved-version"} {
		for _, newVersion := range []string{"", "approved-version", "replacement-version"} {
			oldSession := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass", Annotations: map[string]string{breakglassv1alpha1.DebugSessionAdmissionPolicyAnnotation: oldVersion}},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user@example.com"},
			}
			updated := oldSession.DeepCopy()
			updated.Annotations[breakglassv1alpha1.DebugSessionAdmissionPolicyAnnotation] = newVersion
			_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), oldSession, updated)
			if oldVersion == newVersion && err != nil {
				t.Fatalf("unchanged admission policy rejected: %v", err)
			}
			if oldVersion != newVersion && err == nil {
				t.Fatalf("admission policy mutation from %q to %q accepted", oldVersion, newVersion)
			}
		}
	}
}
