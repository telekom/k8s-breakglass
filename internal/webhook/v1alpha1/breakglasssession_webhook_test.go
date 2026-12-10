// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

func TestValidateCreate_MissingFields(t *testing.T) {
	bs := &breakglassv1alpha1.BreakglassSession{}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), bs)
	if err == nil {
		t.Fatalf("expected ValidateCreate to return error for missing required fields")
	}
}

func TestValidateCreate_Success(t *testing.T) {
	bs := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "s1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:      "cluster1",
			User:         "user@example.com",
			GrantedGroup: "some-group",
		},
	}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), bs)
	if err != nil {
		t.Fatalf("expected ValidateCreate to succeed but got error: %v", err)
	}
}

func TestValidateUpdate_ImmutableSpec(t *testing.T) {
	old := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "s2"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:      "cluster1",
			User:         "user@example.com",
			GrantedGroup: "group-a",
		},
	}
	// modified spec should fail
	modified := old.DeepCopy()
	modified.Spec.GrantedGroup = "group-b"
	_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, modified)
	if err == nil {
		t.Fatalf("expected ValidateUpdate to return error when spec changed")
	}

	// identical spec should succeed
	same := old.DeepCopy()
	_, err = (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, same)
	if err != nil {
		t.Fatalf("expected ValidateUpdate to succeed when spec unchanged, got: %v", err)
	}

	// also ensure DeepCopy produced equal spec
	if !reflect.DeepEqual(old.Spec, same.Spec) {
		t.Fatalf("sanity: deep copy produced different spec")
	}
}

func TestValidateUpdate_StateTransitionValidation(t *testing.T) {
	base := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "s3"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:      "cluster1",
			User:         "user@example.com",
			GrantedGroup: "group-a",
		},
	}

	cases := []struct {
		name    string
		from    breakglassv1alpha1.BreakglassSessionState
		to      breakglassv1alpha1.BreakglassSessionState
		wantErr bool
	}{
		// Valid transitions
		{name: "empty to pending", from: "", to: breakglassv1alpha1.SessionStatePending, wantErr: false},
		{name: "pending to approved", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStateApproved, wantErr: false},
		{name: "pending to waiting", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStateWaitingForScheduledTime, wantErr: false},
		{name: "pending to rejected", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStateRejected, wantErr: false},
		{name: "pending to withdrawn", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStateWithdrawn, wantErr: false},
		{name: "pending to timeout", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStateTimeout, wantErr: false},
		{name: "waiting to approved", from: breakglassv1alpha1.SessionStateWaitingForScheduledTime, to: breakglassv1alpha1.SessionStateApproved, wantErr: false},
		{name: "waiting to withdrawn", from: breakglassv1alpha1.SessionStateWaitingForScheduledTime, to: breakglassv1alpha1.SessionStateWithdrawn, wantErr: false},
		{name: "approved to expired", from: breakglassv1alpha1.SessionStateApproved, to: breakglassv1alpha1.SessionStateExpired, wantErr: false},
		{name: "approved to idleExpired", from: breakglassv1alpha1.SessionStateApproved, to: breakglassv1alpha1.SessionStateIdleExpired, wantErr: false},
		// Same-state transitions (idempotent reconciliation)
		{name: "pending to pending", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStatePending, wantErr: false},
		{name: "approved to approved", from: breakglassv1alpha1.SessionStateApproved, to: breakglassv1alpha1.SessionStateApproved, wantErr: false},
		{name: "rejected to rejected", from: breakglassv1alpha1.SessionStateRejected, to: breakglassv1alpha1.SessionStateRejected, wantErr: false},
		{name: "expired to expired", from: breakglassv1alpha1.SessionStateExpired, to: breakglassv1alpha1.SessionStateExpired, wantErr: false},
		{name: "withdrawn to withdrawn", from: breakglassv1alpha1.SessionStateWithdrawn, to: breakglassv1alpha1.SessionStateWithdrawn, wantErr: false},
		{name: "timeout to timeout", from: breakglassv1alpha1.SessionStateTimeout, to: breakglassv1alpha1.SessionStateTimeout, wantErr: false},
		{name: "idleExpired to idleExpired", from: breakglassv1alpha1.SessionStateIdleExpired, to: breakglassv1alpha1.SessionStateIdleExpired, wantErr: false},
		// Invalid transitions
		{name: "approved to pending", from: breakglassv1alpha1.SessionStateApproved, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		{name: "rejected to approved", from: breakglassv1alpha1.SessionStateRejected, to: breakglassv1alpha1.SessionStateApproved, wantErr: true},
		{name: "rejected to pending", from: breakglassv1alpha1.SessionStateRejected, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		{name: "withdrawn to approved", from: breakglassv1alpha1.SessionStateWithdrawn, to: breakglassv1alpha1.SessionStateApproved, wantErr: true},
		{name: "withdrawn to pending", from: breakglassv1alpha1.SessionStateWithdrawn, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		{name: "expired to approved", from: breakglassv1alpha1.SessionStateExpired, to: breakglassv1alpha1.SessionStateApproved, wantErr: true},
		{name: "expired to pending", from: breakglassv1alpha1.SessionStateExpired, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		{name: "timeout to approved", from: breakglassv1alpha1.SessionStateTimeout, to: breakglassv1alpha1.SessionStateApproved, wantErr: true},
		{name: "timeout to pending", from: breakglassv1alpha1.SessionStateTimeout, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		// IdleExpired is terminal
		{name: "idleExpired to approved", from: breakglassv1alpha1.SessionStateIdleExpired, to: breakglassv1alpha1.SessionStateApproved, wantErr: true},
		{name: "idleExpired to pending", from: breakglassv1alpha1.SessionStateIdleExpired, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		// Cannot idle-expire from non-approved states
		{name: "pending to idleExpired", from: breakglassv1alpha1.SessionStatePending, to: breakglassv1alpha1.SessionStateIdleExpired, wantErr: true},
		{name: "rejected to idleExpired", from: breakglassv1alpha1.SessionStateRejected, to: breakglassv1alpha1.SessionStateIdleExpired, wantErr: true},
		// Invalid transition from waiting (cannot go to rejected)
		{name: "waiting to rejected", from: breakglassv1alpha1.SessionStateWaitingForScheduledTime, to: breakglassv1alpha1.SessionStateRejected, wantErr: true},
		{name: "waiting to pending", from: breakglassv1alpha1.SessionStateWaitingForScheduledTime, to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		// Unknown state falls through to default (invalid)
		{name: "unknown to pending", from: breakglassv1alpha1.BreakglassSessionState("unknown"), to: breakglassv1alpha1.SessionStatePending, wantErr: true},
		{name: "empty to approved", from: "", to: breakglassv1alpha1.SessionStateApproved, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := base.DeepCopy()
			old.Status.State = tc.from
			updated := base.DeepCopy()
			updated.Status.State = tc.to
			// Access-bearing transitions are valid only with a live lease. For
			// scheduled activation the lease was initialized before entering
			// WaitingForScheduledTime; for approval it is established by the
			// approval update itself.
			if (tc.from == breakglassv1alpha1.SessionStatePending &&
				(tc.to == breakglassv1alpha1.SessionStateApproved || tc.to == breakglassv1alpha1.SessionStateWaitingForScheduledTime)) ||
				(tc.from == breakglassv1alpha1.SessionStateWaitingForScheduledTime && tc.to == breakglassv1alpha1.SessionStateApproved) {
				old.Status.ExpiresAt = metav1.NewTime(time.Now().Add(time.Hour))
				// Promotion out of Pending is valid only while its approval
				// deadline is still live.
				old.Status.TimeoutAt = metav1.NewTime(time.Now().Add(time.Hour))
				updated.Status.ExpiresAt = old.Status.ExpiresAt
				updated.Status.TimeoutAt = old.Status.TimeoutAt
			}

			_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for transition %q -> %q", tc.from, tc.to)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for transition %q -> %q: %v", tc.from, tc.to, err)
			}
		})
	}
}

func TestValidateUpdate_ExpiryCannotResurrectApprovedSession(t *testing.T) {
	now := time.Now()
	base := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "expiry-guard"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: "cluster1", User: "user@example.com", GrantedGroup: "group-a"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(now.Add(-time.Minute)),
		},
	}

	postBoundary := base.DeepCopy()
	postBoundary.Status.ExpiresAt = metav1.NewTime(now.Add(time.Hour))
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), base, postBoundary); err == nil {
		t.Fatal("expected post-boundary future expiry write to be rejected")
	}

	shortened := base.DeepCopy()
	shortened.Status.ExpiresAt = metav1.NewTime(now.Add(-2 * time.Minute))
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), base, shortened); err != nil {
		t.Fatalf("expected active expiry shortening to remain valid: %v", err)
	}

	terminal := postBoundary.DeepCopy()
	terminal.Status.State = breakglassv1alpha1.SessionStateExpired
	terminal.Status.ExpiresAt = metav1.NewTime(now)
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), postBoundary, terminal); err != nil {
		t.Fatalf("expected terminal revocation with shortened expiry to remain valid: %v", err)
	}

	staleTerminal := base.DeepCopy()
	staleTerminal.Status.State = breakglassv1alpha1.SessionStateExpired
	staleTerminal.Status.ExpiresAt = metav1.NewTime(now)
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), base, staleTerminal); err == nil {
		t.Fatal("expected terminal transition after the old boundary to retain the elapsed expiry")
	}

	pending := base.DeepCopy()
	pending.Status.State = breakglassv1alpha1.SessionStatePending
	pending.Status.ExpiresAt = metav1.Time{}
	pending.Status.TimeoutAt = metav1.NewTime(now.Add(time.Minute))
	approved := pending.DeepCopy()
	approved.Status.State = breakglassv1alpha1.SessionStateApproved
	approved.Status.ExpiresAt = metav1.NewTime(now.Add(time.Hour))
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), pending, approved); err != nil {
		t.Fatalf("expected initial pre-boundary approval expiry to be valid: %v", err)
	}
	missingTimeout := pending.DeepCopy()
	missingTimeout.Status.TimeoutAt = metav1.Time{}
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), missingTimeout, approved); err == nil {
		t.Fatal("expected pending promotion without TimeoutAt to be rejected")
	}
	expiredTimeout := pending.DeepCopy()
	expiredTimeout.Status.TimeoutAt = metav1.NewTime(now)
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), expiredTimeout, approved); err == nil {
		t.Fatal("expected pending promotion at TimeoutAt boundary to be rejected")
	}

	waiting := pending.DeepCopy()
	waiting.Status.State = breakglassv1alpha1.SessionStateWaitingForScheduledTime
	waiting.Status.ExpiresAt = metav1.NewTime(now.Add(time.Minute))
	waitingExpired := waiting.DeepCopy()
	waitingExpired.Status.ExpiresAt = metav1.NewTime(now.Add(-time.Minute))
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), waiting, waitingExpired); err != nil {
		t.Fatalf("expected scheduled lease shortening to remain valid: %v", err)
	}
	waitingFuture := waiting.DeepCopy()
	waitingFuture.Status.ExpiresAt = metav1.NewTime(now.Add(time.Hour))
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), waiting, waitingFuture); err == nil {
		t.Fatal("expected scheduled lease extension to be rejected")
	}
	waitingRevive := waiting.DeepCopy()
	waitingRevive.Status.ExpiresAt = metav1.NewTime(now.Add(-time.Minute))
	waitingRevive.Status.State = breakglassv1alpha1.SessionStateApproved
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), waitingExpired, waitingRevive); err == nil {
		t.Fatal("expected expired scheduled session activation to be rejected")
	}

	terminalZero := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "terminal-zero"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: "cluster1", User: "user@example.com", GrantedGroup: "group-a"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateExpired},
	}
	terminalFuture := terminalZero.DeepCopy()
	terminalFuture.Status.ExpiresAt = metav1.NewTime(now.Add(time.Hour))
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), terminalZero, terminalFuture); err == nil {
		t.Fatal("expected terminal zero-expiry future write to be rejected")
	}

	// A malformed Pending object must not be promoted into an access-bearing
	// state with a missing or already-elapsed lease.
	for _, state := range []breakglassv1alpha1.BreakglassSessionState{breakglassv1alpha1.SessionStateApproved, breakglassv1alpha1.SessionStateWaitingForScheduledTime} {
		pendingExpired := pending.DeepCopy()
		pendingExpired.Status.ExpiresAt = metav1.NewTime(now.Add(-time.Second))
		promoted := pendingExpired.DeepCopy()
		promoted.Status.State = state
		if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), pendingExpired, promoted); err == nil {
			t.Fatalf("expected pending -> %s with an expired lease to be rejected", state)
		}

		pendingZero := pending.DeepCopy()
		promotedZero := pendingZero.DeepCopy()
		promotedZero.Status.State = state
		if _, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), pendingZero, promotedZero); err == nil {
			t.Fatalf("expected pending -> %s with a missing lease to be rejected", state)
		}
	}
}

func TestBreakglassSessionValidateDelete(t *testing.T) {
	bs := &breakglassv1alpha1.BreakglassSession{}
	warnings, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs)
	if err != nil || warnings != nil {
		t.Fatalf("expected ValidateDelete to allow delete, warnings=%v err=%v", warnings, err)
	}
}

func TestBreakglassSessionValidateDeleteBlocksPendingDuplicateAudit(t *testing.T) {
	bs := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateWithdrawn}}
	bs.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
		Status:             metav1.ConditionFalse,
		Reason:             "PendingDelivery",
		LastTransitionTime: metav1.NewTime(time.Unix(100, 0)),
	})
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs); err == nil {
		t.Fatal("expected deletion to be blocked while duplicate cleanup audit is pending")
	}

	bs.SetCondition(metav1.Condition{
		Type:   string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
		Status: metav1.ConditionTrue,
		Reason: "EmissionAccepted",
	})
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs); err != nil {
		t.Fatalf("expected acknowledged audit to permit deletion: %v", err)
	}
}

func TestBreakglassSessionDeleteAllowsForgedDuplicateAudit(t *testing.T) {
	for _, condition := range []metav1.Condition{
		{Type: string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete), Status: metav1.ConditionUnknown, Reason: "WithdrawDecision", LastTransitionTime: metav1.NewTime(time.Unix(100, 0))},
		{Type: string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete), Status: metav1.ConditionFalse, Reason: "Forged", LastTransitionTime: metav1.NewTime(time.Unix(100, 0))},
		{Type: string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete), Status: metav1.ConditionFalse, Reason: "WithdrawDecision"},
	} {
		bs := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateWithdrawn, Conditions: []metav1.Condition{condition}}}
		if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs); err != nil {
			t.Fatalf("expected a duplicate audit condition that is not genuinely pending to permit deletion: %v", err)
		}
	}
}

func TestBreakglassSessionValidateDeleteBlocksPendingExpiryNotificationIntent(t *testing.T) {
	intentTime := metav1.NewTime(time.Unix(100, 0))
	bs := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateExpired}}
	bs.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeExpired),
		Status:             metav1.ConditionTrue,
		Reason:             "ExpiredByTime",
		LastTransitionTime: intentTime,
	})
	bs.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent),
		Status:             metav1.ConditionFalse,
		Reason:             "PendingEnqueue",
		LastTransitionTime: intentTime,
	})
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs); err == nil {
		t.Fatal("expected deletion to be blocked while expiry notification is pending")
	}

	bs.SetCondition(metav1.Condition{
		Type:   string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent),
		Status: metav1.ConditionTrue,
		Reason: "QueueAccepted",
	})
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs); err != nil {
		t.Fatalf("expected acknowledged expiry notification to permit deletion: %v", err)
	}
}

func TestBreakglassSessionDeleteAllowsForgedExpiryNotificationCondition(t *testing.T) {
	for _, condition := range []metav1.Condition{
		{Type: string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent), Status: metav1.ConditionUnknown, Reason: "PendingEnqueue", LastTransitionTime: metav1.NewTime(time.Unix(100, 0))},
		{Type: string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent), Status: metav1.ConditionFalse, Reason: "Forged", LastTransitionTime: metav1.NewTime(time.Unix(100, 0))},
		{Type: string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent), Status: metav1.ConditionFalse, Reason: "PendingEnqueue"},
	} {
		bs := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{Conditions: []metav1.Condition{condition}}}
		if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), bs); err != nil {
			t.Fatalf("expected a condition that is not genuinely pending to permit deletion: %v", err)
		}
	}

	intentTime := metav1.NewTime(time.Unix(100, 0))
	forgedActive := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{
		State: breakglassv1alpha1.SessionStateApproved,
		Conditions: []metav1.Condition{
			{Type: string(breakglassv1alpha1.SessionConditionTypeExpired), Status: metav1.ConditionTrue, LastTransitionTime: intentTime},
			{Type: string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent), Status: metav1.ConditionFalse, Reason: "PendingEnqueue", LastTransitionTime: intentTime},
		},
	}}
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateDelete(context.Background(), forgedActive); err != nil {
		t.Fatalf("expected an active forged condition not to block deletion: %v", err)
	}
}

func TestValidateExpiryNotificationIntent(t *testing.T) {
	intentTime := metav1.NewTime(time.Unix(100, 0))
	oldObj := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved}}
	pending := oldObj.DeepCopy()
	pending.Status.State = breakglassv1alpha1.SessionStateExpired
	pending.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeExpired),
		Status:             metav1.ConditionTrue,
		Reason:             "ExpiredByTime",
		LastTransitionTime: intentTime,
	})
	pending.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent),
		Status:             metav1.ConditionFalse,
		Reason:             "PendingEnqueue",
		LastTransitionTime: intentTime,
	})
	if errs := validateExpiryNotificationIntent(oldObj, pending); len(errs) != 0 {
		t.Fatalf("expected terminal expiry and notification intent to be created together: %v", errs)
	}

	for _, reason := range []string{"QueueAccepted", "NotificationsDisabled"} {
		acknowledged := pending.DeepCopy()
		condition := acknowledged.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent))
		condition.Status = metav1.ConditionTrue
		condition.Reason = reason
		if errs := validateExpiryNotificationIntent(pending, acknowledged); len(errs) != 0 {
			t.Fatalf("expected %s acknowledgement to be valid: %v", reason, errs)
		}
	}

	invalidChanges := map[string]func(*breakglassv1alpha1.BreakglassSession){
		"remove intent": func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.Status.Conditions = obj.Status.Conditions[:1]
		},
		"change timestamp": func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent)).LastTransitionTime = metav1.NewTime(intentTime.Add(time.Second))
		},
		"forge reason": func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent)).Reason = "Delivered"
		},
		"change message": func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent)).Message = "forged"
		},
	}
	for name, mutate := range invalidChanges {
		t.Run(name, func(t *testing.T) {
			changed := pending.DeepCopy()
			mutate(changed)
			if errs := validateExpiryNotificationIntent(pending, changed); len(errs) == 0 {
				t.Fatal("expected invalid intent change to be rejected")
			}
		})
	}

	acknowledged := pending.DeepCopy()
	condition := acknowledged.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent))
	condition.Status = metav1.ConditionTrue
	condition.Reason = "QueueAccepted"
	reopened := acknowledged.DeepCopy()
	reopenedCondition := reopened.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent))
	reopenedCondition.Status = metav1.ConditionFalse
	reopenedCondition.Reason = "PendingEnqueue"
	if errs := validateExpiryNotificationIntent(acknowledged, reopened); len(errs) == 0 {
		t.Fatal("expected acknowledged intent reopening to be rejected")
	}

	forgedOld := pending.DeepCopy()
	forgedOldCondition := forgedOld.GetCondition(string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent))
	forgedOldCondition.Status = metav1.ConditionUnknown
	if errs := validateExpiryNotificationIntent(forgedOld, forgedOld.DeepCopy()); len(errs) == 0 {
		t.Fatal("expected a forged existing intent to be rejected")
	}
}

func TestBreakglassSessionCreateRejectsExpiryNotificationIntent(t *testing.T) {
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "forged-intent", Namespace: "default"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: "cluster", User: "user@example.com", GrantedGroup: "admin"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateExpired,
			Conditions: []metav1.Condition{{
				Type:               string(breakglassv1alpha1.SessionConditionTypeExpiryNotificationIntent),
				Status:             metav1.ConditionTrue,
				Reason:             "QueueAccepted",
				LastTransitionTime: metav1.NewTime(time.Unix(100, 0)),
			}},
		},
	}
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session); err == nil {
		t.Fatal("expected expiry notification status on object creation to be rejected")
	}
}

func TestValidateDuplicateCleanupAuditIntentIsImmutable(t *testing.T) {
	intentTime := metav1.NewTime(time.Unix(100, 0))
	oldObj := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{
		State: breakglassv1alpha1.SessionStateWithdrawn,
		Conditions: []metav1.Condition{{
			Type:               string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
			Status:             metav1.ConditionFalse,
			Reason:             "WithdrawDecision",
			LastTransitionTime: intentTime,
		}},
	}}

	mutated := oldObj.DeepCopy()
	mutated.Status.Conditions[0].Reason = "ExpireDecision"
	if errs := validateDuplicateCleanupAuditIntent(oldObj, mutated); len(errs) == 0 {
		t.Fatal("expected terminal decision mutation to be rejected")
	}

	committed := oldObj.DeepCopy()
	committed.Status.Conditions[0].Status = metav1.ConditionTrue
	if errs := validateDuplicateCleanupAuditIntent(oldObj, committed); len(errs) != 0 {
		t.Fatalf("expected matching acknowledgement and terminal commit to be valid: %v", errs)
	}

	wrongCommit := oldObj.DeepCopy()
	wrongCommit.Status.State = breakglassv1alpha1.SessionStateExpired
	wrongCommit.Status.Conditions[0].Status = metav1.ConditionTrue
	if errs := validateDuplicateCleanupAuditIntent(oldObj, wrongCommit); len(errs) == 0 {
		t.Fatal("expected acknowledgement with a different terminal decision to be rejected")
	}
}

func TestValidateDuplicateCleanupAuditDisabledAcknowledgement(t *testing.T) {
	intentTime := metav1.NewTime(time.Unix(100, 0))
	for _, test := range []struct {
		name      string
		oldState  breakglassv1alpha1.BreakglassSessionState
		oldReason string
		newState  breakglassv1alpha1.BreakglassSessionState
	}{
		{name: "current expire intent", oldState: breakglassv1alpha1.SessionStateExpired, oldReason: "ExpireDecision", newState: breakglassv1alpha1.SessionStateExpired},
		{name: "current withdraw intent", oldState: breakglassv1alpha1.SessionStateWithdrawn, oldReason: "WithdrawDecision", newState: breakglassv1alpha1.SessionStateWithdrawn},
		{name: "legacy terminal delivery", oldState: breakglassv1alpha1.SessionStateExpired, oldReason: "PendingDelivery", newState: breakglassv1alpha1.SessionStateExpired},
	} {
		t.Run(test.name, func(t *testing.T) {
			oldObj := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{
				State: test.oldState,
				Conditions: []metav1.Condition{{
					Type:               string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
					Status:             metav1.ConditionFalse,
					Reason:             test.oldReason,
					LastTransitionTime: intentTime,
				}},
			}}
			acknowledged := oldObj.DeepCopy()
			acknowledged.Status.State = test.newState
			acknowledged.Status.Conditions[0].Status = metav1.ConditionTrue
			acknowledged.Status.Conditions[0].Reason = "AuditingDisabledAtCommit"

			if errs := validateDuplicateCleanupAuditIntent(oldObj, acknowledged); len(errs) != 0 {
				t.Fatalf("expected exact disabled audit acknowledgement to be valid: %v", errs)
			}

			wrongDecision := acknowledged.DeepCopy()
			wrongDecision.Status.State = breakglassv1alpha1.SessionStateRejected
			if errs := validateDuplicateCleanupAuditIntent(oldObj, wrongDecision); len(errs) == 0 {
				t.Fatal("expected a different terminal decision to be rejected")
			}

			rewrittenTime := acknowledged.DeepCopy()
			rewrittenTime.Status.Conditions[0].LastTransitionTime = metav1.NewTime(intentTime.Add(time.Second))
			if errs := validateDuplicateCleanupAuditIntent(oldObj, rewrittenTime); len(errs) == 0 {
				t.Fatal("expected the persisted decision time to remain immutable")
			}
		})
	}
}

func TestValidateDuplicateCleanupAuditIntentCreationRequiresExactPendingTuple(t *testing.T) {
	now := metav1.NewTime(time.Unix(100, 0))
	oldObj := &breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved}}
	valid := oldObj.DeepCopy()
	valid.Status.State = breakglassv1alpha1.SessionStateExpired
	valid.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
		Status:             metav1.ConditionFalse,
		Reason:             "ExpireDecision",
		LastTransitionTime: now,
	})
	if errs := validateDuplicateCleanupAuditIntent(oldObj, valid); len(errs) != 0 {
		t.Fatalf("expected the exact pending expire intent to be valid: %v", errs)
	}

	for _, test := range []struct {
		name   string
		mutate func(*breakglassv1alpha1.BreakglassSession)
	}{
		{name: "status is not false", mutate: func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.Status.Conditions[0].Status = metav1.ConditionTrue
		}},
		{name: "reason does not match approved source", mutate: func(obj *breakglassv1alpha1.BreakglassSession) { obj.Status.Conditions[0].Reason = "WithdrawDecision" }},
		{name: "timestamp is zero", mutate: func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.Status.Conditions[0].LastTransitionTime = metav1.Time{}
		}},
		{name: "state stays active", mutate: func(obj *breakglassv1alpha1.BreakglassSession) {
			obj.Status.State = breakglassv1alpha1.SessionStateApproved
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := valid.DeepCopy()
			test.mutate(invalid)
			if errs := validateDuplicateCleanupAuditIntent(oldObj, invalid); len(errs) == 0 {
				t.Fatal("expected invalid initial intent to be rejected")
			}
		})
	}
}

func TestBreakglassSessionClusterConfigRefMissingIsAccepted(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)
	client := fake.NewClientBuilder().WithScheme(scheme).Build()
	origClient := webhookClient
	defer func() { webhookClient = origClient }()
	webhookClient = client

	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess", Namespace: "team-a"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:          "cluster1",
			User:             "user@example.com",
			GrantedGroup:     "team",
			ClusterConfigRef: "cluster-a",
		},
	}

	if _, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session); err != nil {
		t.Fatalf("expected webhook to accept missing clusterConfigRef, got %v", err)
	}
}

func TestBreakglassSessionClusterConfigRefCrossNamespaceAccepted(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)
	clusterConfig := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-a", Namespace: "team-b"},
		Spec:       breakglassv1alpha1.ClusterConfigSpec{KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "kc", Namespace: "system"}},
	}
	client := fake.NewClientBuilder().WithScheme(scheme).WithObjects(clusterConfig).Build()
	origClient := webhookClient
	defer func() { webhookClient = origClient }()
	webhookClient = client

	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess", Namespace: "team-a"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:          "cluster1",
			User:             "user@example.com",
			GrantedGroup:     "team",
			ClusterConfigRef: "cluster-a",
		},
	}

	if _, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session); err != nil {
		t.Fatalf("expected webhook to accept cross-namespace clusterConfigRef, got %v", err)
	}
}

func TestBreakglassSessionClusterConfigRefHappyPath(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)
	clusterConfig := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-a", Namespace: "team-a"},
		Spec:       breakglassv1alpha1.ClusterConfigSpec{KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "kc", Namespace: "system"}},
	}
	client := fake.NewClientBuilder().WithScheme(scheme).WithObjects(clusterConfig).Build()
	origClient := webhookClient
	defer func() { webhookClient = origClient }()
	webhookClient = client

	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess", Namespace: "team-a"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:          "cluster1",
			User:             "user@example.com",
			GrantedGroup:     "team",
			ClusterConfigRef: "cluster-a",
		},
	}

	if _, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session); err != nil {
		t.Fatalf("expected success when clusterConfigRef exists in namespace, got %v", err)
	}
}

func TestBreakglassSessionDenyPolicyRefsValidationDeferred(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)
	policy := &breakglassv1alpha1.DenyPolicy{ObjectMeta: metav1.ObjectMeta{Name: "policy-a"}}
	client := fake.NewClientBuilder().WithScheme(scheme).WithObjects(policy).Build()
	origClient := webhookClient
	defer func() { webhookClient = origClient }()
	webhookClient = client

	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess", Namespace: "team-a"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:        "cluster1",
			User:           "user@example.com",
			GrantedGroup:   "team",
			DenyPolicyRefs: []string{"policy-a"},
		},
	}

	if _, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session); err != nil {
		t.Fatalf("expected success when denyPolicyRefs exist, got %v", err)
	}

	session.Spec.DenyPolicyRefs = []string{"missing"}
	if _, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session); err != nil {
		t.Fatalf("expected webhook to accept missing denyPolicyRefs, got %v", err)
	}
}

func TestBreakglassSession_ValidateCreate_MissingCluster(t *testing.T) {
	session := &breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			User:         "user@example.com",
			GrantedGroup: "group",
			// Cluster is missing
		},
	}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err == nil {
		t.Fatal("expected error when cluster is missing")
	}
}

func TestBreakglassSession_ValidateCreate_MissingUser(t *testing.T) {
	session := &breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:      "cluster1",
			GrantedGroup: "group",
			// User is missing
		},
	}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err == nil {
		t.Fatal("expected error when user is missing")
	}
}

func TestBreakglassSession_ValidateCreate_MissingGrantedGroup(t *testing.T) {
	session := &breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster: "cluster1",
			User:    "user@example.com",
			// GrantedGroup is missing
		},
	}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err == nil {
		t.Fatal("expected error when grantedGroup is missing")
	}
}

func TestBreakglassSession_ValidateCreate_ScheduledStartTimePast(t *testing.T) {
	pastTime := metav1.NewTime(time.Now().Add(-1 * time.Hour))
	session := &breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:            "cluster1",
			User:               "user@example.com",
			GrantedGroup:       "group",
			ScheduledStartTime: &pastTime,
		},
	}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err == nil {
		t.Fatal("expected error when scheduledStartTime is in the past")
	}
}

func TestBreakglassSession_ValidateCreate_ScheduledStartTimeTooSoon(t *testing.T) {
	soonTime := metav1.NewTime(time.Now().Add(1 * time.Minute))
	session := &breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			Cluster:            "cluster1",
			User:               "user@example.com",
			GrantedGroup:       "group",
			ScheduledStartTime: &soonTime,
		},
	}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err == nil {
		t.Fatal("expected error when scheduledStartTime is less than 5 minutes in the future")
	}
}

func TestValidateUpdate_MonotonicActivityCount(t *testing.T) {
	spec := breakglassv1alpha1.BreakglassSessionSpec{Cluster: "c", User: "u", GrantedGroup: "g"}

	t.Run("increasing activityCount is allowed", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ActivityCount: 5,
		}}
		updated := old.DeepCopy()
		updated.Status.ActivityCount = 10
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err != nil {
			t.Fatalf("expected no error for increasing activityCount, got: %v", err)
		}
	})

	t.Run("same activityCount is allowed", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ActivityCount: 5,
		}}
		updated := old.DeepCopy()
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err != nil {
			t.Fatalf("expected no error for same activityCount, got: %v", err)
		}
	})

	t.Run("decreasing activityCount is rejected", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ActivityCount: 10,
		}}
		updated := old.DeepCopy()
		updated.Status.ActivityCount = 5
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err == nil {
			t.Fatal("expected error for decreasing activityCount")
		}
	})
}

func TestValidateUpdate_MonotonicLastActivity(t *testing.T) {
	spec := breakglassv1alpha1.BreakglassSessionSpec{Cluster: "c", User: "u", GrantedGroup: "g"}
	now := metav1.Now()
	earlier := metav1.NewTime(now.Add(-10 * time.Minute))
	later := metav1.NewTime(now.Add(10 * time.Minute))

	t.Run("advancing lastActivity is allowed", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, LastActivity: &earlier,
		}}
		updated := old.DeepCopy()
		updated.Status.LastActivity = &later
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err != nil {
			t.Fatalf("expected no error for advancing lastActivity, got: %v", err)
		}
	})

	t.Run("same lastActivity is allowed", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, LastActivity: &now,
		}}
		updated := old.DeepCopy()
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err != nil {
			t.Fatalf("expected no error for same lastActivity, got: %v", err)
		}
	})

	t.Run("regressing lastActivity is rejected", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, LastActivity: &later,
		}}
		updated := old.DeepCopy()
		updated.Status.LastActivity = &earlier
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err == nil {
			t.Fatal("expected error for regressing lastActivity")
		}
	})

	t.Run("nil to set lastActivity is allowed", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved,
		}}
		updated := old.DeepCopy()
		updated.Status.LastActivity = &now
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err != nil {
			t.Fatalf("expected no error for nil-to-set lastActivity, got: %v", err)
		}
	})

	t.Run("clearing lastActivity is rejected", func(t *testing.T) {
		old := &breakglassv1alpha1.BreakglassSession{Spec: spec, Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, LastActivity: &now,
		}}
		updated := old.DeepCopy()
		updated.Status.LastActivity = nil
		_, err := (&BreakglassSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
		if err == nil {
			t.Fatal("expected error for clearing lastActivity")
		}
	})
}

func TestBreakglassSessionDeleteAdmissionBlocksPendingDuplicateAudit(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := breakglassv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("register scheme: %v", err)
	}
	obj := &breakglassv1alpha1.BreakglassSession{
		TypeMeta:   metav1.TypeMeta{APIVersion: breakglassv1alpha1.GroupVersion.String(), Kind: "BreakglassSession"},
		ObjectMeta: metav1.ObjectMeta{Name: "pending-audit", Namespace: "default"},
	}
	obj.SetCondition(metav1.Condition{
		Type:               string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
		Status:             metav1.ConditionFalse,
		Reason:             "PendingDelivery",
		LastTransitionTime: metav1.NewTime(time.Unix(100, 0)),
	})
	obj.Status.State = breakglassv1alpha1.SessionStateWithdrawn
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal delete object: %v", err)
	}

	validator := admission.WithValidator[*breakglassv1alpha1.BreakglassSession](scheme, &BreakglassSessionCustomValidator{})
	request := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: admissionv1.Delete,
		OldObject: runtime.RawExtension{Raw: raw},
	}}
	response := validator.Handle(context.Background(), request)
	if response.Allowed {
		t.Fatal("expected the actual custom-validator delete admission path to deny pending audit deletion")
	}

	obj.SetCondition(metav1.Condition{
		Type:   string(breakglassv1alpha1.SessionConditionTypeDuplicateCleanupAuditComplete),
		Status: metav1.ConditionTrue,
		Reason: "EmissionAccepted",
	})
	raw, err = json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal acknowledged delete object: %v", err)
	}
	request.OldObject = runtime.RawExtension{Raw: raw}
	response = validator.Handle(context.Background(), request)
	if !response.Allowed {
		t.Fatalf("expected acknowledged audit deletion to be allowed, response=%+v", response.Result)
	}
}
