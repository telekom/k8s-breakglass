// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestLifecycleLimitsDirectAdmission(t *testing.T) {
	for _, field := range []string{"idleTimeout", "retainFor"} {
		for _, duration := range []string{"", "1h", "invalid", "0s", "-1m"} {
			t.Run(field+"/"+duration, func(t *testing.T) {
				constraints := &breakglassv1alpha1.DebugSessionConstraints{}
				if field == "idleTimeout" {
					constraints.IdleTimeout = duration
				} else {
					constraints.RetainFor = duration
				}
				template := &breakglassv1alpha1.DebugSessionTemplate{ObjectMeta: metav1.ObjectMeta{Name: "template"}, Spec: breakglassv1alpha1.DebugSessionTemplateSpec{Mode: breakglassv1alpha1.DebugSessionModeWorkload, PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{Name: "pod"}, Constraints: constraints}}
				binding := &breakglassv1alpha1.DebugSessionClusterBinding{ObjectMeta: metav1.ObjectMeta{Name: "binding", Namespace: "default"}, Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "template"}, Clusters: []string{"cluster"}, Constraints: constraints}}
				_, te := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(context.Background(), template)
				_, be := (&DebugSessionClusterBindingCustomValidator{}).ValidateCreate(context.Background(), binding)
				_, tue := (&DebugSessionTemplateCustomValidator{}).ValidateUpdate(context.Background(), template.DeepCopy(), template)
				_, bue := (&DebugSessionClusterBindingCustomValidator{}).ValidateUpdate(context.Background(), binding.DeepCopy(), binding)
				invalid := duration != "" && duration != "1h"
				for _, err := range []error{te, be, tue, bue} {
					if invalid {
						if err == nil || !strings.Contains(err.Error(), field) {
							t.Fatalf("expected %s validation, got %v", field, err)
						}
					} else if err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestNonterminalRetentionDirectAdmission(t *testing.T) {
	now := metav1.NewTime(time.Now())
	session := &breakglassv1alpha1.DebugSession{ObjectMeta: metav1.ObjectMeta{Name: "session"}, Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice"}, Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStatePending}}
	_, err := (&DebugSessionCustomValidator{}).ValidateCreate(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	invalid := session.DeepCopy()
	invalid.Status.RetainedUntil = &now
	_, err = (&DebugSessionCustomValidator{}).ValidateCreate(context.Background(), invalid)
	if err == nil || !strings.Contains(err.Error(), "retainedUntil") {
		t.Fatalf("create accepted retention: %v", err)
	}
	_, err = (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), session, invalid)
	if err == nil || !strings.Contains(err.Error(), "retainedUntil") {
		t.Fatalf("update accepted retention: %v", err)
	}
}
