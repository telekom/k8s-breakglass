// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestCrossNamespaceNameUniqueness_BreakglassSession(t *testing.T) {
	s := runtime.NewScheme()
	if err := breakglassv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("failed to add scheme: %v", err)
	}

	// existing object in namespace-a (must be a valid spec)
	existing := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "namespace-a"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: "cluster-1", User: "user@example.com", GrantedGroup: "some-group"},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(s).WithObjects(existing).Build()
	// populate package-level client for validators
	webhookClient = fakeClient
	webhookCache = nil

	// attempt create in namespace-b should be invalid due to name collision
	attempt := &breakglassv1alpha1.BreakglassSession{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "namespace-b"}, Spec: breakglassv1alpha1.BreakglassSessionSpec{Cluster: "cluster-1", User: "user@example.com", GrantedGroup: "some-group"}}
	_, err := (&BreakglassSessionCustomValidator{}).ValidateCreate(context.Background(), attempt)
	if err == nil {
		t.Fatalf("expected validation error due to name collision, got nil")
	}
	if !strings.Contains(err.Error(), "conflicting namespace=namespace-a") {
		t.Fatalf("expected error to reference conflicting namespace, got: %v", err)
	}
}

func TestCrossNamespaceNameUniqueness_BreakglassEscalation(t *testing.T) {
	s := runtime.NewScheme()
	if err := breakglassv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("failed to add scheme: %v", err)
	}

	existing := &breakglassv1alpha1.BreakglassEscalation{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "namespace-a"}, Spec: breakglassv1alpha1.BreakglassEscalationSpec{EscalatedGroup: "g"}}
	fakeClient := fake.NewClientBuilder().WithScheme(s).WithObjects(existing).Build()
	webhookClient = fakeClient
	webhookCache = nil

	attempt := &breakglassv1alpha1.BreakglassEscalation{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "namespace-b"}, Spec: breakglassv1alpha1.BreakglassEscalationSpec{EscalatedGroup: "g"}}
	_, err := (&BreakglassEscalationCustomValidator{}).ValidateCreate(context.Background(), attempt)
	if err == nil {
		t.Fatalf("expected validation error due to name collision, got nil")
	}
	if !strings.Contains(err.Error(), "conflicting namespace=namespace-a") {
		t.Fatalf("expected error to reference conflicting namespace, got: %v", err)
	}
}

func TestCrossNamespaceNameUniqueness_ClusterConfig(t *testing.T) {
	s := runtime.NewScheme()
	if err := breakglassv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("failed to add scheme: %v", err)
	}

	existing := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "namespace-a"}, Spec: breakglassv1alpha1.ClusterConfigSpec{KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{}}}
	fakeClient := fake.NewClientBuilder().WithScheme(s).WithObjects(existing).Build()
	webhookClient = fakeClient
	webhookCache = nil

	attempt := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Name: "same-name", Namespace: "namespace-b"}, Spec: breakglassv1alpha1.ClusterConfigSpec{KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{}}}
	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), attempt)
	if err == nil {
		t.Fatalf("expected validation error due to name collision, got nil")
	}
	if !strings.Contains(err.Error(), "conflicting namespace=namespace-a") {
		t.Fatalf("expected error to reference conflicting namespace, got: %v", err)
	}
}
