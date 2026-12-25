// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestClusterConfig_ValidateCreate_MissingSecretRef(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{}
	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err == nil {
		t.Fatalf("expected ValidateCreate to fail when kubeconfig secret ref missing")
	}
}

func TestClusterConfig_ValidateCreate_Success(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-1"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
		},
	}
	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err != nil {
		t.Fatalf("expected ValidateCreate to succeed, got %v", err)
	}
}

func TestClusterConfig_ValidateCreate_DuplicateIdentityProviderRefs(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-dup"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef:  &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			IdentityProviderRefs: []string{"idp-a", "idp-a"},
		},
	}

	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err == nil {
		t.Fatalf("expected ValidateCreate to fail due to duplicate identityProviderRefs")
	}
}

func TestClusterConfig_ValidateCreate_InvalidApproverDomains(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-domain"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef:    &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			AllowedApproverDomains: []string{"invalid_domain"},
		},
	}

	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err == nil {
		t.Fatalf("expected ValidateCreate to fail due to invalid approver domain")
	}
}

func TestClusterConfig_ValidateCreate_MailProviderReference(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	enabledMail := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mail-enabled"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
			Sender: breakglassv1alpha1.SenderConfig{Address: "noreply@example.com"},
		},
	}

	disabledMail := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mail-disabled"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Disabled: true,
			SMTP:     breakglassv1alpha1.SMTPConfig{Host: "smtp.disabled.com", Port: 587},
			Sender:   breakglassv1alpha1.SenderConfig{Address: "noreply-disabled@example.com"},
		},
	}

	client := fake.NewClientBuilder().WithScheme(scheme).WithObjects(enabledMail, disabledMail).Build()
	webhookClient = client
	defer func() {
		webhookClient = nil
		webhookCache = nil
	}()

	valid := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-mail-valid"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			MailProvider:        "mail-enabled",
		},
	}

	if _, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), valid); err != nil {
		t.Fatalf("expected valid mail provider reference, got error: %v", err)
	}

	disabled := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-mail-disabled"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			MailProvider:        "mail-disabled",
		},
	}

	if _, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), disabled); err == nil {
		t.Fatalf("expected error when referencing disabled MailProvider")
	}

	missing := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-mail-missing"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			MailProvider:        "does-not-exist",
		},
	}

	if _, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), missing); err == nil {
		t.Fatalf("expected error when referencing non-existent MailProvider")
	}
}

func TestClusterConfig_ValidateUpdate_Immutable(t *testing.T) {
	old := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-2"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
		},
	}
	modified := old.DeepCopy()
	modified.Spec.QPS = func() *int32 { v := int32(10); return &v }()
	// spec immutability no longer enforced; update should succeed
	_, err := (&ClusterConfigCustomValidator{}).ValidateUpdate(context.Background(), old, modified)
	if err != nil {
		t.Fatalf("expected ValidateUpdate to succeed when spec changed, got %v", err)
	}
	_, err = (&ClusterConfigCustomValidator{}).ValidateUpdate(context.Background(), old, old)
	if err != nil {
		t.Fatalf("expected ValidateUpdate to succeed when spec unchanged, got %v", err)
	}
}

func TestClusterConfigValidateDelete(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{}
	warnings, err := (&ClusterConfigCustomValidator{}).ValidateDelete(context.Background(), cc)
	if err != nil || warnings != nil {
		t.Fatalf("expected ValidateDelete to allow deletes, warnings=%v err=%v", warnings, err)
	}
}

func TestClusterConfig_ValidateCreate_InvalidAuthConfig(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-invalid-auth"},
		Spec:       breakglassv1alpha1.ClusterConfigSpec{},
	}
	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err == nil {
		t.Fatal("expected error when auth configuration is missing")
	}
}

func TestClusterConfig_ValidateUpdate_InvalidAuthConfig(t *testing.T) {
	old := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-valid"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
		},
	}
	newObj := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-valid"},
		Spec:       breakglassv1alpha1.ClusterConfigSpec{},
	}
	_, err := (&ClusterConfigCustomValidator{}).ValidateUpdate(context.Background(), old, newObj)
	if err == nil {
		t.Fatal("expected error when updated auth configuration is missing")
	}
}

func TestClusterConfig_ValidateCreate_EmptyIdentityProviderRef(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-empty-idp"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef:  &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			IdentityProviderRefs: []string{"idp-a", ""},
		},
	}

	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err == nil {
		t.Fatalf("expected ValidateCreate to fail due to empty identityProviderRef")
	}
}

func TestClusterConfig_ValidateCreate_DuplicateApproverDomains(t *testing.T) {
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-dup-domain"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef:    &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			AllowedApproverDomains: []string{"example.com", "example.com"},
		},
	}

	_, err := (&ClusterConfigCustomValidator{}).ValidateCreate(context.Background(), cc)
	if err == nil {
		t.Fatalf("expected ValidateCreate to fail due to duplicate approver domains")
	}
}

func TestClusterConfig_ValidateUpdate_DuplicateIdentityProviderRefs(t *testing.T) {
	old := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-upd"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
		},
	}
	updated := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cc-upd"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef:  &breakglassv1alpha1.SecretKeyReference{Name: "k", Namespace: "ns"},
			IdentityProviderRefs: []string{"idp-a", "idp-a"}, // duplicate
		},
	}

	_, err := (&ClusterConfigCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
	if err == nil {
		t.Fatalf("expected ValidateUpdate to fail due to duplicate identityProviderRefs")
	}
}
