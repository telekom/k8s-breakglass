// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDebugSessionTemplate_ValidateCreate_WorkloadMode(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "workload-template",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
		},
	}

	warnings, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugSessionTemplate_ValidateCreate_WorkloadMode_MissingPodTemplate(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-workload",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode:           breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: nil, // missing for workload mode
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing podTemplateRef in workload mode")
	}
}

func TestDebugSessionTemplate_ValidateCreate_KubectlDebugMode(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "kubectl-debug-template",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
			KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
				EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
					Enabled: true,
				},
			},
		},
	}

	warnings, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugSessionTemplate_ValidateCreate_KubectlDebugMode_MissingConfig(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-kubectl-debug",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode:         breakglassv1alpha1.DebugSessionModeKubectlDebug,
			KubectlDebug: nil, // missing for kubectl-debug mode
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing kubectlDebug config")
	}
}

func TestDebugSessionTemplate_ValidateCreate_HybridMode(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "hybrid-template",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeHybrid,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
				EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
					Enabled: true,
				},
			},
		},
	}

	warnings, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugSessionTemplate_ValidateCreate_HybridMode_MissingPodTemplate(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-hybrid",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode:           breakglassv1alpha1.DebugSessionModeHybrid,
			PodTemplateRef: nil, // missing for hybrid mode
			KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
				EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{Enabled: true},
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing podTemplateRef in hybrid mode")
	}
}

func TestDebugSessionTemplate_ValidateCreate_HybridMode_MissingKubectlDebug(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-hybrid",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeHybrid,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			KubectlDebug: nil, // missing for hybrid mode
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing kubectlDebug in hybrid mode")
	}
}

func TestDebugSessionTemplate_ValidateCreate_InvalidConstraintsDuration(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-constraints",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			Constraints: &breakglassv1alpha1.DebugSessionConstraints{
				MaxDuration: "invalid", // invalid duration
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for invalid maxDuration")
	}
}

func TestDebugSessionTemplate_ValidateCreate_InvalidDefaultDuration(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-default",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			Constraints: &breakglassv1alpha1.DebugSessionConstraints{
				DefaultDuration: "not-a-duration",
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for invalid defaultDuration")
	}
}

func TestDebugSessionTemplate_ValidateUpdate(t *testing.T) {
	ctx := context.Background()
	oldTemplate := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "template",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "old-pod",
			},
		},
	}
	newTemplate := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "template",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "new-pod",
			},
		},
	}

	warnings, err := (&DebugSessionTemplateCustomValidator{}).ValidateUpdate(ctx, oldTemplate, newTemplate)
	if err != nil {
		t.Errorf("ValidateUpdate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateUpdate() unexpected warnings: %v", warnings)
	}
}

func TestDebugSessionTemplate_ValidateDelete(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "template",
		},
	}

	warnings, err := (&DebugSessionTemplateCustomValidator{}).ValidateDelete(ctx, template)
	if err != nil {
		t.Errorf("ValidateDelete() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateDelete() unexpected warnings: %v", warnings)
	}
}

func TestDebugSessionTemplate_ValidateCreate_InvalidSpec(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "template"},
		Spec:       breakglassv1alpha1.DebugSessionTemplateSpec{},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing required fields")
	}
}

func TestDebugSessionTemplate_ValidateUpdate_InvalidSpec(t *testing.T) {
	ctx := context.Background()

	oldTemplate := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "test-pod",
			},
		},
	}

	newTemplate := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec:       breakglassv1alpha1.DebugSessionTemplateSpec{},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateUpdate(ctx, oldTemplate, newTemplate)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid new spec")
	}
}

func TestDebugSessionTemplate_ValidateUpdate_Invalid(t *testing.T) {
	ctx := context.Background()

	oldTemplate := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "test-pod",
			},
		},
	}

	newTemplate := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode:           breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: nil, // missing - invalid for workload mode
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateUpdate(ctx, oldTemplate, newTemplate)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid spec")
	}
}

func TestDebugSessionTemplate_ValidateCreate_DefaultMode(t *testing.T) {
	ctx := context.Background()
	// Test with empty mode (defaults to workload)
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "default-mode-template",
		},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: "", // empty defaults to workload
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
		},
	}

	warnings, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugSessionTemplate_ValidateCreate_HybridModeWithBothConfigs(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "hybrid-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeHybrid,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
				EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
					Enabled: true,
				},
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("expected success for complete hybrid mode, got %v", err)
	}
}

func TestDebugSessionTemplate_ValidateCreate_HybridModeNoPodTemplateRef(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "hybrid-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeHybrid,
			// PodTemplateRef is missing
			KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
				EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
					Enabled: true,
				},
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error when hybrid mode is missing podTemplateRef")
	}
}

func TestDebugSessionTemplate_ValidateCreate_HybridModeNoKubectlDebug(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "hybrid-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeHybrid,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			// KubectlDebug is missing
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error when hybrid mode is missing kubectlDebug")
	}
}

func TestDebugSessionTemplate_ValidateCreate_KubectlDebugModeNoConfig(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "kubectl-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
			// KubectlDebug is missing
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error when kubectl-debug mode is missing kubectlDebug")
	}
}

func TestDebugSessionTemplate_ValidateCreate_ConstraintsValid(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "constrained-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			Constraints: &breakglassv1alpha1.DebugSessionConstraints{
				MaxDuration:     "4h",
				DefaultDuration: "1h",
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("expected success with valid constraints, got %v", err)
	}
}

func TestDebugSessionTemplate_ValidateCreate_MaxDurationInvalid(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "constrained-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			Constraints: &breakglassv1alpha1.DebugSessionConstraints{
				MaxDuration: "invalid-duration",
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error for invalid maxDuration")
	}
}

func TestDebugSessionTemplate_ValidateCreate_DefaultDurationInvalid(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugSessionTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "constrained-template"},
		Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
			Mode: breakglassv1alpha1.DebugSessionModeWorkload,
			PodTemplateRef: &breakglassv1alpha1.DebugPodTemplateReference{
				Name: "basic-pod",
			},
			Constraints: &breakglassv1alpha1.DebugSessionConstraints{
				DefaultDuration: "not-a-duration",
			},
		},
	}

	_, err := (&DebugSessionTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error for invalid defaultDuration")
	}
}
