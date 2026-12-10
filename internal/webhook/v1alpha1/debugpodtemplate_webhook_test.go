// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDebugPodTemplate_ValidateCreate_Valid(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "valid-template",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			DisplayName: "Valid Template",
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{
							Name:  "debug",
							Image: "busybox:latest",
						},
					},
				},
			},
		},
	}

	warnings, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugPodTemplate_ValidateCreate_MissingContainers(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-template",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			DisplayName: "Invalid Template",
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{}, // empty
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing containers")
	}
}

func TestDebugPodTemplate_ValidateCreate_DuplicateContainerNames(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "duplicate-containers",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "debug", Image: "busybox"},
						{Name: "debug", Image: "alpine"}, // duplicate name
					},
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for duplicate container names")
	}
}

func TestDebugPodTemplate_ValidateCreate_MissingContainerName(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "missing-container-name",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "", Image: "busybox"}, // empty name
					},
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for missing container name")
	}
}

func TestDebugPodTemplate_ValidateUpdate(t *testing.T) {
	ctx := context.Background()
	oldTemplate := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "template",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "debug", Image: "busybox:1.0"},
					},
				},
			},
		},
	}
	newTemplate := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "template",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "debug", Image: "busybox:2.0"},
					},
				},
			},
		},
	}

	warnings, err := (&DebugPodTemplateCustomValidator{}).ValidateUpdate(ctx, oldTemplate, newTemplate)
	if err != nil {
		t.Errorf("ValidateUpdate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateUpdate() unexpected warnings: %v", warnings)
	}
}

func TestDebugPodTemplate_ValidateDelete(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "template",
		},
	}

	warnings, err := (&DebugPodTemplateCustomValidator{}).ValidateDelete(ctx, template)
	if err != nil {
		t.Errorf("ValidateDelete() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateDelete() unexpected warnings: %v", warnings)
	}
}

func TestDebugPodTemplate_ValidateCreate_InvalidSpec(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "template"},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{},
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("ValidateCreate() expected error for invalid spec")
	}
}

func TestDebugPodTemplate_ValidateUpdate_Invalid(t *testing.T) {
	ctx := context.Background()

	oldTemplate := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "debug", Image: "busybox"},
					},
				},
			},
		},
	}

	newTemplate := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test"},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{}, // empty - invalid
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateUpdate(ctx, oldTemplate, newTemplate)
	if err == nil {
		t.Error("ValidateUpdate() expected error for invalid spec")
	}
}

func TestDebugPodTemplate_ValidateCreate_MultipleContainers(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name: "multi-container",
		},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "main", Image: "busybox"},
						{Name: "sidecar", Image: "alpine"},
					},
				},
			},
		},
	}

	warnings, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err != nil {
		t.Errorf("ValidateCreate() unexpected error: %v", err)
	}
	if len(warnings) > 0 {
		t.Errorf("ValidateCreate() unexpected warnings: %v", warnings)
	}
}

func TestDebugPodTemplate_ValidateCreate_DuplicateContainerNamesTwo(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "dup-containers"},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "debug", Image: "busybox"},
						{Name: "debug", Image: "alpine"}, // duplicate
					},
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error for duplicate container names")
	}
}

func TestDebugPodTemplate_ValidateCreate_EmptyContainerNameTwo(t *testing.T) {
	ctx := context.Background()
	template := &breakglassv1alpha1.DebugPodTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "empty-name"},
		Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			Template: &breakglassv1alpha1.DebugPodSpec{
				Spec: breakglassv1alpha1.DebugPodSpecInner{
					Containers: []corev1.Container{
						{Name: "", Image: "busybox"}, // empty name
					},
				},
			},
		},
	}

	_, err := (&DebugPodTemplateCustomValidator{}).ValidateCreate(ctx, template)
	if err == nil {
		t.Error("expected error for empty container name")
	}
}
