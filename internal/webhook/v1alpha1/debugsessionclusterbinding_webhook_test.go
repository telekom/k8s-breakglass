// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestBindingUsesClusterSelectorRequiresValidNonEmptySelector(t *testing.T) {
	tests := []struct {
		name    string
		binding *breakglassv1alpha1.DebugSessionClusterBinding
		want    bool
	}{
		{
			name:    "nil binding",
			binding: nil,
			want:    false,
		},
		{
			name: "nil selector",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{},
			},
			want: false,
		},
		{
			name: "empty selector",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					ClusterSelector: &metav1.LabelSelector{},
				},
			},
			want: false,
		},
		{
			name: "invalid selector",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					ClusterSelector: &metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{{
							Key:      "env",
							Operator: metav1.LabelSelectorOperator("not-a-real-operator"),
							Values:   []string{"prod"},
						}},
					},
				},
			},
			want: false,
		},
		{
			name: "valid selector",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					ClusterSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"env": "prod"},
					},
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, bindingUsesClusterSelector(tt.binding))
		})
	}
}

func TestGetBindingTemplateNames(t *testing.T) {
	templates := []breakglassv1alpha1.DebugSessionTemplate{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "template-a",
				Labels: map[string]string{"tier": "frontend", "env": "prod"},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "template-b",
				Labels: map[string]string{"tier": "backend", "env": "prod"},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "template-c",
				Labels: map[string]string{"tier": "frontend", "env": "dev"},
			},
		},
	}

	tests := []struct {
		name     string
		binding  *breakglassv1alpha1.DebugSessionClusterBinding
		expected []string
	}{
		{
			name: "templateRef returns single template",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "template-a"},
				},
			},
			expected: []string{"template-a"},
		},
		{
			name: "templateSelector matches multiple templates",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"tier": "frontend"},
					},
				},
			},
			expected: []string{"template-a", "template-c"},
		},
		{
			name: "templateSelector matches single template",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"tier": "backend"},
					},
				},
			},
			expected: []string{"template-b"},
		},
		{
			name: "templateSelector matches all in env=prod",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"env": "prod"},
					},
				},
			},
			expected: []string{"template-a", "template-b"},
		},
		{
			name: "no templateRef or templateSelector returns nil",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{},
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getBindingTemplateNames(tt.binding, templates)
			assert.ElementsMatch(t, tt.expected, result)
		})
	}
}

func TestGetBindingClusterNames(t *testing.T) {
	clusters := []breakglassv1alpha1.ClusterConfig{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "prod-a",
				Labels: map[string]string{"env": "prod", "region": "eu"},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "prod-b",
				Labels: map[string]string{"env": "prod", "region": "us"},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "stage-a",
				Labels: map[string]string{"env": "stage", "region": "eu"},
			},
		},
	}

	tests := []struct {
		name     string
		binding  *breakglassv1alpha1.DebugSessionClusterBinding
		expected []string
	}{
		{
			name: "explicit clusters preserved",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					Clusters: []string{"prod-a", "prod-b"},
				},
			},
			expected: []string{"prod-a", "prod-b"},
		},
		{
			name: "selector resolves cluster labels",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					ClusterSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"env": "prod"},
					},
				},
			},
			expected: []string{"prod-a", "prod-b"},
		},
		{
			name: "explicit and selector clusters are deduplicated",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					Clusters: []string{"prod-a"},
					ClusterSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"env": "prod"},
					},
				},
			},
			expected: []string{"prod-a", "prod-b"},
		},
		{
			name: "empty selector does not expand to all clusters",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					ClusterSelector: &metav1.LabelSelector{},
				},
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getBindingClusterNames(tt.binding, clusters)
			assert.ElementsMatch(t, tt.expected, result)
		})
	}
}

func TestDebugSessionClusterBinding_ValidateDelete(t *testing.T) {
	binding := &breakglassv1alpha1.DebugSessionClusterBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-binding",
			Namespace: "default",
		},
	}

	warnings, err := (&DebugSessionClusterBindingCustomValidator{}).ValidateDelete(context.Background(), binding)

	assert.Nil(t, warnings)
	assert.NoError(t, err)
}

func TestDebugSessionClusterBinding_ValidateCreate(t *testing.T) {
	tests := []struct {
		name        string
		binding     *breakglassv1alpha1.DebugSessionClusterBinding
		wantErr     bool
		errContains string
	}{
		{
			name: "valid binding",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
				},
			},
			wantErr: false,
		},
		{
			name: "invalid - no template reference",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					Clusters: []string{"cluster-1"},
				},
			},
			wantErr:     true,
			errContains: "templateRef",
		},
		{
			name: "invalid - no clusters",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
				},
			},
			wantErr:     true,
			errContains: "clusters",
		},
		{
			name: "invalid - both templateRef and templateSelector",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					TemplateSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "test"},
					},
					Clusters: []string{"cluster-1"},
				},
			},
			wantErr:     true,
			errContains: "mutually exclusive",
		},
		{
			name: "valid with impersonation",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
					Impersonation: &breakglassv1alpha1.ImpersonationConfig{
						ServiceAccountRef: &breakglassv1alpha1.ServiceAccountReference{
							Name:      "test-sa",
							Namespace: "test-ns",
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "invalid impersonation - missing SA name",
			binding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
					Impersonation: &breakglassv1alpha1.ImpersonationConfig{
						ServiceAccountRef: &breakglassv1alpha1.ServiceAccountReference{
							Namespace: "test-ns",
						},
					},
				},
			},
			wantErr:     true,
			errContains: "name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warnings, err := (&DebugSessionClusterBindingCustomValidator{}).ValidateCreate(context.Background(), tt.binding)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				assert.NoError(t, err)
			}
			assert.Nil(t, warnings)
		})
	}
}

func TestDebugSessionClusterBinding_ValidateUpdate(t *testing.T) {
	tests := []struct {
		name        string
		oldBinding  *breakglassv1alpha1.DebugSessionClusterBinding
		newBinding  *breakglassv1alpha1.DebugSessionClusterBinding
		wantErr     bool
		errContains string
	}{
		{
			name: "valid update - add cluster",
			oldBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
				},
			},
			newBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1", "cluster-2"},
				},
			},
			wantErr: false,
		},
		{
			name: "valid update - change display name",
			oldBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
				},
			},
			newBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
					DisplayName: "My Custom Name",
				},
			},
			wantErr: false,
		},
		{
			name: "invalid update - remove template ref",
			oldBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
				},
			},
			newBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					Clusters: []string{"cluster-1"},
				},
			},
			wantErr:     true,
			errContains: "templateRef",
		},
		{
			name: "invalid update - remove clusters",
			oldBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
					Clusters:    []string{"cluster-1"},
				},
			},
			newBinding: &breakglassv1alpha1.DebugSessionClusterBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-binding",
					Namespace: "default",
				},
				Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
					TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
				},
			},
			wantErr:     true,
			errContains: "clusters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warnings, err := (&DebugSessionClusterBindingCustomValidator{}).ValidateUpdate(context.Background(), tt.oldBinding, tt.newBinding)

			if tt.wantErr {
				require.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
			} else {
				assert.NoError(t, err)
			}
			assert.Nil(t, warnings)
		})
	}
}

func TestCheckNameCollisions(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	t.Run("returns nil when webhook reader and client are nil", func(t *testing.T) {
		// Reset webhookReader and webhookClient to nil for this test.
		originalClient := webhookClient
		originalReader := webhookReader
		webhookClient = nil
		webhookReader = nil
		defer func() {
			webhookClient = originalClient
			webhookReader = originalReader
		}()

		binding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), binding)
		assert.NoError(t, err)
		assert.Nil(t, collisions)
	})

	t.Run("no collisions with single binding", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "other-template"},
				Clusters:    []string{"cluster-2"},
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Test Template",
			},
		}

		otherTemplate := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "other-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Other Template",
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template, otherTemplate).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "test-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		assert.Empty(t, collisions)
	})

	t.Run("detects collision on same template and cluster", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		require.Len(t, collisions, 1)
		assert.Equal(t, "shared-template", collisions[0].TemplateName)
		assert.Equal(t, "cluster-1", collisions[0].ClusterName)
		assert.Equal(t, "existing-binding", collisions[0].CollidingBinding)
	})

	t.Run("detects selector-only cluster overlap", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				ClusterSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"env": "prod"},
				},
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		cluster := &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cluster-1",
				Namespace: "default",
				Labels:    map[string]string{"env": "prod", "tier": "critical"},
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template, cluster).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				ClusterSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"tier": "critical"},
				},
			},
		}
		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		require.Len(t, collisions, 1)
		assert.Equal(t, "shared-template", collisions[0].TemplateName)
		assert.Equal(t, "cluster-1", collisions[0].ClusterName)
		assert.Equal(t, "existing-binding", collisions[0].CollidingBinding)
	})

	t.Run("detects explicit and selector cluster overlap", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		cluster := &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "cluster-1",
				Namespace: "default",
				Labels:    map[string]string{"env": "prod"},
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template, cluster).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				ClusterSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"env": "prod"},
				},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		require.Len(t, collisions, 1)
		assert.Equal(t, "cluster-1", collisions[0].ClusterName)
		assert.Equal(t, "existing-binding", collisions[0].CollidingBinding)
	})

	t.Run("uses live reader instead of stale cached client", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		staleClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(template).
			Build()
		liveReader := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template).
			Build()

		originalClient := webhookClient
		originalReader := webhookReader
		webhookClient = staleClient
		webhookReader = liveReader
		defer func() {
			webhookClient = originalClient
			webhookReader = originalReader
		}()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		require.Len(t, collisions, 1)
		assert.Equal(t, "existing-binding", collisions[0].CollidingBinding)
	})

	t.Run("skips disabled bindings", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
				Disabled:    true, // Disabled
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		assert.Empty(t, collisions, "disabled bindings should not cause collisions")
	})

	t.Run("skips self", func(t *testing.T) {
		// Testing update scenario where the binding already exists
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		// Same binding being updated
		updatedBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-binding", // Same name
				Namespace: "default",      // Same namespace
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), updatedBinding)
		assert.NoError(t, err)
		assert.Empty(t, collisions, "binding should not collide with itself")
	})

	t.Run("no collision with different display names", func(t *testing.T) {
		existingBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "existing-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
				DisplayName: "Custom Name 1", // Different display name
			},
		}

		template := &breakglassv1alpha1.DebugSessionTemplate{
			ObjectMeta: metav1.ObjectMeta{
				Name: "shared-template",
			},
			Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
				DisplayName: "Shared Template",
			},
		}

		fakeClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(existingBinding, template).
			Build()

		originalClient := webhookClient
		webhookClient = fakeClient
		defer func() { webhookClient = originalClient }()

		newBinding := &breakglassv1alpha1.DebugSessionClusterBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "new-binding",
				Namespace: "default",
			},
			Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
				TemplateRef: &breakglassv1alpha1.TemplateReference{Name: "shared-template"},
				Clusters:    []string{"cluster-1"},
				DisplayName: "Custom Name 2", // Different display name
			},
		}

		collisions, err := CheckNameCollisions(context.Background(), newBinding)
		assert.NoError(t, err)
		assert.Empty(t, collisions, "different display names should not collide")
	})
}
