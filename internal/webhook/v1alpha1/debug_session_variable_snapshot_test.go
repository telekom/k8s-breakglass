// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestLegacyVariablePolicyAdmissionOnlyCopiesPersistedUnconstrainedPolicy(t *testing.T) {
	original := []breakglassv1alpha1.ExtraDeployVariable{{Name: "mode", InputType: breakglassv1alpha1.InputTypeText, Disabled: true}}
	for _, scenario := range []string{"safe", "changed", "constrained", "uncaptured", "active", "second-write", "missing-spec", "null", "array", "missing-reference"} {
		t.Run(scenario, func(t *testing.T) {
			old := &breakglassv1alpha1.DebugSession{ObjectMeta: metav1.ObjectMeta{Name: "legacy", Namespace: "ns"}, Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "user"}, Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStatePending, ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{ExtraDeployVariables: original}, ResolvedBindingSnapshotCaptured: true}}
			next := old.DeepCopy()
			next.Status.ResolvedTemplateVariablePolicy = old.Status.ResolvedTemplate.DeepCopy().ExtraDeployVariables
			switch scenario {
			case "missing-spec":
				old.Status.ResolvedBinding = &breakglassv1alpha1.ResolvedBindingRef{Name: "binding"}
				next.Status.ResolvedBinding = old.Status.ResolvedBinding.DeepCopy()
			case "null", "array", "missing-reference":
				raw := "null"
				if scenario == "array" {
					raw = "[]"
				}
				if scenario == "missing-reference" {
					raw = "{}"
				} else {
					old.Status.ResolvedBinding = &breakglassv1alpha1.ResolvedBindingRef{Name: "binding"}
					next.Status.ResolvedBinding = old.Status.ResolvedBinding.DeepCopy()
				}
				old.Status.ResolvedBindingSpec = &apiextensionsv1.JSON{Raw: []byte(raw)}
				next.Status.ResolvedBindingSpec = old.Status.ResolvedBindingSpec.DeepCopy()
			case "changed":
				next.Status.ResolvedTemplateVariablePolicy[0].Disabled = false
			case "constrained":
				old.Status.ResolvedBindingSpec = &apiextensionsv1.JSON{Raw: []byte(`{"extraDeployVariables":[{"name":"mode","disabled":true}]}`)}
				next.Status.ResolvedBindingSpec = old.Status.ResolvedBindingSpec.DeepCopy()
			case "uncaptured":
				old.Status.ResolvedBindingSnapshotCaptured = false
				next.Status.ResolvedBindingSnapshotCaptured = false
			case "active":
				old.Status.State = breakglassv1alpha1.DebugSessionStateActive
				next.Status.State = breakglassv1alpha1.DebugSessionStateActive
			case "second-write":
				old.Status.ResolvedTemplateVariablePolicy = original
				next.Status.ResolvedTemplateVariablePolicy[0].Disabled = false
			}
			require.Equal(t, scenario == "safe", breakglassv1alpha1.CanInitializeLegacyVariablePolicy(old.Status, next.Status.ResolvedTemplateVariablePolicy))
			_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, next)
			if scenario == "safe" {
				if err != nil {
					require.NotContains(t, err.Error(), "resolvedTemplateVariablePolicy")
				}
			} else {
				require.Error(t, err)
				require.True(t, strings.Contains(err.Error(), "resolvedTemplateVariablePolicy"))
			}
		})
	}
}
