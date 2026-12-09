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

// Once a session exists its target (cluster, node, pod, namespace, template,
// binding, identity and every input the renderer consumes) is frozen: the
// admission webhook refuses any spec change, whatever the session state.
func TestDebugSessionValidateUpdateRejectsTargetReplacement(t *testing.T) {
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	base := func(state breakglassv1alpha1.DebugSessionState) *breakglassv1alpha1.DebugSession {
		return &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "breakglass"},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "cluster-a", TemplateRef: "template", RequestedBy: "user@example.com",
				TargetNamespace: "ns-a", NodeSelector: map[string]string{"pool": "a"},
				BindingRef:      &breakglassv1alpha1.BindingReference{Name: "b", Namespace: "breakglass"},
				NodeMaintenance: &breakglassv1alpha1.NodeMaintenanceTarget{TargetNode: "node-a", TargetNodeUID: "uid-a"},
			},
			Status: breakglassv1alpha1.DebugSessionStatus{State: state, ExpiresAt: &expires},
		}
	}
	changes := map[string]func(*breakglassv1alpha1.DebugSessionSpec){
		"cluster":          func(s *breakglassv1alpha1.DebugSessionSpec) { s.Cluster = "cluster-b" },
		"templateRef":      func(s *breakglassv1alpha1.DebugSessionSpec) { s.TemplateRef = "other" },
		"requestedBy":      func(s *breakglassv1alpha1.DebugSessionSpec) { s.RequestedBy = "attacker@example.com" },
		"requestedByEmail": func(s *breakglassv1alpha1.DebugSessionSpec) { s.RequestedByEmail = "attacker@example.com" },
		"userGroups":       func(s *breakglassv1alpha1.DebugSessionSpec) { s.UserGroups = []string{"system:masters"} },
		"targetNamespace":  func(s *breakglassv1alpha1.DebugSessionSpec) { s.TargetNamespace = "kube-system" },
		"nodeSelector":     func(s *breakglassv1alpha1.DebugSessionSpec) { s.NodeSelector = map[string]string{"pool": "b"} },
		"bindingRef": func(s *breakglassv1alpha1.DebugSessionSpec) {
			s.BindingRef = &breakglassv1alpha1.BindingReference{Name: "other", Namespace: "breakglass"}
		},
		"selectedScheduling":     func(s *breakglassv1alpha1.DebugSessionSpec) { s.SelectedSchedulingOption = "other" },
		"auxiliaryResources":     func(s *breakglassv1alpha1.DebugSessionSpec) { s.SelectedAuxiliaryResources = []string{"extra"} },
		"requestedDuration":      func(s *breakglassv1alpha1.DebugSessionSpec) { s.RequestedDuration = "999h" },
		"invitedParticipants":    func(s *breakglassv1alpha1.DebugSessionSpec) { s.InvitedParticipants = []string{"someone@example.com"} },
		"nodeMaintenance.node":   func(s *breakglassv1alpha1.DebugSessionSpec) { s.NodeMaintenance.TargetNode = "node-b" },
		"nodeMaintenance.nodeID": func(s *breakglassv1alpha1.DebugSessionSpec) { s.NodeMaintenance.TargetNodeUID = "uid-b" },
		"extraDeployValues": func(s *breakglassv1alpha1.DebugSessionSpec) {
			s.ExtraDeployValues = map[string]apiextensionsv1.JSON{"image": {Raw: []byte(`"attacker/image"`)}}
		},
	}
	for _, state := range []breakglassv1alpha1.DebugSessionState{breakglassv1alpha1.DebugSessionStatePendingApproval, breakglassv1alpha1.DebugSessionStateActive} {
		for name, change := range changes {
			t.Run(string(state)+"/"+name, func(t *testing.T) {
				old := base(state)
				updated := base(state)
				change(&updated.Spec)
				_, err := (&DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, updated)
				if err == nil || !strings.Contains(err.Error(), "spec is immutable") {
					t.Fatalf("spec change %q after creation must be rejected as immutable, got: %v", name, err)
				}
			})
		}
	}
}
