// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// Requester fields in a session spec are only trustworthy when the breakglass
// API derived them from an authenticated request, so direct creation by any
// other caller is rejected, even when the caller names itself as requester.
func TestSessionValidateCreateBindsCreatorIdentity(t *testing.T) {
	const service = "system:serviceaccount:breakglass-system:manager"
	asCaller := func(username string, groups ...string) context.Context {
		return admission.NewContextWithRequest(context.Background(), admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
			UserInfo: authenticationv1.UserInfo{Username: username, Groups: groups},
		}})
	}
	newDebug := func() *DebugSession {
		return &DebugSession{Spec: DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice@example.com"}}
	}
	newBreakglass := func() *BreakglassSession {
		return &BreakglassSession{ObjectMeta: metav1.ObjectMeta{Name: "s1"},
			Spec: BreakglassSessionSpec{Cluster: "cluster", User: "alice@example.com", GrantedGroup: "admins"}}
	}

	cases := []struct {
		name    string
		trusted string
		ctx     context.Context
		allowed bool
	}{
		{"breakglass service", service, asCaller(service, "system:serviceaccounts"), true},
		{"cluster administrator", service, asCaller("kubernetes-admin", "system:masters"), true},
		{"no admission request", service, context.Background(), true},
		{"forged requester", service, asCaller("mallory@example.com", "system:authenticated"), false},
		{"requester naming itself", service, asCaller("alice@example.com", "system:authenticated"), false},
		{"other service account", service, asCaller("system:serviceaccount:tenant:bot", "system:serviceaccounts"), false},
		{"service identity unresolved", "", asCaller(service, "system:serviceaccounts"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			SetTrustedSessionCreator(tc.trusted)
			t.Cleanup(func() { SetTrustedSessionCreator("") })

			debug := newDebug()
			_, debugErr := debug.ValidateCreate(tc.ctx, debug)
			bg := newBreakglass()
			_, bgErr := bg.ValidateCreate(tc.ctx, bg)
			for kind, err := range map[string]error{"DebugSession": debugErr, "BreakglassSession": bgErr} {
				if tc.allowed && err != nil {
					t.Errorf("%s: expected creation to be admitted, got %v", kind, err)
				}
				if !tc.allowed && (err == nil || !strings.Contains(err.Error(), "must be requested through the breakglass API")) {
					t.Errorf("%s: expected direct creation to be rejected, got %v", kind, err)
				}
			}
		})
	}
}
