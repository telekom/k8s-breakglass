// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"errors"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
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

// Principals other than the service may create sessions directly only when
// RBAC grants them SessionCreatorVerb on the session resource; plain create
// permission is not enough, and a failed review denies.
func TestSessionValidateCreateChecksCreatorVerb(t *testing.T) {
	cases := []struct {
		name      string
		allow     bool
		reviewErr error
		wantErr   string
	}{
		{"verb granted", true, nil, ""},
		{"verb not granted", false, nil, "must be requested through the breakglass API"},
		{"review fails", false, errors.New("apiserver down"), "apiserver down"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen []*authorizationv1.SubjectAccessReview
			clientset := fake.NewSimpleClientset()
			clientset.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
				sar := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
				seen = append(seen, sar)
				if tc.reviewErr != nil {
					return true, nil, tc.reviewErr
				}
				sar.Status.Allowed = tc.allow
				return true, sar, nil
			})
			SetSessionCreatorReviews(clientset.AuthorizationV1().SubjectAccessReviews())
			t.Cleanup(func() { SetSessionCreatorReviews(nil) })

			ctx := admission.NewContextWithRequest(context.Background(), admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
				Resource:  metav1.GroupVersionResource{Group: GroupVersion.Group, Version: "v1alpha1", Resource: "debugsessions"},
				Namespace: "team-a",
				UserInfo:  authenticationv1.UserInfo{Username: "kubernetes-admin", Groups: []string{"kubeadm:cluster-admins"}},
			}})
			debug := &DebugSession{Spec: DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice@example.com"}}
			_, err := debug.ValidateCreate(ctx, debug)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected creation to be admitted, got %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if len(seen) != 1 {
				t.Fatalf("expected one SubjectAccessReview, got %d", len(seen))
			}
			attrs := seen[0].Spec.ResourceAttributes
			if seen[0].Spec.User != "kubernetes-admin" || attrs.Verb != SessionCreatorVerb || attrs.Resource != "debugsessions" ||
				attrs.Group != GroupVersion.Group || attrs.Namespace != "team-a" {
				t.Fatalf("unexpected review spec: %+v", seen[0].Spec)
			}
		})
	}
}
