// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"errors"
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// Direct session creation requires an explicit RBAC grant, even when the
// caller names itself as requester.
func TestSessionValidateCreateAuthorizesCreators(t *testing.T) {
	const service = "system:serviceaccount:breakglass-system:manager"
	asCaller := func(username, resource string, groups ...string) context.Context {
		return admission.NewContextWithRequest(context.Background(), admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
			Resource:  metav1.GroupVersionResource{Group: breakglassv1alpha1.GroupVersion.Group, Version: breakglassv1alpha1.GroupVersion.Version, Resource: resource},
			Namespace: "team-a",
			UserInfo:  authenticationv1.UserInfo{Username: username, Groups: groups},
		}})
	}
	newDebug := func() *breakglassv1alpha1.DebugSession {
		return &breakglassv1alpha1.DebugSession{Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice@example.com"}}
	}
	newBreakglass := func() *breakglassv1alpha1.BreakglassSession {
		return &breakglassv1alpha1.BreakglassSession{ObjectMeta: metav1.ObjectMeta{Name: "s1"},
			Spec: breakglassv1alpha1.BreakglassSessionSpec{Cluster: "cluster", User: "alice@example.com", GrantedGroup: "admins"}}
	}

	cases := []struct {
		name          string
		username      string
		groups        []string
		noRequest     bool
		reviewAllowed bool
		wantReview    bool
		allowed       bool
	}{
		{"breakglass service with creator verb", service, []string{"system:serviceaccounts"}, false, true, true, true},
		{"cluster administrator", "kubernetes-admin", []string{"system:masters"}, false, false, false, true},
		{"cluster-admin binding", "kubernetes-admin", []string{"kubeadm:cluster-admins"}, false, true, true, true},
		{"no admission request", "", nil, true, false, false, true},
		{"forged requester with plain create", "mallory@example.com", []string{"system:authenticated"}, false, false, true, false},
		{"requester naming itself with plain create", "alice@example.com", []string{"system:authenticated"}, false, false, true, false},
		{"other service account with plain create", "system:serviceaccount:tenant:bot", []string{"system:serviceaccounts"}, false, false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientset := fake.NewSimpleClientset()
			var seen []string
			clientset.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
				review := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
				seen = append(seen, review.Spec.ResourceAttributes.Resource)
				review.Status.Allowed = tc.reviewAllowed
				return true, review, nil
			})
			SetSessionCreatorReviews(clientset.AuthorizationV1().SubjectAccessReviews())
			t.Cleanup(func() { SetSessionCreatorReviews(nil) })

			contextFor := func(resource string) context.Context {
				if tc.noRequest {
					return context.Background()
				}
				return asCaller(tc.username, resource, tc.groups...)
			}
			debug := newDebug()
			_, debugErr := (&DebugSessionCustomValidator{}).ValidateCreate(contextFor("debugsessions"), debug)
			bg := newBreakglass()
			_, bgErr := (&BreakglassSessionCustomValidator{}).ValidateCreate(contextFor("breakglasssessions"), bg)
			for kind, err := range map[string]error{"DebugSession": debugErr, "BreakglassSession": bgErr} {
				if tc.allowed && err != nil {
					t.Errorf("%s: expected creation to be admitted, got %v", kind, err)
				}
				if !tc.allowed && (err == nil || !strings.Contains(err.Error(), "must be requested through the breakglass API")) {
					t.Errorf("%s: expected direct creation to be rejected, got %v", kind, err)
				}
			}
			wantReviewCount := 0
			if tc.wantReview {
				wantReviewCount = 2
			}
			if len(seen) != wantReviewCount {
				t.Fatalf("expected %d SubjectAccessReviews, got resources %v", wantReviewCount, seen)
			}
			if tc.wantReview {
				resources := map[string]bool{}
				for _, resource := range seen {
					resources[resource] = true
				}
				if !resources["debugsessions"] || !resources["breakglasssessions"] {
					t.Fatalf("expected authorization checks for both session resources, got %v", seen)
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
				Resource:  metav1.GroupVersionResource{Group: breakglassv1alpha1.GroupVersion.Group, Version: "v1alpha1", Resource: "debugsessions"},
				Namespace: "team-a",
				UserInfo:  authenticationv1.UserInfo{Username: "kubernetes-admin", Groups: []string{"kubeadm:cluster-admins"}},
			}})
			debug := &breakglassv1alpha1.DebugSession{Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "alice@example.com"}}
			_, err := (&DebugSessionCustomValidator{}).ValidateCreate(ctx, debug)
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
			if seen[0].Spec.User != "kubernetes-admin" || attrs.Verb != breakglassv1alpha1.SessionCreatorVerb || attrs.Resource != "debugsessions" ||
				attrs.Group != breakglassv1alpha1.GroupVersion.Group || attrs.Namespace != "team-a" {
				t.Fatalf("unexpected review spec: %+v", seen[0].Spec)
			}
		})
	}
}
