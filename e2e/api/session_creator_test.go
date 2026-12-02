// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/e2e/helpers"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TestDirectSessionCreationRequiresCreatorVerb proves GHSA-g98p-3vfv-7jvg is
// closed against a real API server: a principal with plain create permission on
// session resources cannot submit a session with a forged requester, while the
// same principal is admitted once RBAC grants the session creator verb.
// Requests are server-side dry runs, so no session is persisted.
func TestDirectSessionCreationRequiresCreatorVerb(t *testing.T) {
	s := helpers.SetupTest(t)
	ctx := s.Ctx
	const forgerName = "e2e-session-forger@example.com"
	sessionResources := []string{"breakglasssessions", "debugsessions"}
	bindToForger := func(prefix string, verbs ...string) {
		role := &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: helpers.GenerateUniqueName(prefix)},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{breakglassv1alpha1.GroupVersion.Group}, Resources: sessionResources, Verbs: verbs}},
		}
		s.MustCreateResource(role)
		s.MustCreateResource(&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: role.Name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: forgerName}},
		})
	}
	bindToForger("e2e-session-forger-create", "create")

	forgerCfg := rest.CopyConfig(helpers.GetConfig(t))
	forgerCfg.Impersonate = rest.ImpersonationConfig{UserName: forgerName, Groups: []string{"system:authenticated"}}
	forger, err := client.New(forgerCfg, client.Options{Scheme: s.Client.Scheme()})
	require.NoError(t, err)

	forged := func() []client.Object {
		return []client.Object{
			&breakglassv1alpha1.BreakglassSession{
				ObjectMeta: metav1.ObjectMeta{Name: helpers.GenerateUniqueName("e2e-forged-bg"), Namespace: s.Namespace},
				Spec: breakglassv1alpha1.BreakglassSessionSpec{Cluster: s.Cluster, User: helpers.TestUsers.Requester.Email,
					GrantedGroup: "platform-sre", RequestReason: "forged requester", MaxValidFor: "30m"},
			},
			&breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: helpers.GenerateUniqueName("e2e-forged-debug"), Namespace: s.Namespace},
				Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: s.Cluster, TemplateRef: "forged-template",
					RequestedBy: helpers.TestUsers.Requester.Email, Reason: "forged requester"},
			},
		}
	}
	const rejected = "must be requested through the breakglass API"

	// RBAC for the new binding can take a moment to apply; until then the API
	// server itself denies the request before admission.
	require.Eventually(t, func() bool {
		for _, obj := range forged() {
			err := forger.Create(ctx, obj, client.DryRunAll)
			if err == nil || !strings.Contains(err.Error(), rejected) {
				return false
			}
		}
		return true
	}, time.Minute, time.Second, "plain create permission must not allow a forged requester")

	bindToForger("e2e-session-forger-verb", breakglassv1alpha1.SessionCreatorVerb)
	require.Eventually(t, func() bool {
		for _, obj := range forged() {
			if err := forger.Create(ctx, obj, client.DryRunAll); err != nil {
				t.Logf("direct creation of %T not yet admitted: %v", obj, err)
				return false
			}
		}
		return true
	}, time.Minute, time.Second, "the session creator verb must allow direct creation")
}
