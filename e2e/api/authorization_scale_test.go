//go:build e2e_scale

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/e2e/helpers"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"golang.org/x/sync/errgroup"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/wait"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TestAuthorizationAutoscaling runs only in the disposable kind lane with Metrics Server.
func TestAuthorizationAutoscaling(t *testing.T) {
	s := helpers.SetupTest(t, helpers.WithTimeout(12*time.Minute))
	ctx := s.Ctx
	name := helpers.GenerateUniqueName("e2e-sar")
	key := client.ObjectKey{Namespace: s.Namespace, Name: name}
	helpers.DeployServerReplica(t, s, helpers.ServerReplica{
		Name: name, Flags: map[string]string{"enable-api": "true", "enable-frontend": "false", "enable-leader-election": "false"},
	})
	require.NoError(t, helpers.WaitForDeploymentReady(ctx, s.Client, s.Namespace, name, 3*time.Minute))

	user, approver := helpers.TestUsers.WebhookTestRequester, helpers.TestUsers.WebhookTestApprover
	meta := metav1.ObjectMeta{Name: name, Namespace: s.Namespace}
	s.MustCreateResource(&rbacv1.Role{
		ObjectMeta: meta,
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"services"}, Verbs: []string{"list"}}},
	})
	s.MustCreateResource(&rbacv1.RoleBinding{
		ObjectMeta: meta,
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: name}},
	})
	s.MustCreateResource(helpers.NewEscalationBuilder(name, s.Namespace).
		WithEscalatedGroup(name).WithAllowedClusters(s.Cluster).
		WithAllowedGroups(user.Groups...).WithApproverUsers(approver.Email).Build())
	requester := s.TC.ClientForUser(user)
	session, err := requester.CreateSessionAndWaitForPending(ctx, t, helpers.SessionRequest{
		Cluster: s.Cluster, User: user.Email, Group: name, Reason: "Verify authorization across HPA transitions",
	}, helpers.WaitForStateTimeout)
	require.NoError(t, err)
	s.Cleanup.Add(session)
	review := helpers.BuildResourceSAR(user.Email, user.Groups, "list", "services", s.Namespace)
	other := helpers.BuildResourceSAR("system:serviceaccount:default:worker", []string{"system:serviceaccounts", "system:serviceaccounts:default", "system:authenticated"}, "list", "services", s.Namespace)
	core, err := typedcorev1.NewForConfig(helpers.GetConfig(t))
	require.NoError(t, err)
	checkDecision := func(source string, result *authorizationv1.SubjectAccessReview, allow bool) {
		t.Helper()
		require.Equal(t, "SubjectAccessReview", result.Kind, source)
		require.Empty(t, result.Status.EvaluationError, source)
		if !allow {
			require.Contains(t, result.Status.Reason, "Access denied.", source)
		}
		require.NotContains(t, result.Status.Reason, "checks were skipped", source)
		require.Equal(t, allow, result.Status.Allowed, "%s: %s", source, result.Status.Reason)
	}
	// A service port-forward stays on one backend. Probe every ready endpoint by pod name.
	checkPod := func(pod string, sar *authorizationv1.SubjectAccessReview, allow bool) {
		t.Helper()
		body, err := json.Marshal(sar)
		require.NoError(t, err)
		raw, err := core.RESTClient().Post().Namespace(s.Namespace).Resource("pods").Name(pod+":8080").
			SubResource("proxy").Suffix("api", "breakglass", "webhook", "authorize", s.Cluster).
			SetHeader("Content-Type", "application/json").Body(body).Timeout(10 * time.Second).DoRaw(ctx)
		require.NoError(t, err, pod)
		var result authorizationv1.SubjectAccessReview
		require.NoError(t, json.Unmarshal(raw, &result))
		checkDecision(pod, &result, allow)
	}
	port, stop := helpers.StartPortForward(t, ctx, s.Namespace, name, 8080, 0)
	defer stop()
	api := helpers.NewAPIClient()
	api.BaseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	response, err := api.SendSAR(ctx, t, s.Cluster, review)
	require.NoError(t, err)
	checkDecision("pending session", response, false)
	require.NoError(t, s.TC.ClientForUser(approver).ApproveSessionViaAPI(ctx, t, session.Name, session.Namespace))
	helpers.WaitForSessionState(t, ctx, s.Client, session.Name, session.Namespace, breakglassv1alpha1.SessionStateApproved, helpers.WaitForStateTimeout)

	const target = int32(30) // 15m CPU on the replica fixture's 50m request
	s.MustCreateResource(&autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: meta,
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: name},
			MinReplicas:    ptr.To(int32(1)), MaxReplicas: 2,
			Metrics: []autoscalingv2.MetricSpec{{Type: autoscalingv2.ResourceMetricSourceType, Resource: &autoscalingv2.ResourceMetricSource{
				Name: corev1.ResourceCPU, Target: autoscalingv2.MetricTarget{Type: autoscalingv2.UtilizationMetricType, AverageUtilization: ptr.To(target)},
			}}},
			Behavior: &autoscalingv2.HorizontalPodAutoscalerBehavior{
				ScaleDown: &autoscalingv2.HPAScalingRules{StabilizationWindowSeconds: ptr.To(int32(60))},
			},
		},
	})

	waitForPods := func(want int32, load bool) []string {
		t.Helper()
		start := time.Now()
		var pods []string
		var requests int
		var nextCheck time.Time
		var peak int32
		interval := 2 * time.Second
		if load {
			interval = 40 * time.Millisecond
		}
		err := wait.PollUntilContextTimeout(ctx, interval, 3*time.Minute, true, func(ctx context.Context) (bool, error) {
			if load {
				// Target 50/s with bounded concurrency even on a slow port-forward.
				var results [2]*authorizationv1.SubjectAccessReview
				var batch errgroup.Group
				for i := range results {
					batch.Go(func() error {
						result, err := api.SendSAR(ctx, nil, s.Cluster, review)
						results[i] = result
						return err
					})
				}
				if err := batch.Wait(); err != nil {
					return false, err
				}
				for _, result := range results {
					checkDecision("scale-out", result, true)
					requests++
				}
			}
			if time.Now().Before(nextCheck) {
				return false, nil
			}
			nextCheck = time.Now().Add(2 * time.Second)
			var hpa autoscalingv2.HorizontalPodAutoscaler
			if err := s.Client.Get(ctx, key, &hpa); err != nil {
				return false, err
			}
			if len(hpa.Status.CurrentMetrics) != 1 || hpa.Status.CurrentMetrics[0].Resource == nil ||
				hpa.Status.CurrentMetrics[0].Resource.Current.AverageUtilization == nil {
				return false, nil
			}
			utilization := *hpa.Status.CurrentMetrics[0].Resource.Current.AverageUtilization
			peak = max(peak, utilization)
			if hpa.Status.DesiredReplicas != want || hpa.Status.CurrentReplicas != want ||
				(load && peak <= target) || (!load && utilization >= target) {
				return false, nil
			}
			var deployment appsv1.Deployment
			if err := s.Client.Get(ctx, key, &deployment); err != nil {
				return false, err
			}
			if deployment.Status.ObservedGeneration != deployment.Generation || deployment.Status.ReadyReplicas != want ||
				deployment.Status.Replicas != want || ptr.Deref(deployment.Spec.Replicas, 0) != want {
				return false, nil
			}
			var endpoints discoveryv1.EndpointSliceList
			if err := s.Client.List(ctx, &endpoints, client.InNamespace(s.Namespace), client.MatchingLabels{discoveryv1.LabelServiceName: name}); err != nil {
				return false, err
			}
			pods = nil
			for _, slice := range endpoints.Items {
				for _, ep := range slice.Endpoints {
					if ptr.Deref(ep.Conditions.Ready, false) && ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" {
						pods = append(pods, ep.TargetRef.Name)
					}
				}
			}
			slices.Sort(pods)
			pods = slices.Compact(pods)
			return len(pods) == int(want), nil
		})
		elapsed := time.Since(start)
		t.Logf("Authorization HPA: want=%d ready=%v peak CPU=%d%% requests=%d elapsed=%s approved/s=%.2f",
			want, pods, peak, requests, elapsed, float64(requests)/elapsed.Seconds())
		require.NoError(t, err)
		if load {
			require.Greater(t, requests, 50+int(20*elapsed.Seconds()), "actual approvals must exceed the former 20/s + 50 burst")
		}
		return pods
	}

	initial := waitForPods(1, false)
	checkPod(initial[0], review, true)
	checkPod(initial[0], other, false)
	scaled := waitForPods(2, true)
	require.Contains(t, scaled, initial[0])
	missingAudit := sets.New[string]()
	checkAuditedDenial := func(pod, phase string) {
		t.Helper()
		// A distinct subject ties each sink receipt to one backend and scaling phase.
		other.Spec.User = "system:serviceaccount:default:" + phase + "-" + pod
		missingAudit.Insert(other.Spec.User)
		checkPod(pod, other, false)
	}
	for _, pod := range scaled {
		checkPod(pod, review, true)
		checkAuditedDenial(pod, "out")
	}
	require.NoError(t, requester.DropSessionViaAPI(ctx, t, session.Name, session.Namespace))
	helpers.WaitForSessionState(t, ctx, s.Client, session.Name, session.Namespace, breakglassv1alpha1.SessionStateExpired, helpers.WaitForStateTimeout)
	for _, pod := range scaled {
		checkPod(pod, review, false)
	}
	survivors := waitForPods(1, false)
	require.Contains(t, scaled, survivors[0])
	checkPod(survivors[0], review, false)
	checkAuditedDenial(survivors[0], "in")

	err = wait.PollUntilContextTimeout(ctx, time.Second, time.Minute, true, func(ctx context.Context) (bool, error) {
		events, err := helpers.AuditEvents(ctx)
		if err != nil {
			t.Logf("waiting for audit receiver: %v", err)
			return false, nil
		}
		for _, event := range events {
			if event.Type == string(audit.EventAccessDenied) && event.Target.Kind == "services" &&
				event.Target.Namespace == s.Namespace && event.Details["verb"] == "list" && event.Details["allowed"] == false {
				missingAudit.Delete(event.Actor.User)
			}
		}
		return missingAudit.Len() == 0, nil
	})
	require.NoError(t, err, "missing webhook audit receipts for %v", sets.List(missingAudit))
	t.Logf("Authorization HPA: webhook received distinct service account denials from both ready pods %v and survivor %s", scaled, survivors[0])
}
