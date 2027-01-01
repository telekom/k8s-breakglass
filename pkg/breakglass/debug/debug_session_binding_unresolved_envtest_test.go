// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
)

// Two replicas reconcile the same pending sessions, whose bindingRef does not
// exist. Each outage gives one event, however often both replicas retry, and
// the status write does not start a loop.
func TestSSAEnvtestBindingUnresolvedEventOncePerOutageWithTwoManagers(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS required")
	}
	const sessions = 20
	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, env.Stop()) })
	scheme := unresolvedBindingScheme(t)
	hub, err := client.New(cfg, client.Options{Scheme: scheme})
	require.NoError(t, err)

	sink := &cleanupAuditCaptureSink{}
	for range 2 {
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
			Controller: config.Controller{SkipNameValidation: ptr.To(true)},
		})
		require.NoError(t, err)
		auditManager := audit.NewManager(sink, audit.ManagerConfig{QueueSize: 1000, WorkerCount: 1}, zap.NewNop())
		require.NoError(t, NewDebugSessionController(zap.NewNop().Sugar(), mgr.GetClient(), nil).
			WithLiveReader(mgr.GetAPIReader()).WithAuditManager(auditManager).SetupWithManager(mgr))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- mgr.Start(ctx) }()
		t.Cleanup(func() {
			cancel()
			require.NoError(t, <-done)
			require.NoError(t, auditManager.Close())
		})
		require.True(t, mgr.GetCache().WaitForCacheSync(ctx))
	}

	// The pod template does not exist either, so a session stays Pending after
	// its binding resolves and can lose the binding again.
	template := noApproverTemplate("two-managers")
	template.Spec.Mode = breakglassv1alpha1.DebugSessionModeWorkload
	template.Spec.PodTemplateRef = &breakglassv1alpha1.DebugPodTemplateReference{Name: "missing"}
	require.NoError(t, hub.Create(t.Context(), template))
	keys := make([]client.ObjectKey, sessions)
	for i := range keys {
		ds := sessionWithBindingRef(fmt.Sprintf("unresolved-%02d", i), template.Name, fmt.Sprintf("two-managers-%02d", i), "late-binding")
		ds.Namespace, ds.Spec.BindingRef.Namespace = "default", "default"
		require.NoError(t, hub.Create(t.Context(), ds))
		keys[i] = client.ObjectKeyFromObject(ds)
	}

	reconciles := func(i int) int {
		return int(testutil.ToFloat64(metrics.DebugSessionBindingUnresolved.WithLabelValues(fmt.Sprintf("two-managers-%02d", i), "binding_not_found")))
	}
	waitForReconciles := func(more int, triggers ...func()) {
		t.Helper()
		var from [sessions]int
		for i := range from {
			from[i] = reconciles(i)
		}
		for _, trigger := range triggers {
			trigger()
		}
		require.Eventually(t, func() bool {
			for i := range from {
				if reconciles(i) < from[i]+more {
					return false
				}
			}
			return true
		}, time.Minute, 20*time.Millisecond)
	}
	resourceVersions := func() (versions [sessions]string) {
		for i, key := range keys {
			var ds breakglassv1alpha1.DebugSession
			require.NoError(t, hub.Get(t.Context(), key, &ds))
			versions[i] = ds.ResourceVersion
		}
		return versions
	}
	waitForCondition := func(status metav1.ConditionStatus) {
		t.Helper()
		require.Eventually(t, func() bool {
			for _, key := range keys {
				var ds breakglassv1alpha1.DebugSession
				if hub.Get(t.Context(), key, &ds) != nil {
					return false
				}
				condition := ds.GetCondition(string(breakglassv1alpha1.DebugSessionConditionBindingResolved))
				if condition == nil || condition.Status != status {
					return false
				}
			}
			return true
		}, time.Minute, 20*time.Millisecond)
	}
	requireEventsPerSession := func(want int) {
		t.Helper()
		count := func() map[string]int {
			got := map[string]int{}
			for _, event := range sink.Events() {
				if event.Type == audit.EventDebugSessionBindingUnresolved {
					got[event.Target.Name]++
				}
			}
			return got
		}
		expected := map[string]int{}
		for _, key := range keys {
			expected[key.Name] = want
		}
		// The event follows the condition write, and the audit queue is asynchronous.
		require.Eventually(t, func() bool { return maps.Equal(expected, count()) }, time.Minute, 20*time.Millisecond,
			"audit events per session: want %d each", want)
	}

	// The backoff is long by now; an unrelated change makes both replicas
	// reconcile at once.
	touchSessions := func(value string) {
		t.Helper()
		patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"annotations":{"touched":"`+value+`"}}}`))
		for _, key := range keys {
			ds := &breakglassv1alpha1.DebugSession{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}
			require.NoError(t, hub.Patch(t.Context(), ds, patch))
		}
	}

	// Default backoff starts at 5ms and doubles, so this covers several retries
	// of each replica.
	waitForReconciles(16)
	requireEventsPerSession(1)
	waitForCondition(metav1.ConditionFalse)
	settled := resourceVersions()
	waitForReconciles(2)
	require.Equal(t, settled, resourceVersions(), "retries must not write the status again")

	binding := &breakglassv1alpha1.DebugSessionClusterBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "late-binding", Namespace: "default"},
		Spec: breakglassv1alpha1.DebugSessionClusterBindingSpec{
			TemplateRef: &breakglassv1alpha1.TemplateReference{Name: template.Name}, Clusters: []string{"two-managers"},
		},
	}
	require.NoError(t, hub.Create(t.Context(), binding))
	touchSessions("resolved")
	waitForCondition(metav1.ConditionTrue)
	requireEventsPerSession(1)

	require.NoError(t, hub.Delete(t.Context(), binding))
	touchSessions("lost")
	waitForCondition(metav1.ConditionFalse)
	requireEventsPerSession(2)
	waitForReconciles(2, func() { touchSessions("still lost") })
	requireEventsPerSession(2)
}
