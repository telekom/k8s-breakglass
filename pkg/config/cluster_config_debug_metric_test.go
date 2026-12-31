// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
)

func terminatedByClusterDeletion(cluster string) float64 {
	return testutil.ToFloat64(metrics.DebugSessionsTerminated.WithLabelValues(cluster, "cluster_deleted"))
}

func newActiveDebugSessionClient(t *testing.T, cluster string, allowedPods ...breakglassv1alpha1.AllowedPodRef) client.WithWatch {
	t.Helper()
	c, ok := newTestClusterConfigFakeClient(newTestClusterConfigReconcilerScheme(), &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "debug", Namespace: "default", UID: "debug-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: cluster},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, AllowedPods: allowedPods},
	}).(client.WithWatch)
	require.True(t, ok)
	return c
}

// Two replicas list the session as active. The second one finds it ended,
// either on its first read or after its own write lost the conflict.
func TestClusterConfigReconciler_CountsDebugSessionTerminationOncePerSession(t *testing.T) {
	for name, loseConflict := range map[string]bool{"already ended": false, "lost conflict": true} {
		t.Run(name, func(t *testing.T) {
			cluster := "debug-metric-" + name
			hub := newActiveDebugSessionClient(t, cluster)
			var listed breakglassv1alpha1.DebugSessionList
			require.NoError(t, hub.List(t.Context(), &listed))
			first := &ClusterConfigReconciler{Client: hub}
			log := zap.NewNop().Sugar()
			before := terminatedByClusterDeletion(cluster)

			conflicts := 0
			second := &ClusterConfigReconciler{Client: interceptor.NewClient(hub, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					sessions, ok := list.(*breakglassv1alpha1.DebugSessionList)
					if !ok {
						return c.List(ctx, list, opts...)
					}
					listed.DeepCopyInto(sessions)
					return nil
				},
				SubResourcePatch: func(ctx context.Context, _ client.Client, _ string, _ client.Object, _ client.Patch, _ ...client.SubResourcePatchOption) error {
					conflicts++
					if err := first.terminateDebugSessionsForCluster(ctx, cluster, log); err != nil {
						return err
					}
					return apierrors.NewConflict(schema.GroupResource{Resource: "debugsessions"}, "debug", nil)
				},
			})}

			if !loseConflict {
				require.NoError(t, first.terminateDebugSessionsForCluster(t.Context(), cluster, log))
			}
			require.NoError(t, second.terminateDebugSessionsForCluster(t.Context(), cluster, log))
			if loseConflict {
				require.Equal(t, 1, conflicts)
			} else {
				require.Zero(t, conflicts)
			}
			require.InDelta(t, 1, terminatedByClusterDeletion(cluster)-before, 0)
		})
	}
}

// A session that still tracks resources blocks the deletion and is retried, but
// it has ended and is counted once.
func TestClusterConfigReconciler_CountsDebugSessionWithPendingCleanup(t *testing.T) {
	const cluster = "debug-metric-pending-cleanup"
	r := &ClusterConfigReconciler{Client: newActiveDebugSessionClient(t, cluster, breakglassv1alpha1.AllowedPodRef{Namespace: "default", Name: "debug-pod"})}
	before := terminatedByClusterDeletion(cluster)
	for range 2 {
		require.ErrorContains(t, r.terminateDebugSessionsForCluster(t.Context(), cluster, zap.NewNop().Sugar()), "still tracks spoke resources")
	}
	require.InDelta(t, 1, terminatedByClusterDeletion(cluster)-before, 0)
}

// A rejected write ends nothing and is not counted.
func TestClusterConfigReconciler_DoesNotCountFailedDebugSessionTermination(t *testing.T) {
	const cluster = "debug-metric-rejected"
	hub := newActiveDebugSessionClient(t, cluster)
	r := &ClusterConfigReconciler{Client: interceptor.NewClient(hub, interceptor.Funcs{
		SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
			return apierrors.NewServiceUnavailable("hub unavailable")
		},
	})}
	before := terminatedByClusterDeletion(cluster)
	require.Error(t, r.terminateDebugSessionsForCluster(t.Context(), cluster, zap.NewNop().Sugar()))
	require.InDelta(t, 0, terminatedByClusterDeletion(cluster)-before, 0)
}
