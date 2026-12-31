// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
)

var clusterDeletionRequest = reconcile.Request{NamespacedName: types.NamespacedName{Name: "test-cluster", Namespace: "default"}}

// newClusterDeletionClient returns a hub with a ClusterConfig that is being
// deleted, two sessions that this ends and two that it must leave alone.
func newClusterDeletionClient(t *testing.T) client.WithWatch {
	t.Helper()
	now := metav1.Now()
	session := func(name, cluster, ref string, state breakglassv1alpha1.BreakglassSessionState) *breakglassv1alpha1.BreakglassSession {
		return &breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", UID: types.UID(name + "-uid")},
			Spec: breakglassv1alpha1.BreakglassSessionSpec{
				Cluster: cluster, ClusterConfigRef: ref, User: "alice@example.com", GrantedGroup: "admin",
			},
			Status: breakglassv1alpha1.BreakglassSessionStatus{State: state, ExpiresAt: metav1.NewTime(now.Add(time.Hour))},
		}
	}
	c, ok := newTestClusterConfigFakeClient(newTestClusterConfigReconcilerScheme(),
		&breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{
			Name: "test-cluster", Namespace: "default", DeletionTimestamp: &now, Finalizers: []string{ClusterConfigFinalizer},
		}},
		session("approved", "test-cluster", "test-cluster", breakglassv1alpha1.SessionStateApproved),
		session("pending", "test-cluster", "", breakglassv1alpha1.SessionStatePending),
		session("other-cluster", "other", "", breakglassv1alpha1.SessionStateApproved),
		session("already-expired", "test-cluster", "", breakglassv1alpha1.SessionStateExpired),
	).(client.WithWatch)
	require.True(t, ok)
	return c
}

// reconcileClusterDeletion runs one reconcile and returns its flushed events.
func reconcileClusterDeletion(t *testing.T, c client.Client) ([]map[string]any, error) {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	service := audit.NewService(c, nil, zap.New(core), "breakglass-system")
	require.NoError(t, service.Reload(t.Context(), &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "audit"},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks:   []breakglassv1alpha1.AuditSinkConfig{{Name: "log", Type: breakglassv1alpha1.AuditSinkTypeLog}},
		},
	}))
	r := &ClusterConfigReconciler{Client: c, Log: zap.NewNop().Sugar(), AuditService: service}
	_, err := r.Reconcile(t.Context(), clusterDeletionRequest)
	require.NoError(t, service.Close())

	entries := logs.FilterMessage("audit_event").All()
	events := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		events = append(events, entry.ContextMap())
	}
	return events, err
}

func eventTargets(events []map[string]any) []string {
	names := make([]string, 0, len(events))
	for _, event := range events {
		names = append(names, event["target_name"].(string))
	}
	return names
}

// The first pass ends the sessions but cannot remove the finalizer, so the
// deletion is reconciled again: each session is still audited once.
func TestClusterConfigReconciler_AuditsSessionsEndedByDeletionOnce(t *testing.T) {
	base := newClusterDeletionClient(t)
	failing := interceptor.NewClient(base, interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*breakglassv1alpha1.ClusterConfig); ok {
				return errors.New("finalizer removal rejected")
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	})

	events, err := reconcileClusterDeletion(t, failing)
	require.ErrorContains(t, err, "finalizer removal rejected")
	require.ElementsMatch(t, []string{"approved", "pending"}, eventTargets(events))
	for _, event := range events {
		require.Equal(t, string(audit.EventSessionExpired), event["event_type"])
		require.Equal(t, "system", event["actor_user"])
		require.Equal(t, "test-cluster", event["target_cluster"])
		var details map[string]any
		require.NoError(t, json.Unmarshal([]byte(event["details"].(string)), &details))
		require.Equal(t, "clusterDeleted", details["expirationReason"])
		require.Equal(t, "Expired", details["state"])
		require.Equal(t, "alice@example.com", details["user"])
		require.Equal(t, "admin", details["grantedGroup"])
	}

	events, err = reconcileClusterDeletion(t, base)
	require.NoError(t, err)
	require.Empty(t, events)
}

// A second replica, or a retry, can still list a session in its old state from
// the cache. Its write then conflicts, or is skipped because the same status is
// already stored. Neither is audited again.
func TestClusterConfigReconciler_StaleListDoesNotAuditTwice(t *testing.T) {
	base := newClusterDeletionClient(t)
	var before breakglassv1alpha1.BreakglassSessionList
	require.NoError(t, base.List(t.Context(), &before, client.MatchingFields{"spec.cluster": "test-cluster"}))
	stale := interceptor.NewClient(base, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if sessions, ok := list.(*breakglassv1alpha1.BreakglassSessionList); ok {
				before.DeepCopyInto(sessions)
				return nil
			}
			return c.List(ctx, list, opts...)
		},
		// Keep the applied observedGeneration of 0 like the API server does. The
		// fake client drops it, so the stored status would never match.
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := c.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if u, ok := obj.(*unstructured.Unstructured); ok {
				conditions, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
				for _, condition := range conditions {
					condition.(map[string]any)["observedGeneration"] = int64(0)
				}
				return unstructured.SetNestedSlice(u.Object, conditions, "status", "conditions")
			}
			return nil
		},
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			return errors.New("finalizer removal rejected")
		},
	})

	events, err := reconcileClusterDeletion(t, stale)
	require.ErrorContains(t, err, "finalizer removal rejected")
	require.ElementsMatch(t, []string{"approved", "pending"}, eventTargets(events))

	events, err = reconcileClusterDeletion(t, stale)
	require.Error(t, err)
	require.Empty(t, events)
}

// A session whose status write fails is not audited until a later pass stores
// the terminal state.
func TestClusterConfigReconciler_AuditsOnlyStoredSessionExpiry(t *testing.T) {
	for name, writeErr := range map[string]error{
		"write rejected": errors.New("status write rejected"),
		"conflict":       apierrors.NewConflict(schema.GroupResource{Resource: "breakglasssessions"}, "approved", errors.New("object was modified")),
	} {
		t.Run(name, func(t *testing.T) {
			base := newClusterDeletionClient(t)
			failedWrites := 0
			failing := interceptor.NewClient(base, interceptor.Funcs{
				SubResourceApply: func(context.Context, client.Client, string, runtime.ApplyConfiguration, ...client.SubResourceApplyOption) error {
					failedWrites++
					return writeErr
				},
			})

			events, err := reconcileClusterDeletion(t, failing)
			require.ErrorIs(t, err, writeErr)
			require.Equal(t, 2, failedWrites)
			require.Empty(t, events)

			events, err = reconcileClusterDeletion(t, base)
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"approved", "pending"}, eventTargets(events))
		})
	}
}

func TestClusterConfigReconciler_EndsSessionsWithAuditOff(t *testing.T) {
	for name, service := range map[string]*audit.Service{
		"no service":     nil,
		"not configured": audit.NewService(nil, nil, zap.NewNop(), "breakglass-system"),
	} {
		t.Run(name, func(t *testing.T) {
			c := newClusterDeletionClient(t)
			r := &ClusterConfigReconciler{Client: c, Log: zap.NewNop().Sugar(), AuditService: service}
			require.NotPanics(t, func() {
				_, err := r.Reconcile(t.Context(), clusterDeletionRequest)
				require.NoError(t, err)
			})
			var got breakglassv1alpha1.BreakglassSession
			require.NoError(t, c.Get(t.Context(), types.NamespacedName{Name: "approved", Namespace: "default"}, &got))
			require.Equal(t, breakglassv1alpha1.SessionStateExpired, got.Status.State)
		})
	}
}
