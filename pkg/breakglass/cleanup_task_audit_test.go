package breakglass

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
	"go.uber.org/zap/zaptest/observer"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestCleanupRoutine_debugSessionLifecycleAuditHonorsTemplatePolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		enabled   bool
		eventType audit.EventType
		session   *breakglassv1alpha1.DebugSession
	}{
		{
			name:      "expired session respects disabled policy",
			enabled:   false,
			eventType: audit.EventDebugSessionExpired,
			session: &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "expired-off", Namespace: "default"},
				Spec: breakglassv1alpha1.DebugSessionSpec{
					Cluster:     "cluster",
					TemplateRef: "policy",
				},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:     breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt: &metav1.Time{Time: time.Now().Add(-time.Minute)},
				},
			},
		},
		{
			name:      "expired session emits when enabled",
			enabled:   true,
			eventType: audit.EventDebugSessionExpired,
			session: &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "expired-on", Namespace: "default"},
				Spec: breakglassv1alpha1.DebugSessionSpec{
					Cluster:     "cluster",
					TemplateRef: "policy",
				},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:     breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt: &metav1.Time{Time: time.Now().Add(-time.Minute)},
				},
			},
		},
		{
			name:      "approval timeout respects disabled policy",
			enabled:   false,
			eventType: audit.EventDebugSessionApprovalTimeout,
			session: &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "timeout-off",
					Namespace:         "default",
					CreationTimestamp: metav1.NewTime(time.Now().Add(-(DebugSessionApprovalTimeout + time.Minute))),
				},
				Spec: breakglassv1alpha1.DebugSessionSpec{
					Cluster:     "cluster",
					TemplateRef: "policy",
				},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State: breakglassv1alpha1.DebugSessionStatePendingApproval,
					Approval: &breakglassv1alpha1.DebugSessionApproval{
						Required: true,
					},
				},
			},
		},
		{
			name:      "approval timeout emits when enabled",
			enabled:   true,
			eventType: audit.EventDebugSessionApprovalTimeout,
			session: &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "timeout-on",
					Namespace:         "default",
					CreationTimestamp: metav1.NewTime(time.Now().Add(-(DebugSessionApprovalTimeout + time.Minute))),
				},
				Spec: breakglassv1alpha1.DebugSessionSpec{
					Cluster:     "cluster",
					TemplateRef: "policy",
				},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State: breakglassv1alpha1.DebugSessionStatePendingApproval,
					Approval: &breakglassv1alpha1.DebugSessionApproval{
						Required: true,
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			scheme := runtime.NewScheme()
			require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))

			template := &breakglassv1alpha1.DebugSessionTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "policy"},
				Spec: breakglassv1alpha1.DebugSessionTemplateSpec{
					Audit: &breakglassv1alpha1.DebugSessionAuditConfig{Enabled: tt.enabled},
				},
			}

			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(tt.session, template).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
				Build()

			core, logs := observer.New(zap.InfoLevel)
			auditService := audit.NewService(fakeClient, nil, zap.New(core), "breakglass-system")
			require.NoError(t, auditService.Reload(context.Background(), &breakglassv1alpha1.AuditConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "audit"},
				Spec: breakglassv1alpha1.AuditConfigSpec{
					Enabled: true,
					Sinks: []breakglassv1alpha1.AuditSinkConfig{{
						Name: "log",
						Type: breakglassv1alpha1.AuditSinkTypeLog,
					}},
				},
			}))

			routine := CleanupRoutine{
				Log:          zaptest.NewLogger(t).Sugar(),
				Manager:      NewSessionManagerWithClient(fakeClient),
				AuditService: auditService,
			}

			routine.cleanupExpiredDebugSessions(context.Background())
			if manager := auditService.Manager(); manager != nil {
				require.NoError(t, manager.Close())
			}

			if tt.enabled {
				require.Equal(t, 1, countAuditEvents(logs, tt.eventType))
			} else {
				require.Equal(t, 0, countAuditEvents(logs, tt.eventType))
			}
		})
	}
}

func countAuditEvents(logs *observer.ObservedLogs, eventType audit.EventType) int {
	count := 0
	for _, entry := range logs.All() {
		if value, ok := entry.ContextMap()["event_type"]; ok && value == string(eventType) {
			count++
		}
	}
	return count
}

// expiringSession is a session that the next cleanup pass ends, with the
// outcome that the pass must record.
type expiringSession struct {
	name       string
	idle       string
	scheduled  *metav1.Time
	status     breakglassv1alpha1.BreakglassSessionStatus
	wantState  breakglassv1alpha1.BreakglassSessionState
	wantReason string
}

func expiringSessions() []expiringSession {
	now := time.Now()
	at := func(d time.Duration) metav1.Time { return metav1.NewTime(now.Add(d)) }
	scheduled := at(-2 * time.Hour)
	lastActivity := at(-30 * time.Minute)
	return []expiringSession{
		{
			name: "time-expired",
			status: breakglassv1alpha1.BreakglassSessionStatus{
				State: breakglassv1alpha1.SessionStateApproved, ApprovedAt: at(-2 * time.Hour), ExpiresAt: at(-time.Minute),
			},
			wantState: breakglassv1alpha1.SessionStateExpired, wantReason: "timeExpired",
		},
		{
			name: "approval-timeout",
			status: breakglassv1alpha1.BreakglassSessionStatus{
				State: breakglassv1alpha1.SessionStatePending, TimeoutAt: at(-time.Minute),
			},
			wantState: breakglassv1alpha1.SessionStateTimeout, wantReason: "approvalTimeout",
		},
		{
			name: "idle",
			idle: "10m",
			status: breakglassv1alpha1.BreakglassSessionStatus{
				State: breakglassv1alpha1.SessionStateApproved, ApprovedAt: at(-time.Hour), ExpiresAt: at(time.Hour), LastActivity: &lastActivity,
			},
			wantState: breakglassv1alpha1.SessionStateIdleExpired, wantReason: "idleTimeout",
		},
		{
			name:      "never-activated",
			scheduled: &scheduled,
			status: breakglassv1alpha1.BreakglassSessionStatus{
				State: breakglassv1alpha1.SessionStateWaitingForScheduledTime, ApprovedAt: at(-3 * time.Hour), ExpiresAt: at(-time.Minute),
			},
			wantState: breakglassv1alpha1.SessionStateExpired, wantReason: "scheduledSessionExpiredBeforeActivation",
		},
	}
}

func newExpiringSessionClient(t *testing.T, tt expiringSession) client.Client {
	t.Helper()
	return fake.NewClientBuilder().
		WithScheme(Scheme).
		WithObjects(&breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: tt.name, Namespace: "default", UID: types.UID(tt.name + "-uid")},
			Spec: breakglassv1alpha1.BreakglassSessionSpec{
				Cluster: "test-cluster", User: "alice@example.com", GrantedGroup: "admin",
				IdleTimeout: tt.idle, ScheduledStartTime: tt.scheduled,
			},
			Status: tt.status,
		}).
		WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{}, &breakglassv1alpha1.DebugSession{}).
		WithIndex(&breakglassv1alpha1.BreakglassSession{}, "metadata.name", metadataNameIndexerExpire).
		Build()
}

func requireSessionState(t *testing.T, c client.Client, name string, want breakglassv1alpha1.BreakglassSessionState) {
	t.Helper()
	var got breakglassv1alpha1.BreakglassSession
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: name}, &got))
	require.Equal(t, want, got.Status.State)
}

// Two replicas clean the same hub at the same time (leader election can be
// off) and one of them runs a later pass: the transition is audited once.
func TestCleanupRoutine_auditsSessionExpiryOnce(t *testing.T) {
	t.Parallel()

	for _, tt := range expiringSessions() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			hub := newExpiringSessionClient(t, tt)

			core, logs := observer.New(zap.InfoLevel)
			service := audit.NewService(hub, nil, zap.New(core), "breakglass-system")
			require.NoError(t, service.Reload(t.Context(), &breakglassv1alpha1.AuditConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "audit"},
				Spec: breakglassv1alpha1.AuditConfigSpec{
					Enabled: true,
					Sinks:   []breakglassv1alpha1.AuditSinkConfig{{Name: "log", Type: breakglassv1alpha1.AuditSinkTypeLog}},
				},
			}))
			routine := CleanupRoutine{
				Log:          zap.NewNop().Sugar(),
				Manager:      NewSessionManagerWithClient(hub),
				AuditService: service,
				DisableEmail: true,
			}

			var replicas sync.WaitGroup
			for range 2 {
				replicas.Go(func() { routine.clean(t.Context()) })
			}
			replicas.Wait()
			routine.clean(t.Context())
			require.NoError(t, service.Close()) // flushes the queued events

			requireSessionState(t, hub, tt.name, tt.wantState)
			events := logs.FilterMessage("audit_event").All()
			require.Len(t, events, 1)
			event := events[0].ContextMap()
			require.Equal(t, string(audit.EventSessionExpired), event["event_type"])
			require.Equal(t, "system", event["actor_user"])
			require.Equal(t, tt.name, event["target_name"])
			require.Equal(t, "test-cluster", event["target_cluster"])
			var details map[string]any
			require.NoError(t, json.Unmarshal([]byte(event["details"].(string)), &details))
			require.Equal(t, tt.wantReason, details["expirationReason"])
			require.Equal(t, "alice@example.com", details["user"])
			require.Equal(t, "admin", details["grantedGroup"])
		})
	}
}

func TestCleanupRoutine_expiresSessionsWithAuditOff(t *testing.T) {
	t.Parallel()

	for _, tt := range expiringSessions() {
		for name, service := range map[string]*audit.Service{
			"no service":     nil,
			"not configured": audit.NewService(nil, nil, zap.NewNop(), "breakglass-system"),
		} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				hub := newExpiringSessionClient(t, tt)
				routine := CleanupRoutine{
					Log:          zap.NewNop().Sugar(),
					Manager:      NewSessionManagerWithClient(hub),
					AuditService: service,
					DisableEmail: true,
				}

				require.NotPanics(t, func() { routine.clean(t.Context()) })
				requireSessionState(t, hub, tt.name, tt.wantState)
			})
		}
	}
}
