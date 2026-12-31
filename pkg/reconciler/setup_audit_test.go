// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package reconciler

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/api"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/config"
)

// setupManager records the controllers that Setup registers, gives them a fake
// hub and never contacts an API server.
type setupManager struct {
	ctrl.Manager
	hub         client.Client
	controllers []controller.Controller
}

func (m *setupManager) Add(r manager.Runnable) error {
	if c, ok := r.(controller.Controller); ok {
		m.controllers = append(m.controllers, c)
	}
	return nil
}
func (m *setupManager) Start(context.Context) error          { return nil }
func (m *setupManager) GetClient() client.Client             { return m.hub }
func (m *setupManager) GetFieldIndexer() client.FieldIndexer { return m }
func (m *setupManager) GetRESTMapper() meta.RESTMapper       { return meta.NewDefaultRESTMapper(nil) }
func (m *setupManager) GetControllerOptions() ctrlconfig.Controller {
	skip := true
	return ctrlconfig.Controller{SkipNameValidation: &skip}
}
func (m *setupManager) IndexField(context.Context, client.Object, string, client.IndexerFunc) error {
	return nil
}

// The ClusterConfig controller that Setup registers writes to the audit service
// that Setup got.
func TestSetupAuditsClusterConfigDeletion(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	require.NoError(t, corev1.AddToScheme(scheme))
	now := metav1.Now()
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "hub"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{Cluster: "deleted-cluster", User: "alice@example.com", GrantedGroup: "admin"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved},
	}
	cluster := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{
		Name: "deleted-cluster", Namespace: "hub", DeletionTimestamp: &now, Finalizers: []string{config.ClusterConfigFinalizer},
	}}
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session, cluster).
		WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{}).
		WithIndex(&breakglassv1alpha1.BreakglassSession{}, "spec.cluster", func(o client.Object) []string {
			return []string{o.(*breakglassv1alpha1.BreakglassSession).Spec.Cluster}
		}).
		WithIndex(&breakglassv1alpha1.BreakglassSession{}, "spec.clusterConfigRef", func(client.Object) []string { return nil }).
		WithIndex(&breakglassv1alpha1.DebugSession{}, "spec.cluster", func(client.Object) []string { return nil }).
		Build()

	core, logs := observer.New(zap.InfoLevel)
	service := audit.NewService(hub, nil, zap.New(core), "hub")
	require.NoError(t, service.Reload(t.Context(), &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "audit"},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks:   []breakglassv1alpha1.AuditSinkConfig{{Name: "log", Type: breakglassv1alpha1.AuditSinkTypeLog}},
		},
	}))

	log := zap.NewNop().Sugar()
	base, err := NewManager(&rest.Config{Host: "https://localhost:6443"}, scheme, "0", false, "", "", "", "0", false, false, "", "", log)
	require.NoError(t, err)
	mgr := &setupManager{Manager: base, hub: hub}
	require.NoError(t, Setup(t.Context(), mgr, nil, &api.Server{}, nil, service, nil, config.Frontend{}, "hub", true,
		DebugSessionOptions{}, nil, true, false, log))

	// A controller does not tell which kind it handles. For the others this
	// object does not exist, so stop at the one that ends the session.
	for _, c := range mgr.controllers {
		_, _ = c.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(cluster)})
		require.NoError(t, hub.Get(t.Context(), client.ObjectKeyFromObject(session), session))
		if session.Status.State == breakglassv1alpha1.SessionStateExpired {
			break
		}
	}
	require.Equal(t, breakglassv1alpha1.SessionStateExpired, session.Status.State, "Setup must register the ClusterConfig controller")
	require.NoError(t, service.Close())
	require.Equal(t, 1, logs.FilterField(zap.String("event_type", string(audit.EventSessionExpired))).Len())
}
