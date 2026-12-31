/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	ssa "github.com/telekom/k8s-breakglass/api/v1alpha1/applyconfiguration/ssa"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/utils"
	sharedpatch "github.com/telekom/t-caas-go-library/pkg/patch"
	"go.uber.org/zap"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

const (
	// ClusterConfigFinalizer is the finalizer added to ClusterConfig resources
	// to ensure proper cleanup of associated sessions when the cluster is deleted.
	ClusterConfigFinalizer = "breakglass.t-caas.telekom.com/cluster-cleanup"
)

// ClusterConfigReconciler reconciles ClusterConfig objects.
// It ensures that when a ClusterConfig is deleted, all associated sessions
// (BreakglassSessions and DebugSessions) targeting that cluster are properly
// terminated/expired to avoid orphaned sessions.
type ClusterConfigReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	Log    *zap.SugaredLogger

	// AuditService optionally records the sessions that a cluster deletion ends.
	AuditService *audit.Service

	// OnClusterConfigChanged optionally reports the bare name on every reconcile,
	// including status updates and deletion. It does not run on API-only pods.
	OnClusterConfigChanged func(clusterName string)
}

// notifyClusterConfigChanged invokes the change hook, if one is configured.
func (r *ClusterConfigReconciler) notifyClusterConfigChanged(clusterName string) {
	if r.OnClusterConfigChanged != nil {
		r.OnClusterConfigChanged(clusterName)
	}
}

// +kubebuilder:rbac:groups=breakglass.t-caas.telekom.com,resources=clusterconfigs,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=breakglass.t-caas.telekom.com,resources=clusterconfigs/finalizers,verbs=update
// +kubebuilder:rbac:groups=breakglass.t-caas.telekom.com,resources=breakglasssessions,verbs=get;list;watch;update;patch;delete
// +kubebuilder:rbac:groups=breakglass.t-caas.telekom.com,resources=breakglasssessions/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=breakglass.t-caas.telekom.com,resources=debugsessions,verbs=get;list;watch;update;patch;delete
// +kubebuilder:rbac:groups=breakglass.t-caas.telekom.com,resources=debugsessions/status,verbs=get;update;patch

// Reconcile handles ClusterConfig create/update/delete events.
// On creation: adds a finalizer to enable cleanup on deletion.
// On deletion: terminates all sessions for the cluster before allowing deletion.
func (r *ClusterConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.Log.With("clusterconfig", req.NamespacedName)

	// Fetch the ClusterConfig instance
	clusterConfig := &breakglassv1alpha1.ClusterConfig{}
	if err := r.Get(ctx, req.NamespacedName, clusterConfig); err != nil {
		if apierrors.IsNotFound(err) {
			// Already gone. Still drop the spoke's derived caches so a re-created
			// ClusterConfig of the same name cannot inherit the old verdict.
			r.notifyClusterConfigChanged(req.Name)
			return ctrl.Result{}, nil
		}
		log.Errorw("Failed to get ClusterConfig", "error", err)
		return ctrl.Result{}, err
	}

	clusterName := clusterConfig.Name

	r.notifyClusterConfigChanged(clusterName)

	// Check if the ClusterConfig is being deleted
	if !clusterConfig.DeletionTimestamp.IsZero() {
		// ClusterConfig is being deleted - perform cleanup
		if controllerutil.ContainsFinalizer(clusterConfig, ClusterConfigFinalizer) {
			log.Infow("ClusterConfig is being deleted, cleaning up sessions", "cluster", clusterName)

			var cleanupErrs []error
			// Terminate all BreakglassSessions for this cluster
			if err := r.terminateBreakglassSessionsForCluster(ctx, clusterName, log); err != nil {
				log.Errorw("Failed to terminate BreakglassSessions for cluster", "cluster", clusterName, "error", err)
				cleanupErrs = append(cleanupErrs, err)
			}

			// Terminate all DebugSessions for this cluster
			if err := r.terminateDebugSessionsForCluster(ctx, clusterName, log); err != nil {
				log.Errorw("Failed to terminate DebugSessions for cluster", "cluster", clusterName, "error", err)
				cleanupErrs = append(cleanupErrs, err)
			}

			if err := errors.Join(cleanupErrs...); err != nil {
				// Returning the error keeps deletion blocked and lets controller-runtime
				// retry through its rate limiter.
				return ctrl.Result{}, err
			}

			// Remove the finalizer to allow deletion (retry on conflict)
			if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
				latest := &breakglassv1alpha1.ClusterConfig{}
				if err := r.Get(ctx, req.NamespacedName, latest); err != nil {
					return err
				}
				if !controllerutil.ContainsFinalizer(latest, ClusterConfigFinalizer) {
					return nil
				}
				// Generated SSA omits an empty finalizers list. An optimistic merge
				// patch explicitly removes the finalizer so deletion can complete.
				_, err := sharedpatch.RemoveFinalizer(ctx, r.Client, latest, ClusterConfigFinalizer)
				return err
			}); err != nil {
				log.Errorw("Failed to remove finalizer from ClusterConfig", "cluster", clusterName, "error", err)
				return ctrl.Result{}, err
			}

			log.Infow("ClusterConfig cleanup complete, finalizer removed", "cluster", clusterName)
			metrics.ClusterConfigsDeleted.WithLabelValues(clusterName).Inc()
		}
		return ctrl.Result{}, nil
	}

	// ClusterConfig is not being deleted - ensure finalizer is present
	if !controllerutil.ContainsFinalizer(clusterConfig, ClusterConfigFinalizer) {
		log.Debugw("Adding finalizer to ClusterConfig", "cluster", clusterName)
		if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &breakglassv1alpha1.ClusterConfig{}
			if err := r.Get(ctx, req.NamespacedName, latest); err != nil {
				return err
			}
			if controllerutil.ContainsFinalizer(latest, ClusterConfigFinalizer) {
				return nil
			}
			controllerutil.AddFinalizer(latest, ClusterConfigFinalizer)
			patch := &breakglassv1alpha1.ClusterConfig{
				TypeMeta: metav1.TypeMeta{
					APIVersion: breakglassv1alpha1.GroupVersion.String(),
					Kind:       "ClusterConfig",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name:       latest.Name,
					Namespace:  latest.Namespace,
					Finalizers: latest.Finalizers,
				},
			}
			return utils.ApplyObject(ctx, r.Client, patch)
		}); err != nil {
			log.Errorw("Failed to add finalizer to ClusterConfig", "cluster", clusterName, "error", err)
			return ctrl.Result{}, err
		}
		log.Infow("Finalizer added to ClusterConfig", "cluster", clusterName)
	}

	return ctrl.Result{}, nil
}

// terminateBreakglassSessionsForCluster finds all BreakglassSessions targeting the given cluster
// and terminates them by setting their state to Expired.
func (r *ClusterConfigReconciler) terminateBreakglassSessionsForCluster(ctx context.Context, clusterName string, log *zap.SugaredLogger) error {
	sessionList, err := r.listBreakglassSessionsForCluster(ctx, clusterName)
	if err != nil {
		return fmt.Errorf("failed to list BreakglassSessions for cluster %s: %w", clusterName, err)
	}

	now := metav1.Now()
	terminatedCount := 0
	var terminateErrs []error
	for i := range sessionList {
		session := &sessionList[i]
		// Skip already terminal sessions
		if session.Status.State == breakglassv1alpha1.SessionStateExpired ||
			session.Status.State == breakglassv1alpha1.SessionStateIdleExpired ||
			session.Status.State == breakglassv1alpha1.SessionStateRejected ||
			session.Status.State == breakglassv1alpha1.SessionStateWithdrawn ||
			session.Status.State == breakglassv1alpha1.SessionStateTimeout {
			continue
		}

		log.Infow("Terminating BreakglassSession due to cluster deletion",
			"session", session.Name, "namespace", session.Namespace, "cluster", clusterName,
			"previousState", session.Status.State)

		// Update the session status to Expired
		session.Status.State = breakglassv1alpha1.SessionStateExpired
		session.Status.ExpiresAt = utils.ClampBreakglassSessionExpiry(session.Status.ExpiresAt, now.Time)
		session.Status.ReasonEnded = "clusterDeleted"
		session.SetCondition(metav1.Condition{
			Type:               string(breakglassv1alpha1.SessionConditionTypeExpired),
			Status:             metav1.ConditionTrue,
			LastTransitionTime: metav1.Now(),
			Reason:             "ExpiredByClusterDeletion",
			Message:            "Session expired because its ClusterConfig is being deleted.",
		})
		retainFor := utils.ParseRetainFor(session.Spec, log)
		session.Status.RetainedUntil = metav1.NewTime(now.Time.Add(retainFor))

		result, err := ssa.PatchApplyBreakglassSessionStatus(ctx, r.Client, session)
		if err != nil {
			log.Warnw("Failed to terminate BreakglassSession", "session", session.Name, "error", err)
			terminateErrs = append(terminateErrs, fmt.Errorf("terminate BreakglassSession %s/%s: %w", session.Namespace, session.Name, err))
			continue
		}
		if result == ssa.PatchApplyResultSkipped {
			// Nothing written: another replica stored this status and reports it.
			continue
		}
		terminatedCount++
		metrics.SessionExpired.WithLabelValues(clusterName).Inc()
		r.emitSessionExpired(ctx, session)
	}

	if terminatedCount > 0 {
		log.Infow("Terminated BreakglassSessions for deleted cluster",
			"cluster", clusterName, "count", terminatedCount)
	}

	return errors.Join(terminateErrs...)
}

// emitSessionExpired audits a session after this replica stored its terminal
// status. Call it only for a real write: every replica handles the deletion,
// and an apply that finds the same status already stored succeeds unwritten.
func (r *ClusterConfigReconciler) emitSessionExpired(ctx context.Context, session *breakglassv1alpha1.BreakglassSession) {
	if r.AuditService == nil {
		return
	}
	r.AuditService.Emit(ctx, &audit.Event{
		Type:      audit.EventSessionExpired,
		Severity:  audit.SeverityInfo,
		Timestamp: time.Now().UTC(),
		Actor:     audit.Actor{User: "system"},
		Target: audit.Target{
			UID:       string(session.UID),
			Kind:      "BreakglassSession",
			Name:      session.Name,
			Namespace: session.Namespace,
			Cluster:   session.Spec.Cluster,
		},
		RequestContext: audit.SessionRequestContext(session),
		Details: map[string]interface{}{
			"message":          "Session expired because its ClusterConfig is being deleted",
			"expirationReason": session.Status.ReasonEnded,
			"state":            string(session.Status.State),
			"ticketSystemID":   session.Spec.TicketSystemID,
			"cluster":          session.Spec.Cluster,
			"grantedGroup":     session.Spec.GrantedGroup,
			"user":             session.Spec.User,
		},
	})
}

func (r *ClusterConfigReconciler) listBreakglassSessionsForCluster(ctx context.Context, clusterName string) ([]breakglassv1alpha1.BreakglassSession, error) {
	sessionsByName := make(map[types.NamespacedName]breakglassv1alpha1.BreakglassSession)
	for _, field := range []string{"spec.cluster", "spec.clusterConfigRef"} {
		sessionList := &breakglassv1alpha1.BreakglassSessionList{}
		if err := r.List(ctx, sessionList, client.MatchingFields{field: clusterName}); err != nil {
			return nil, fmt.Errorf("list BreakglassSessions by %s: %w", field, err)
		}
		for _, session := range sessionList.Items {
			sessionsByName[types.NamespacedName{Namespace: session.Namespace, Name: session.Name}] = session
		}
	}

	sessions := make([]breakglassv1alpha1.BreakglassSession, 0, len(sessionsByName))
	for _, session := range sessionsByName {
		sessions = append(sessions, session)
	}
	return sessions, nil
}

// terminateDebugSessionsForCluster finds all DebugSessions targeting the given cluster
// and terminates them. Terminated sessions are reconciled through the DebugSession
// cleanup path, so deployed debug pods and auxiliary resources are removed.
func (r *ClusterConfigReconciler) terminateDebugSessionsForCluster(ctx context.Context, clusterName string, log *zap.SugaredLogger) error {
	// List all DebugSessions for this cluster using the spec.cluster index
	sessionList := &breakglassv1alpha1.DebugSessionList{}
	if err := r.List(ctx, sessionList, client.MatchingFields{"spec.cluster": clusterName}); err != nil {
		return fmt.Errorf("failed to list DebugSessions for cluster %s: %w", clusterName, err)
	}

	terminatedCount := 0
	var terminateErrs []error
	for i := range sessionList.Items {
		session := &sessionList.Items[i]

		// Terminal sessions may still need the DebugSession controller to clean
		// their tracked spoke inventory. Keep the ClusterConfig finalizer until
		// that inventory is empty, regardless of the terminal state.
		if isDebugSessionTerminal(session.Status.State) {
			if debugSessionHasTrackedSpokeResources(session) {
				terminateErrs = append(terminateErrs, debugSessionCleanupPendingError(session))
			}
			continue
		}

		log.Infow("Terminating DebugSession due to cluster deletion",
			"session", session.Name, "namespace", session.Namespace, "cluster", clusterName,
			"previousState", session.Status.State)

		// Every replica handles the deletion. Only the one whose write ended the
		// session counts it; the others find it terminal and write nothing.
		terminated := false
		live, err := sharedpatch.Status(ctx, r.Client, nil, retry.DefaultRetry, client.ObjectKeyFromObject(session),
			func() *breakglassv1alpha1.DebugSession { return &breakglassv1alpha1.DebugSession{} },
			func(live *breakglassv1alpha1.DebugSession) (bool, error) {
				if live.UID != session.UID || live.Spec.Cluster != clusterName {
					return false, fmt.Errorf("DebugSession %s/%s identity changed during cluster cleanup", session.Namespace, session.Name)
				}

				if isDebugSessionTerminal(live.Status.State) {
					terminated = false // set by an attempt that lost a conflict
					return false, nil
				}
				live.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
				if err := r.stampDebugSessionTerminationRetention(ctx, live); err != nil {
					return false, err
				}
				live.Status.Message = fmt.Sprintf("Session terminated: ClusterConfig %q was deleted", clusterName)
				if live.Generation > 0 {
					live.Status.ObservedGeneration = live.Generation
				}
				terminated = true
				return true, nil
			})
		if err == nil && terminated {
			// Count before the residual check: the next pass skips this session.
			terminatedCount++
			metrics.DebugSessionsTerminated.WithLabelValues(clusterName, "cluster_deleted").Inc()
		}
		if err == nil && debugSessionHasTrackedSpokeResources(live) {
			err = debugSessionCleanupPendingError(live)
		}
		if err != nil {
			log.Warnw("Failed to terminate DebugSession", "session", session.Name, "error", err)
			terminateErrs = append(terminateErrs, fmt.Errorf("terminate DebugSession %s/%s: %w", session.Namespace, session.Name, err))
		}
	}

	if terminatedCount > 0 {
		log.Infow("Terminated DebugSessions for deleted cluster",
			"cluster", clusterName, "count", terminatedCount)
	}

	return errors.Join(terminateErrs...)
}

func debugSessionHasTrackedSpokeResources(session *breakglassv1alpha1.DebugSession) bool {
	if utils.DebugSessionHasActionableDeployedResources(session) ||
		debugSessionHasOutstandingAuxiliaryResources(session) ||
		len(session.Status.AllowedPods) > 0 ||
		session.Status.TrafficMirror != nil && !session.Status.TrafficMirror.Released {
		return true
	}
	for _, resource := range session.Status.PodTemplateResourceStatuses {
		if utils.DebugSessionPodTemplateStatusHasCleanupResidual(resource) {
			return true
		}
	}
	if status := session.Status.KubectlDebugStatus; status != nil {
		if len(status.CopiedPods) > 0 {
			return true
		}
		for _, operation := range status.Operations {
			if operation.State == breakglassv1alpha1.KubectlDebugOperationPrepared ||
				operation.State == breakglassv1alpha1.KubectlDebugOperationUnknown {
				return true
			}
		}
	}
	return false
}

func debugSessionHasOutstandingAuxiliaryResources(session *breakglassv1alpha1.DebugSession) bool {
	for _, status := range session.Status.AuxiliaryResourceStatuses {
		if utils.DebugSessionAuxiliaryStatusHasCleanupResidual(session, status) {
			return true
		}
		for _, child := range status.AdditionalResources {
			if utils.DebugSessionAuxiliaryChildHasCleanupResidual(session, status.Name, child) {
				return true
			}
		}
	}
	return false
}

func isDebugSessionTerminal(state breakglassv1alpha1.DebugSessionState) bool {
	return state == breakglassv1alpha1.DebugSessionStateRejected || state == breakglassv1alpha1.DebugSessionStateTerminated ||
		state == breakglassv1alpha1.DebugSessionStateExpired ||
		state == breakglassv1alpha1.DebugSessionStateFailed
}

func debugSessionCleanupPendingError(session *breakglassv1alpha1.DebugSession) error {
	return fmt.Errorf("DebugSession %s/%s in state %q still tracks spoke resources", session.Namespace, session.Name, session.Status.State)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ClusterConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&breakglassv1alpha1.ClusterConfig{}).
		Named("clusterconfig").
		Complete(r)
}

// Pending sessions may not yet have a resolved template. Preserve explicit
// retention without manufacturing an approval snapshot during cluster deletion.
func (r *ClusterConfigReconciler) stampDebugSessionTerminationRetention(ctx context.Context, session *breakglassv1alpha1.DebugSession) error {
	if session.Status.RetainedUntil != nil && !session.Status.RetainedUntil.IsZero() {
		return nil
	}
	if session.Status.ResolvedTemplate != nil {
		breakglassv1alpha1.StampDebugSessionRetention(&session.Status, time.Now().UTC())
		return nil
	}
	var retention time.Duration
	include := func(constraints *breakglassv1alpha1.DebugSessionConstraints) error {
		if constraints == nil || constraints.RetainFor == "" {
			return nil
		}
		duration, err := breakglassv1alpha1.ParseDuration(constraints.RetainFor)
		if err != nil {
			return fmt.Errorf("parse debug session retention: %w", err)
		}
		if duration <= 0 {
			return fmt.Errorf("debug session retention must be positive")
		}
		if duration > retention {
			retention = duration
		}
		return nil
	}
	template := &breakglassv1alpha1.DebugSessionTemplate{}
	if session.Spec.TemplateRef != "" {
		if err := r.Get(ctx, client.ObjectKey{Name: session.Spec.TemplateRef}, template); err != nil {
			return fmt.Errorf("resolve debug session retention template: %w", err)
		}
		if err := include(template.Spec.Constraints); err != nil {
			return err
		}
	}
	binding := &breakglassv1alpha1.DebugSessionClusterBinding{}
	if session.Status.ResolvedBindingSpec != nil {
		if err := json.Unmarshal(session.Status.ResolvedBindingSpec.Raw, &binding.Spec); err != nil {
			return fmt.Errorf("decode debug session retention binding: %w", err)
		}
	} else if session.Spec.BindingRef != nil && !session.Status.ResolvedBindingSnapshotCaptured {
		if err := r.Get(ctx, client.ObjectKey{Name: session.Spec.BindingRef.Name, Namespace: session.Spec.BindingRef.Namespace}, binding); err != nil {
			return fmt.Errorf("resolve debug session retention binding: %w", err)
		}
	} else if !session.Status.ResolvedBindingSnapshotCaptured && session.Spec.TemplateRef != "" {
		discovered, err := utils.FindDebugSessionBinding(ctx, r.Client, template, session.Spec.Cluster)
		if err != nil {
			return fmt.Errorf("resolve debug session retention binding: %w", err)
		}
		if discovered != nil {
			binding = discovered
		}
	}

	if err := include(binding.Spec.Constraints); err != nil {
		return err
	}
	if retention > 0 {
		until := metav1.NewTime(time.Now().UTC().Add(retention))
		session.Status.RetainedUntil = &until
	}
	return nil
}
