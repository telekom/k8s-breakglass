package debug

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

func (c *DebugSessionController) deployDebugResources(ctx context.Context, ds *breakglassv1alpha1.DebugSession, template *breakglassv1alpha1.DebugSessionTemplate) error {
	log := c.log.With("debugSession", ds.Name, "cluster", ds.Spec.Cluster)

	// Get pod template if referenced
	var podTemplate *breakglassv1alpha1.DebugPodTemplate
	if ds.Status.ResolvedPodTemplate != nil {
		podTemplate = &breakglassv1alpha1.DebugPodTemplate{}
		spec, labels, templateLabels, err := decodeApprovedPodTemplateSnapshot(ds.Status.ResolvedPodTemplate.Raw)
		if err != nil {
			return fmt.Errorf("decode approved pod-template snapshot: %w", err)
		}
		podTemplate.Spec = *spec
		podTemplate.Labels = labels
		if len(template.Labels) == 0 && len(templateLabels) > 0 {
			template.Labels = templateLabels
		}
	} else if template.Spec.PodTemplateRef != nil {
		var err error
		podTemplate, err = c.getPodTemplate(ctx, template.Spec.PodTemplateRef.Name)
		if err != nil {
			return fmt.Errorf("failed to get pod template: %w", err)
		}
	}

	var binding *breakglassv1alpha1.DebugSessionClusterBinding
	if ds.Status.ResolvedBindingSnapshotCaptured {
		// The captured decision is authoritative, including an explicit
		// no-binding result. Never rediscover a live binding after approval.
		if ds.Status.ResolvedBindingSpec == nil {
			binding = nil
		} else {
			binding = &breakglassv1alpha1.DebugSessionClusterBinding{}
			if err := json.Unmarshal(ds.Status.ResolvedBindingSpec.Raw, &binding.Spec); err != nil {
				return fmt.Errorf("decode approved binding snapshot: %w", err)
			}
			if ds.Status.ResolvedBinding != nil {
				binding.Name = ds.Status.ResolvedBinding.Name
				binding.Namespace = ds.Status.ResolvedBinding.Namespace
			}
		}
	} else if ds.Status.ResolvedBindingSpec != nil {
		binding = &breakglassv1alpha1.DebugSessionClusterBinding{}
		if err := json.Unmarshal(ds.Status.ResolvedBindingSpec.Raw, &binding.Spec); err != nil {
			return fmt.Errorf("decode approved binding snapshot: %w", err)
		}
	} else if ds.Spec.BindingRef != nil {
		var err error
		binding, err = c.getBinding(ctx, ds.Spec.BindingRef.Name, ds.Spec.BindingRef.Namespace)
		if err != nil {
			return fmt.Errorf("resolve workload binding: %w", err)
		}
	} else {
		var err error
		binding, err = c.findBindingForSession(ctx, template, ds.Spec.Cluster)
		if err != nil {
			return fmt.Errorf("resolve workload binding: %w", err)
		}
	}

	// Cache resolved binding info in session status for observability
	if binding != nil {
		displayName := breakglassv1alpha1.GetEffectiveDisplayName(binding, template.Spec.DisplayName, template.Name)
		name, namespace := binding.Name, binding.Namespace
		if ds.Status.ResolvedBinding != nil {
			// The approved binding snapshot contains only the spec. Preserve the
			// immutable identity captured while resolving the live binding.
			name = ds.Status.ResolvedBinding.Name
			namespace = ds.Status.ResolvedBinding.Namespace
			displayName = ds.Status.ResolvedBinding.DisplayName
		}
		ds.Status.ResolvedBinding = &breakglassv1alpha1.ResolvedBindingRef{
			Name:        name,
			Namespace:   namespace,
			DisplayName: displayName,
		}
	}

	// Resolve impersonation configuration (binding overrides template)
	impConfig := c.resolveImpersonationConfig(template, binding)

	// Get target cluster client (with or without impersonation)
	var targetClient ctrlclient.Client
	var err error
	namespaceConstraints := effectiveNamespaceConstraints(template, binding)

	// First, resolve the target namespace (needed for per-session SA creation)
	targetNs := ds.Spec.TargetNamespace
	if targetNs == "" {
		targetNs = template.Spec.TargetNamespace
	}
	if targetNs == "" {
		// Check namespaceConstraints for default
		if namespaceConstraints != nil && namespaceConstraints.DefaultNamespace != "" {
			targetNs = namespaceConstraints.DefaultNamespace
		}
	}
	if targetNs == "" {
		targetNs = "breakglass-debug"
	}

	// Create base client for spoke cluster (no impersonation yet)
	baseRestCfg, configuredCluster, restErr := c.ccProvider.GetRESTConfigForPrivilegedOperation(ctx, ds.Spec.Cluster)
	if restErr != nil {
		return fmt.Errorf("failed to get REST config for cluster %s: %w", ds.Spec.Cluster, restErr)
	}
	defer c.ccProvider.ReleasePrivilegedOperationClusterConfig(configuredCluster)
	var baseClient ctrlclient.Client
	var baseErr error
	if c.targetClientFactory != nil {
		baseClient, baseErr = c.targetClientFactory(baseRestCfg)
	} else {
		baseClient, baseErr = ctrlclient.New(baseRestCfg, ctrlclient.Options{})
	}
	if baseErr != nil {
		return fmt.Errorf("failed to create base client for cluster %s: %w", ds.Spec.Cluster, baseErr)
	}
	fence := func() error {
		if c.beforeDebugTargetWrite != nil {
			c.beforeDebugTargetWrite("")
		}
		if err := c.ccProvider.ValidatePrivilegedOperationClusterConfig(ctx, configuredCluster); err != nil {
			return fmt.Errorf("privileged target configuration changed during deployment: %w", err)
		}
		liveSession := &breakglassv1alpha1.DebugSession{}
		reader := c.reader
		if reader == nil {
			reader = c.client
		}
		if err := reader.Get(ctx, ctrlclient.ObjectKeyFromObject(ds), liveSession); err != nil {
			return fmt.Errorf("read live debug session before deployment mutation: %w", err)
		}
		now := time.Now().UTC()
		if liveSession.UID != ds.UID || !liveSession.DeletionTimestamp.IsZero() ||
			liveSession.Status.ExpiresAt == nil || !now.Before(liveSession.Status.ExpiresAt.Time) ||
			(liveSession.Status.State == breakglassv1alpha1.DebugSessionStateActive && isDebugSessionExpired(liveSession, now)) {
			return fmt.Errorf("debug session is no longer active before deployment mutation")
		}
		activationInProgress := liveSession.Status.State == "" ||
			liveSession.Status.State == breakglassv1alpha1.DebugSessionStatePending ||
			liveSession.Status.State == breakglassv1alpha1.DebugSessionStatePendingApproval
		if liveSession.Status.State != breakglassv1alpha1.DebugSessionStateActive && !activationInProgress {
			return fmt.Errorf("debug session is no longer active before deployment mutation")
		}
		if activationInProgress &&
			liveSession.Status.Approval != nil &&
			liveSession.Status.Approval.Required &&
			liveSession.Status.Approval.ApprovedAt == nil {
			return fmt.Errorf("debug session is not approved for deployment")
		}
		return nil
	}
	// Handle impersonation configuration
	if impConfig != nil && impConfig.ServiceAccountRef != nil {
		// Use existing ServiceAccount - validate it exists
		if err := c.validateSpokeServiceAccount(ctx, baseClient, impConfig.ServiceAccountRef); err != nil {
			return fmt.Errorf("impersonation validation failed: %w", err)
		}

		// Create impersonated client
		targetClient, err = c.createImpersonatedClient(ctx, baseRestCfg, ds.Spec.Cluster, configuredCluster, impConfig)
		if err != nil {
			return fmt.Errorf("failed to create impersonated client: %w", err)
		}

		log.Infow("Using impersonation for deployment",
			"serviceAccount", fmt.Sprintf("%s/%s",
				impConfig.ServiceAccountRef.Namespace,
				impConfig.ServiceAccountRef.Name))
	} else {
		// No impersonation - use controller's own credentials
		targetClient = baseClient
	}

	// Fail before the first target write when a required auxiliary kind is
	// not served, instead of applying part of the session (#1663).
	if c.auxiliaryMgr != nil {
		if err := c.auxiliaryMgr.PreflightAuxiliaryKinds(ctx, ds, &template.Spec, binding, targetClient, targetNs); err != nil {
			return err
		}
	}

	// Ensure target namespace exists
	ready, err := c.ensureTargetNamespace(ctx, targetClient, targetNs, template.Spec.FailMode, namespaceConstraints, fence)
	if err != nil {
		return err
	}
	if !ready {
		return nil
	}

	if template.Spec.Mode == breakglassv1alpha1.DebugSessionModeKubectlDebug {
		return c.deployKubectlDebugAuxiliaryResources(ctx, ds, template, binding, targetClient, targetNs, fence)
	}

	// Deploy ResourceQuota if configured
	if template.Spec.ResourceQuota != nil {
		rq, rqErr := c.buildResourceQuota(ds, template, binding, targetNs)
		if rqErr != nil {
			return fmt.Errorf("failed to build resource quota: %w", rqErr)
		}
		if rq != nil {
			operationID, err := stampCreateOperation(rq, ds)
			if err != nil {
				return fmt.Errorf("failed to stamp resource quota create operation: %w", err)
			}
			if err := fence(); err != nil {
				return err
			}
			gvk := rq.GetObjectKind().GroupVersionKind()
			priorIntents := len(ds.Status.DeployedResources)
			resourceIndex := upsertDeployedResourceIntent(ds, breakglassv1alpha1.DeployedResourceRef{
				APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind, Name: rq.Name, Namespace: rq.Namespace, Source: "debug-resourcequota", CreateOperationID: operationID,
			})
			freshIntent := resourceIndex == priorIntents
			if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
				return fmt.Errorf("failed to persist resource quota intent: %w", err)
			}
			if err := fence(); err != nil {
				return err
			}
			if err := createOrRecoverTargetObject(ctx, targetClient, rq, ds); err != nil {
				return fmt.Errorf("failed to apply resource quota: %w", c.retireRejectedDeployedResourceIntent(ctx, ds, resourceIndex, freshIntent, err))
			}
			rqUID, err := captureResourceUID(ctx, targetClient, rq)
			if err != nil {
				return fmt.Errorf("failed to read resource quota after apply: %w", err)
			}
			log.Infow("ResourceQuota applied", "name", rq.Name)
			ds.Status.DeployedResources[resourceIndex].UID = rqUID
			if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
				return fmt.Errorf("failed to persist resource quota outcome: %w", err)
			}
		}
	}

	// Deploy PodDisruptionBudget if configured
	if template.Spec.PodDisruptionBudget != nil && template.Spec.PodDisruptionBudget.Enabled {
		pdb, pdbErr := c.buildPodDisruptionBudget(ds, template, binding, targetNs)
		if pdbErr != nil {
			return fmt.Errorf("failed to build pod disruption budget: %w", pdbErr)
		}
		if pdb != nil {
			operationID, err := stampCreateOperation(pdb, ds)
			if err != nil {
				return fmt.Errorf("failed to stamp pod disruption budget create operation: %w", err)
			}
			if err := fence(); err != nil {
				return err
			}
			gvk := pdb.GetObjectKind().GroupVersionKind()
			priorIntents := len(ds.Status.DeployedResources)
			resourceIndex := upsertDeployedResourceIntent(ds, breakglassv1alpha1.DeployedResourceRef{
				APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind, Name: pdb.Name, Namespace: pdb.Namespace, Source: "debug-pdb", CreateOperationID: operationID,
			})
			freshIntent := resourceIndex == priorIntents
			if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
				return fmt.Errorf("failed to persist PDB intent: %w", err)
			}
			if err := fence(); err != nil {
				return err
			}
			if err := createOrRecoverTargetObject(ctx, targetClient, pdb, ds); err != nil {
				return fmt.Errorf("failed to apply pod disruption budget: %w", c.retireRejectedDeployedResourceIntent(ctx, ds, resourceIndex, freshIntent, err))
			}
			pdbUID, err := captureResourceUID(ctx, targetClient, pdb)
			if err != nil {
				return fmt.Errorf("failed to read pod disruption budget after apply: %w", err)
			}
			log.Infow("PodDisruptionBudget applied", "name", pdb.Name)
			ds.Status.DeployedResources[resourceIndex].UID = pdbUID
			if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
				return fmt.Errorf("failed to persist PDB outcome: %w", err)
			}
		}
	}

	// Build and deploy workload
	workload, podTemplateResources, err := c.buildWorkload(ds, template, binding, podTemplate, targetNs)
	if err != nil {
		return fmt.Errorf("failed to build workload: %w", err)
	}

	// Deploy additional resources from multi-document pod templates BEFORE the workload
	// (e.g., PVCs, ConfigMaps, Secrets that the pod needs)
	if len(podTemplateResources) > 0 {
		log.Infow("Deploying pod template resources",
			"count", len(podTemplateResources),
			"debugSession", ds.Name)
		for _, res := range podTemplateResources {
			if err := c.deployPodTemplateResource(ctx, targetClient, ds, res, targetNs, fence); err != nil {
				return fmt.Errorf("failed to deploy pod template resource %s/%s: %w", res.GetKind(), res.GetName(), err)
			}
		}
	}

	auxiliaryResourcesConfigured := c.auxiliaryMgr != nil && len(template.Spec.AuxiliaryResources) > 0
	startAuxiliaryStatusTracking(ds, auxiliaryResourcesConfigured)
	if auxiliaryResourcesConfigured {
		if err := fence(); err != nil {
			return err
		}
		beforeStatuses, auxErr := c.auxiliaryMgr.DeployAuxiliaryResourcesForPhaseWithFenceAndPersist(ctx, ds, &template.Spec, binding, targetClient, targetNs, true, fence, func(status breakglassv1alpha1.AuxiliaryResourceStatus) error {
			return c.persistAuxiliaryStatus(ctx, ds, status)
		})
		ds.Status.AuxiliaryResourceStatuses = mergeAuxiliaryStatuses(ds.Status.AuxiliaryResourceStatuses, beforeStatuses)
		if auxErr != nil {
			return fmt.Errorf("failed to deploy auxiliary resources before workload: %w", auxErr)
		}
	}

	// Capture GVK before Apply call as Kubernetes client may clear TypeMeta
	gvk := workload.GetObjectKind().GroupVersionKind()

	if err := fence(); err != nil {
		return err
	}
	operationID, err := stampCreateOperation(workload, ds)
	if err != nil {
		return fmt.Errorf("failed to stamp workload create operation: %w", err)
	}
	priorIntents := len(ds.Status.DeployedResources)
	resourceIndex := upsertDeployedResourceIntent(ds, breakglassv1alpha1.DeployedResourceRef{
		APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind, Name: workload.GetName(), Namespace: targetNs, Source: "debug-pod", CreateOperationID: operationID,
	})
	freshIntent := resourceIndex == priorIntents
	if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
		return fmt.Errorf("failed to persist workload intent: %w", err)
	}
	if err := fence(); err != nil {
		return err
	}
	if err := createOrRecoverTargetObject(ctx, targetClient, workload, ds); err != nil {
		err = c.retireRejectedDeployedResourceIntent(ctx, ds, resourceIndex, freshIntent, err)
		if _, open := policyExceptionAdmissionDeadline(ds.Status.AuxiliaryResourceStatuses); open && isAdmissionWebhookDenial(err) {
			return fmt.Errorf("%w: %w", errPolicyExceptionNotAdmitted, err)
		}
		return fmt.Errorf("failed to apply workload: %w", err)
	}

	workloadUID, err := captureResourceUID(ctx, targetClient, workload)
	if err != nil {
		return fmt.Errorf("failed to read workload after apply: %w", err)
	}
	log.Infow("Debug workload applied", "name", workload.GetName())

	// Record deployed resource using captured GVK
	ds.Status.DeployedResources[resourceIndex].UID = workloadUID
	if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
		return fmt.Errorf("failed to persist workload outcome: %w", err)
	}

	log.Infow("Deployed debug workload",
		"name", workload.GetName(),
		"namespace", targetNs,
		"kind", gvk.Kind)

	if auxiliaryResourcesConfigured {
		if err := fence(); err != nil {
			return err
		}
		afterStatuses, auxErr := c.auxiliaryMgr.DeployAuxiliaryResourcesForPhaseWithFenceAndPersist(ctx, ds, &template.Spec, binding, targetClient, targetNs, false, fence, func(status breakglassv1alpha1.AuxiliaryResourceStatus) error {
			return c.persistAuxiliaryStatus(ctx, ds, status)
		})
		ds.Status.AuxiliaryResourceStatuses = mergeAuxiliaryStatuses(ds.Status.AuxiliaryResourceStatuses, afterStatuses)
		if auxErr != nil {
			return fmt.Errorf("failed to deploy auxiliary resources after workload: %w", auxErr)
		}
	}

	return nil
}

// deployKubectlDebugAuxiliaryResources deploys both auxiliary phases for a
// kubectl-debug session. There is no controller workload; debug pods are
// created later through the API and are covered by the createBefore phase.
func (c *DebugSessionController) deployKubectlDebugAuxiliaryResources(ctx context.Context, ds *breakglassv1alpha1.DebugSession, template *breakglassv1alpha1.DebugSessionTemplate, binding *breakglassv1alpha1.DebugSessionClusterBinding, targetClient ctrlclient.Client, targetNs string, fence func() error) error {
	if c.auxiliaryMgr == nil || len(template.Spec.AuxiliaryResources) == 0 {
		return nil
	}
	startAuxiliaryStatusTracking(ds, true)
	for _, createBefore := range []bool{true, false} {
		if err := fence(); err != nil {
			return err
		}
		statuses, err := c.auxiliaryMgr.DeployAuxiliaryResourcesForPhaseWithFenceAndPersist(ctx, ds, &template.Spec, binding, targetClient, targetNs, createBefore, fence, func(status breakglassv1alpha1.AuxiliaryResourceStatus) error {
			return c.persistAuxiliaryStatus(ctx, ds, status)
		})
		ds.Status.AuxiliaryResourceStatuses = mergeAuxiliaryStatuses(ds.Status.AuxiliaryResourceStatuses, statuses)
		if err != nil {
			return fmt.Errorf("failed to deploy auxiliary resources for kubectl-debug session: %w", err)
		}
	}
	return nil
}

func (c *DebugSessionController) persistAuxiliaryStatus(ctx context.Context, ds *breakglassv1alpha1.DebugSession, status breakglassv1alpha1.AuxiliaryResourceStatus) error {
	ds.Status.AuxiliaryResourceStatuses = mergeAuxiliaryStatuses(ds.Status.AuxiliaryResourceStatuses, []breakglassv1alpha1.AuxiliaryResourceStatus{status})
	return applyDebugSessionDeploymentStatus(ctx, c.client, ds)
}

func upsertDeployedResourceIntent(ds *breakglassv1alpha1.DebugSession, desired breakglassv1alpha1.DeployedResourceRef) int {
	for i := range ds.Status.DeployedResources {
		current := &ds.Status.DeployedResources[i]
		if current.APIVersion == desired.APIVersion && current.Kind == desired.Kind &&
			current.Name == desired.Name && current.Namespace == desired.Namespace && current.Source == desired.Source {
			current.CreateOperationID = desired.CreateOperationID
			return i
		}
	}
	ds.Status.DeployedResources = append(ds.Status.DeployedResources, desired)
	return len(ds.Status.DeployedResources) - 1
}

// retireRejectedDeployedResourceIntent drops a fresh create intent whose
// Create the API definitively rejected (for example an admission denial), so
// cleanup does not report a never-created resource as residual. Intents left
// by an earlier attempt stay unresolved: an ambiguous create may have committed.
func (c *DebugSessionController) retireRejectedDeployedResourceIntent(ctx context.Context, ds *breakglassv1alpha1.DebugSession, index int, fresh bool, createErr error) error {
	if !fresh || !isTrackedCreateRejected(createErr) {
		return createErr
	}
	ds.Status.DeployedResources = slices.Delete(ds.Status.DeployedResources, index, index+1)
	return c.persistRejectedCreateOutcome(ctx, ds, createErr)
}

func (c *DebugSessionController) persistRejectedCreateOutcome(ctx context.Context, ds *breakglassv1alpha1.DebugSession, createErr error) error {
	if c.client == nil {
		return createErr
	}
	if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
		return errors.Join(createErr, fmt.Errorf("persist rejected create outcome: %w", err))
	}
	return createErr
}

type debugSessionStatusConflict struct{ err error }

func (e *debugSessionStatusConflict) Error() string { return e.err.Error() }

func (e *debugSessionStatusConflict) Unwrap() error { return e.err }

func isDebugSessionStatusConflict(err error) bool {
	var statusConflict *debugSessionStatusConflict
	return errors.As(err, &statusConflict)
}

func isDebugSessionDeploymentConflict(err error) bool {
	var applyConflict *auxiliaryApplyConflict
	return isDebugSessionStatusConflict(err) || errors.As(err, &applyConflict)
}

func applyDebugSessionDeploymentStatus(ctx context.Context, c ctrlclient.Client, ds *breakglassv1alpha1.DebugSession) error {
	err := breakglass.ApplyDebugSessionStatus(ctx, c, ds)
	if apierrors.IsConflict(err) {
		return &debugSessionStatusConflict{err: err}
	}
	return err
}

// createOrRecoverTargetObject never adopts a resource owned by another session.
// A same-session object is recovered only when its immutable session marker
// matches, allowing retries after a lost response without changing its spec.
// policyExceptionAdmissionWindow bounds how long a create denied by an
// admission webhook is retried after the session created a Kyverno
// PolicyException. Kyverno admits through an informer cache, so a just-created
// exception is not applied to admission requests for a few seconds. The window
// is measured from the exception's first createdAt. Workload creates requeue
// the session; kubectl-debug pod creation retries inline.
var (
	policyExceptionAdmissionWindow   = 30 * time.Second
	policyExceptionAdmissionInterval = time.Second
)

// errPolicyExceptionNotAdmitted marks a workload create denied by admission
// while a session-created PolicyException may still be propagating.
var errPolicyExceptionNotAdmitted = errors.New("waiting for PolicyException admission")

func createdKyvernoPolicyException(statuses []breakglassv1alpha1.AuxiliaryResourceStatus) bool {
	isException := func(apiVersion, kind string) bool {
		group, _, _ := strings.Cut(apiVersion, "/")
		return kind == "PolicyException" && (group == "kyverno.io" || group == "policies.kyverno.io")
	}
	for _, status := range statuses {
		if status.Created && isException(status.APIVersion, status.Kind) {
			return true
		}
		for _, additional := range status.AdditionalResources {
			if isException(additional.APIVersion, additional.Kind) {
				return true
			}
		}
	}
	return false
}

// isAdmissionWebhookDenial reports a definitive validating-webhook denial; such
// a create committed nothing and is safe to repeat with the same operation ID.
func isAdmissionWebhookDenial(err error) bool {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return false
	}
	message := status.Status().Message
	return strings.Contains(message, "admission webhook") && strings.Contains(message, "denied the request")
}

// policyExceptionAdmissionDeadline returns the end of the admission window of
// the newest Kyverno PolicyException created by the session, if it is still open.
func policyExceptionAdmissionDeadline(statuses []breakglassv1alpha1.AuxiliaryResourceStatus) (time.Time, bool) {
	var newest time.Time
	for _, status := range statuses {
		if status.Deleted || status.CreatedAt == nil || !createdKyvernoPolicyException([]breakglassv1alpha1.AuxiliaryResourceStatus{status}) {
			continue
		}
		createdAt, err := time.Parse(time.RFC3339, *status.CreatedAt)
		if err == nil && createdAt.After(newest) {
			newest = createdAt
		}
	}
	if newest.IsZero() {
		return time.Time{}, false
	}
	deadline := newest.Add(policyExceptionAdmissionWindow)
	return deadline, time.Now().Before(deadline)
}

// createUntilAdmitted retries webhook denials until a PolicyException created
// before the object reaches the admission cache or the deadline passes. Any
// other error, a fence failure or context cancellation stops immediately; the
// last denial is returned unchanged.
func createUntilAdmitted(ctx context.Context, deadline time.Time, create func() error, fence func() error) error {
	for {
		err := create()
		if err == nil || !isAdmissionWebhookDenial(err) || !time.Now().Add(policyExceptionAdmissionInterval).Before(deadline) {
			return err
		}
		timer := time.NewTimer(policyExceptionAdmissionInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		if fenceErr := fence(); fenceErr != nil {
			return errors.Join(err, fenceErr)
		}
	}
}

func createOrRecoverTargetObject(ctx context.Context, targetClient ctrlclient.Client, obj ctrlclient.Object, session *breakglassv1alpha1.DebugSession) error {
	if err := targetClient.Create(ctx, obj); err == nil {
		return nil
	} else {
		return recoverTrackedCreateResult(ctx, targetClient, obj, session, err)
	}
}

func effectiveNamespaceConstraints(template *breakglassv1alpha1.DebugSessionTemplate, binding *breakglassv1alpha1.DebugSessionClusterBinding) *breakglassv1alpha1.NamespaceConstraints {
	if binding != nil && binding.Spec.NamespaceConstraints != nil {
		return binding.Spec.NamespaceConstraints
	}
	return template.Spec.NamespaceConstraints
}

func (c *DebugSessionController) ensureTargetNamespace(ctx context.Context, targetClient ctrlclient.Client, targetNs, failMode string, constraints *breakglassv1alpha1.NamespaceConstraints, fences ...func() error) (bool, error) {
	ns := &corev1.Namespace{}
	if err := targetClient.Get(ctx, ctrlclient.ObjectKey{Name: targetNs}, ns); err == nil {
		return true, nil
	} else if !apierrors.IsNotFound(err) {
		return false, fmt.Errorf("failed to check namespace: %w", err)
	}

	if constraints != nil && constraints.CreateIfNotExists {
		if len(fences) > 0 && fences[0] != nil {
			if err := fences[0](); err != nil {
				return false, err
			}
		}
		ns = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   targetNs,
			Labels: constraints.NamespaceLabels,
		}}
		if err := targetClient.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
			return false, fmt.Errorf("failed to create target namespace %s: %w", targetNs, err)
		}
		return true, nil
	}
	if failMode == "open" {
		c.log.Warnw("Target namespace does not exist, fail-open mode", "namespace", targetNs)
		return false, nil
	}
	return false, fmt.Errorf("target namespace %s does not exist", targetNs)
}

func startAuxiliaryStatusTracking(ds *breakglassv1alpha1.DebugSession, auxiliaryResourcesConfigured bool) []breakglassv1alpha1.AuxiliaryResourceStatus {
	if !auxiliaryResourcesConfigured {
		return nil
	}
	if ds.Status.AuxiliaryResourceStatuses == nil {
		ds.Status.AuxiliaryResourceStatuses = []breakglassv1alpha1.AuxiliaryResourceStatus{}
	}
	return ds.Status.AuxiliaryResourceStatuses
}

// mergeAuxiliaryStatuses replaces only the resource being replayed. Preserve
// other resource intents and child-document evidence across partial retries.
func mergeAuxiliaryStatuses(current, updates []breakglassv1alpha1.AuxiliaryResourceStatus) []breakglassv1alpha1.AuxiliaryResourceStatus {
	merged := append([]breakglassv1alpha1.AuxiliaryResourceStatus(nil), current...)
	for _, update := range updates {
		index := -1
		for i := range merged {
			if merged[i].Name == update.Name {
				index = i
				break
			}
		}
		if index < 0 {
			merged = append(merged, update)
			continue
		}
		previous := merged[index]
		if update.ResourceName == "" {
			previous.Error = update.Error
			merged[index] = previous
			continue
		}
		if update.UID == "" {
			update.UID = previous.UID
		}
		// Keep the first creation time across redeploys of the same resource.
		if previous.CreatedAt != nil && !previous.Deleted && previous.ResourceName == update.ResourceName {
			update.CreatedAt = previous.CreatedAt
		}
		children := append([]breakglassv1alpha1.AdditionalResourceRef(nil), previous.AdditionalResources...)
		for _, next := range update.AdditionalResources {
			matched := false
			for i := range children {
				if additionalResourceKey(children[i]) == additionalResourceKey(next) || (next.CreateOperationID != "" && children[i].CreateOperationID == next.CreateOperationID) {
					if next.UID == "" {
						next.UID = children[i].UID
					}
					children[i] = next
					matched = true
					break
				}
			}
			if !matched {
				children = append(children, next)
			}
		}
		update.AdditionalResources = children
		merged[index] = update
	}
	return merged
}

// buildWorkload creates the DaemonSet or Deployment for debug pods.
// It also returns any additional resources from multi-document pod templates
// that should be deployed alongside the workload.
// Supports four templateString formats:
//   - Bare PodSpec: wrapped into the workloadType (DaemonSet/Deployment/Job)
//   - Full Pod manifest (kind: Pod): PodSpec extracted, wrapped into workloadType
//   - Full workload manifest (kind: Deployment/DaemonSet): used directly with breakglass labels merged
//   - Full Job manifest (kind: Job): PodSpec extracted, wrapped into a Job
func (c *DebugSessionController) buildWorkload(ds *breakglassv1alpha1.DebugSession, template *breakglassv1alpha1.DebugSessionTemplate, binding *breakglassv1alpha1.DebugSessionClusterBinding, podTemplate *breakglassv1alpha1.DebugPodTemplate, targetNs string) (ctrlclient.Object, []*unstructured.Unstructured, error) {
	// ds.Name already starts with "debug-" (generated as "debug-{user}-{cluster}-{ts}"),
	// so we use it directly to avoid a redundant "debug-debug-" prefix.
	workloadName := ds.Name
	renderResult, err := c.buildPodSpec(ds, template, podTemplate)
	if err != nil {
		return nil, nil, err
	}
	var bindingSpec *breakglassv1alpha1.DebugSessionClusterBindingSpec
	if binding != nil {
		bindingSpec = &binding.Spec
	}
	motd := breakglassv1alpha1.EffectiveDebugSessionMOTD(&template.Spec, bindingSpec)
	injectMOTD(&renderResult.PodSpec, motd)
	restrictedCatalogue, _, err := restrictedCatalogueProfile(template, podTemplate)
	if err != nil {
		return nil, nil, err
	}
	// Restricted catalogue profiles allow only emptyDir, configMap and
	// downwardAPI volumes and give no shell, so they never get a toolbox.
	if restrictedCatalogue && template.Spec.Toolbox != nil {
		return nil, nil, fmt.Errorf("restricted catalogue profiles cannot mount a toolbox")
	}
	injectToolbox(&renderResult.PodSpec, template.Spec.Toolbox)

	labels := map[string]string{
		DebugSessionLabelKey:           ds.Name,
		DebugTemplateLabelKey:          ds.Spec.TemplateRef,
		DebugClusterLabelKey:           ds.Spec.Cluster,
		"app.kubernetes.io/managed-by": "breakglass",
	}

	labels = mergeStringMaps(labels, template.Spec.Labels, bindingLabels(binding), podTemplateLabels(podTemplate))
	for k, v := range ds.Labels {
		if isControllerOwnedDebugSessionLabel(k) {
			continue
		}
		labels[k] = v
	}

	// Merge pod-level labels from the template manifest (e.g., kind: Pod metadata.labels).
	// Re-assert controller-owned debug labels afterwards so they cannot be overridden
	// by template manifests.
	labels = mergeStringMaps(labels, renderResult.PodLabels)
	labels[DebugSessionLabelKey] = ds.Name
	labels[DebugTemplateLabelKey] = ds.Spec.TemplateRef
	labels[DebugClusterLabelKey] = ds.Spec.Cluster
	labels["app.kubernetes.io/managed-by"] = "breakglass"

	annotations := mergeStringMaps(nil, template.Spec.Annotations, bindingAnnotations(binding), podTemplateAnnotations(podTemplate))
	if len(ds.Annotations) > 0 {
		if annotations == nil {
			annotations = make(map[string]string)
		}
		for k, v := range ds.Annotations {
			annotations[k] = v
		}
	}

	// Merge pod-level annotations from the template manifest
	annotations = mergeStringMaps(annotations, renderResult.PodAnnotations)
	// The session UID is controller-owned resource identity.  Reassert it after
	// merging every user-controlled annotation source, including rendered
	// workload metadata.
	if annotations == nil {
		annotations = make(map[string]string)
	}
	annotations[sourceSessionUIDAnnotation] = string(ds.UID)
	if motd != nil {
		annotations[motdProfileAnnotation] = motdProfileScript
	}
	if restrictedCatalogue {
		if err := validateRestrictedCatalogueAnnotations(annotations); err != nil {
			return nil, nil, err
		}
	}

	workloadType := template.Spec.WorkloadType
	if workloadType == "" {
		workloadType = breakglassv1alpha1.DebugWorkloadDaemonSet
	}

	podSpec := renderResult.PodSpec

	// If the template produced a full workload manifest, validate and use it directly
	if renderResult.Workload != nil {
		workload, resources, err := c.useTemplateWorkload(renderResult, workloadType, workloadName, targetNs, ds, template, binding, labels, annotations)
		if err != nil {
			return nil, nil, err
		}
		if restrictedCatalogue {
			if err := validateRestrictedWorkloadAnnotations(workload); err != nil {
				return nil, nil, err
			}
		}
		return workload, resources, nil
	}

	// Enforce RestartPolicy: Always for DaemonSets and Deployments. Jobs retain
	// Never so bounded diagnostics are not restarted after completion.
	// These workload types require Always restart policy
	if workloadType == breakglassv1alpha1.DebugWorkloadDaemonSet || workloadType == breakglassv1alpha1.DebugWorkloadDeployment {
		if podSpec.RestartPolicy != corev1.RestartPolicyAlways {
			c.log.Debugw("Overriding RestartPolicy to Always for workload type",
				"workloadType", workloadType,
				"originalPolicy", podSpec.RestartPolicy,
				"debugSession", ds.Name,
			)
			podSpec.RestartPolicy = corev1.RestartPolicyAlways
		}
	}

	switch workloadType {
	case breakglassv1alpha1.DebugWorkloadDaemonSet:
		workload := &appsv1.DaemonSet{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "apps/v1",
				Kind:       "DaemonSet",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:        workloadName,
				Namespace:   targetNs,
				Labels:      labels,
				Annotations: annotations,
			},
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: debugSessionSelectorLabels(ds),
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels:      mergeStringMaps(labels, debugSessionSelectorLabels(ds)),
						Annotations: annotations,
					},
					Spec: podSpec,
				},
			},
		}
		if restrictedCatalogue {
			if err := validateRestrictedWorkloadAnnotations(workload); err != nil {
				return nil, nil, err
			}
		}
		return workload, renderResult.AdditionalResources, nil

	case breakglassv1alpha1.DebugWorkloadDeployment:
		replicas := int32(1)
		if template.Spec.Replicas != nil {
			replicas = *template.Spec.Replicas
		}
		if template.Spec.ResourceQuota != nil && template.Spec.ResourceQuota.MaxPods != nil && replicas > *template.Spec.ResourceQuota.MaxPods {
			return nil, nil, fmt.Errorf("replicas (%d) exceed resourceQuota.maxPods (%d)", replicas, *template.Spec.ResourceQuota.MaxPods)
		}
		workload := &appsv1.Deployment{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
			},
			ObjectMeta: metav1.ObjectMeta{
				Name:        workloadName,
				Namespace:   targetNs,
				Labels:      labels,
				Annotations: annotations,
			},
			Spec: appsv1.DeploymentSpec{
				Replicas: &replicas,
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{
						DebugSessionLabelKey: ds.Name,
					},
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels:      labels,
						Annotations: annotations,
					},
					Spec: podSpec,
				},
			},
		}
		if restrictedCatalogue {
			if err := validateRestrictedWorkloadAnnotations(workload); err != nil {
				return nil, nil, err
			}
		}
		return workload, renderResult.AdditionalResources, nil

	case breakglassv1alpha1.DebugWorkloadJob:
		if podSpec.RestartPolicy != corev1.RestartPolicyNever && podSpec.RestartPolicy != corev1.RestartPolicyOnFailure {
			podSpec.RestartPolicy = corev1.RestartPolicyNever
		}
		manualSelector := true
		one := int32(1)
		backoffLimit := int32(0)
		activeDeadlineSeconds := max(int64(c.parseDuration(ds.Spec.RequestedDuration, effectiveDebugSessionConstraints(template, binding)).Seconds()), 1)
		selectorLabels := debugSessionSelectorLabels(ds)
		jobLabels := mergeStringMaps(labels, map[string]string{
			DebugSessionUIDLabelKey: debugSessionIdentity(ds),
		})
		workload := &batchv1.Job{
			TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
			ObjectMeta: metav1.ObjectMeta{
				Name: workloadName, Namespace: targetNs, Labels: jobLabels, Annotations: annotations,
			},
			Spec: batchv1.JobSpec{
				ManualSelector:        &manualSelector,
				Selector:              &metav1.LabelSelector{MatchLabels: selectorLabels},
				Parallelism:           &one,
				Completions:           &one,
				BackoffLimit:          &backoffLimit,
				ActiveDeadlineSeconds: &activeDeadlineSeconds,
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: mergeStringMaps(jobLabels, selectorLabels), Annotations: annotations},
					Spec:       podSpec,
				},
			},
		}
		if restrictedCatalogue {
			if err := validateRestrictedWorkloadAnnotations(workload); err != nil {
				return nil, nil, err
			}
		}
		return workload, renderResult.AdditionalResources, nil

	default:
		return nil, nil, fmt.Errorf("unsupported workload type: %s", workloadType)
	}
}

// useTemplateWorkload processes a full workload manifest from a templateString.
// It validates the kind matches the configured workloadType, overrides name/namespace/labels,
// and enforces breakglass policies (RestartPolicy, selectors, replicas).
func (c *DebugSessionController) useTemplateWorkload(
	renderResult *PodTemplateRenderResult,
	workloadType breakglassv1alpha1.DebugWorkloadType,
	workloadName, targetNs string,
	ds *breakglassv1alpha1.DebugSession,
	template *breakglassv1alpha1.DebugSessionTemplate,
	binding *breakglassv1alpha1.DebugSessionClusterBinding,
	labels, annotations map[string]string,
) (ctrlclient.Object, []*unstructured.Unstructured, error) {
	workload := renderResult.Workload
	gvk := workload.GetObjectKind().GroupVersionKind()

	// Validate workload kind matches the configured workloadType
	if breakglassv1alpha1.DebugWorkloadType(gvk.Kind) != workloadType {
		return nil, nil, fmt.Errorf(
			"templateString produces a %s but workloadType is %s: these must match",
			gvk.Kind, workloadType,
		)
	}

	selectorLabels := debugSessionSelectorLabels(ds)

	switch w := workload.(type) {
	case *appsv1.Deployment:
		// Override name, namespace, labels, annotations, selector
		w.Name = workloadName
		w.Namespace = targetNs
		w.Labels = labels
		w.Annotations = annotations
		w.Spec.Selector = &metav1.LabelSelector{MatchLabels: selectorLabels}
		w.Spec.Template.Labels = mergeStringMaps(w.Spec.Template.Labels, labels, selectorLabels)
		w.Spec.Template.Annotations = mergeStringMaps(w.Spec.Template.Annotations, annotations)
		w.Spec.Template.Annotations[sourceSessionUIDAnnotation] = string(ds.UID)

		// Apply the modified PodSpec back into the workload.
		// buildPodSpec applies overrides (schedulingConstraints, tolerations, affinity,
		// podOverrides, nodeSelector, resourceQuota enforcement, terminalSharing) to
		// renderResult.PodSpec. We must copy the modified PodSpec back into the workload
		// to ensure those overrides are not lost.
		w.Spec.Template.Spec = renderResult.PodSpec

		// Override replicas from session template if set
		if template.Spec.Replicas != nil {
			w.Spec.Replicas = template.Spec.Replicas
		}
		if w.Spec.Replicas == nil {
			one := int32(1)
			w.Spec.Replicas = &one
		}
		if template.Spec.ResourceQuota != nil && template.Spec.ResourceQuota.MaxPods != nil && *w.Spec.Replicas > *template.Spec.ResourceQuota.MaxPods {
			return nil, nil, fmt.Errorf("replicas (%d) exceed resourceQuota.maxPods (%d)", *w.Spec.Replicas, *template.Spec.ResourceQuota.MaxPods)
		}

		// Enforce RestartPolicy (after PodSpec copy, since overrides may have changed it)
		if w.Spec.Template.Spec.RestartPolicy != corev1.RestartPolicyAlways {
			w.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyAlways
		}

		return w, renderResult.AdditionalResources, nil

	case *appsv1.DaemonSet:
		// Override name, namespace, labels, annotations, selector
		w.Name = workloadName
		w.Namespace = targetNs
		w.Labels = labels
		w.Annotations = annotations
		w.Spec.Selector = &metav1.LabelSelector{MatchLabels: selectorLabels}
		w.Spec.Template.Labels = mergeStringMaps(w.Spec.Template.Labels, labels, selectorLabels)
		w.Spec.Template.Annotations = mergeStringMaps(w.Spec.Template.Annotations, annotations)
		w.Spec.Template.Annotations[sourceSessionUIDAnnotation] = string(ds.UID)

		// Apply the modified PodSpec back into the workload (see Deployment comment above).
		w.Spec.Template.Spec = renderResult.PodSpec

		// Enforce RestartPolicy (after PodSpec copy)
		if w.Spec.Template.Spec.RestartPolicy != corev1.RestartPolicyAlways {
			w.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyAlways
		}

		return w, renderResult.AdditionalResources, nil

	case *batchv1.Job:
		w.Name = workloadName
		w.Namespace = targetNs
		w.Labels = mergeStringMaps(labels, map[string]string{
			DebugSessionUIDLabelKey: debugSessionIdentity(ds),
		})
		w.Annotations = annotations
		manualSelector := true
		w.Spec.ManualSelector = &manualSelector
		w.Spec.Selector = &metav1.LabelSelector{MatchLabels: selectorLabels}
		w.Spec.Template.Labels = mergeStringMaps(w.Spec.Template.Labels, labels, selectorLabels)
		w.Spec.Template.Annotations = mergeStringMaps(w.Spec.Template.Annotations, annotations)
		w.Spec.Template.Annotations[sourceSessionUIDAnnotation] = string(ds.UID)
		w.Spec.Template.Spec = renderResult.PodSpec
		if w.Spec.Template.Spec.RestartPolicy != corev1.RestartPolicyNever && w.Spec.Template.Spec.RestartPolicy != corev1.RestartPolicyOnFailure {
			w.Spec.Template.Spec.RestartPolicy = corev1.RestartPolicyNever
		}
		one := int32(1)
		zero := int32(0)
		activeDeadlineSeconds := max(int64(c.parseDuration(ds.Spec.RequestedDuration, effectiveDebugSessionConstraints(template, binding)).Seconds()), 1)
		w.Spec.Parallelism = &one
		w.Spec.Completions = &one
		w.Spec.BackoffLimit = &zero
		w.Spec.ActiveDeadlineSeconds = &activeDeadlineSeconds
		// Template authors cannot expand one session into unbounded pods or make
		// cleanup depend on Kubernetes Job lifecycle features. Session cleanup is
		// the sole owner of the rendered workload.
		w.Spec.TTLSecondsAfterFinished = nil
		w.Spec.CompletionMode = nil
		w.Spec.Suspend = nil
		w.Spec.PodFailurePolicy = nil
		w.Spec.SuccessPolicy = nil
		w.Spec.BackoffLimitPerIndex = nil
		w.Spec.MaxFailedIndexes = nil
		w.Spec.PodReplacementPolicy = nil
		w.Spec.ManagedBy = nil
		return w, renderResult.AdditionalResources, nil

	default:
		return nil, nil, fmt.Errorf("unsupported workload type from template: %T", workload)
	}
}

// deployPodTemplateResource deploys a single resource from a multi-document pod template.
// It applies standard labels/annotations for tracking and uses Server-Side Apply for idempotency.
func (c *DebugSessionController) deployPodTemplateResource(
	ctx context.Context,
	targetClient ctrlclient.Client,
	ds *breakglassv1alpha1.DebugSession,
	obj *unstructured.Unstructured,
	targetNs string,
	fences ...func() error,
) error {
	log := c.log.With("debugSession", ds.Name, "namespace", ds.Namespace)

	// Set namespace if not specified
	if obj.GetNamespace() == "" {
		obj.SetNamespace(targetNs)
	}

	// Apply standard labels
	labels := obj.GetLabels()
	if labels == nil {
		labels = make(map[string]string)
	}
	labels["app.kubernetes.io/managed-by"] = "breakglass"
	labels["breakglass.t-caas.telekom.com/session"] = ds.Name
	labels["breakglass.t-caas.telekom.com/session-cluster"] = ds.Spec.Cluster
	labels["breakglass.t-caas.telekom.com/pod-template-resource"] = "true"
	obj.SetLabels(labels)

	// Apply standard annotations
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = make(map[string]string)
	}
	annotations["breakglass.t-caas.telekom.com/source-session"] = fmt.Sprintf("%s/%s", ds.Namespace, ds.Name)
	annotations[sourceSessionUIDAnnotation] = string(ds.UID)
	obj.SetAnnotations(annotations)
	operationID, err := stampCreateOperation(obj, ds)
	if err != nil {
		return err
	}

	// Persist an intent before the target write so a crash cannot hide a
	// resource that must be recovered or cleaned up.
	status := breakglassv1alpha1.PodTemplateResourceStatus{
		Kind:              obj.GetKind(),
		APIVersion:        obj.GetAPIVersion(),
		ResourceName:      obj.GetName(),
		Namespace:         obj.GetNamespace(),
		Source:            "podTemplateString",
		Created:           true,
		CreateOperationID: operationID,
	}
	priorIntents := len(ds.Status.PodTemplateResourceStatuses)
	statusIndex := upsertPodTemplateResourceIntent(ds, status)
	freshIntent := statusIndex == priorIntents
	if c.client != nil {
		if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
			return fmt.Errorf("failed to persist pod template resource intent: %w", err)
		}
	}
	if len(fences) > 0 && fences[0] != nil {
		if err := fences[0](); err != nil {
			return err
		}
	}

	// Apply only after checking ownership; a same-name resource from another
	// session must never be adopted.
	obj.SetManagedFields(nil)
	if err := applyOwnedTrackedResource(ctx, targetClient, obj, ds); err != nil {
		if freshIntent && isTrackedCreateRejected(err) {
			ds.Status.PodTemplateResourceStatuses = slices.Delete(ds.Status.PodTemplateResourceStatuses, statusIndex, statusIndex+1)
			err = c.persistRejectedCreateOutcome(ctx, ds, err)
		}
		return fmt.Errorf("apply pod template resource failed: %w", err)
	}
	// Record the target UID as the durable outcome.
	statusRef := &ds.Status.PodTemplateResourceStatuses[statusIndex]
	statusRef.UID = string(obj.GetUID())
	if statusRef.UID == "" {
		return fmt.Errorf("created pod template resource %s/%s has no UID", obj.GetNamespace(), obj.GetName())
	}
	now := time.Now().UTC().Format(time.RFC3339)
	statusRef.CreatedAt = &now
	if c.client != nil {
		if err := applyDebugSessionDeploymentStatus(ctx, c.client, ds); err != nil {
			return fmt.Errorf("failed to persist pod template resource outcome: %w", err)
		}
	}

	// Add to deployed resources list, reconciling an intent left by a prior
	// attempt instead of appending a duplicate on retry.
	upsertDeployedResourceIntent(ds, breakglassv1alpha1.DeployedResourceRef{
		APIVersion:        obj.GetAPIVersion(),
		Kind:              obj.GetKind(),
		Name:              obj.GetName(),
		Namespace:         obj.GetNamespace(),
		Source:            "pod-template",
		UID:               statusRef.UID,
		CreateOperationID: statusRef.CreateOperationID,
	})

	log.Infow("Deployed pod template resource",
		"kind", obj.GetKind(),
		"name", obj.GetName(),
		"namespace", obj.GetNamespace())

	return nil
}

func upsertPodTemplateResourceIntent(ds *breakglassv1alpha1.DebugSession, desired breakglassv1alpha1.PodTemplateResourceStatus) int {
	for i := range ds.Status.PodTemplateResourceStatuses {
		current := &ds.Status.PodTemplateResourceStatuses[i]
		if current.APIVersion == desired.APIVersion && current.Kind == desired.Kind && current.Namespace == desired.Namespace && current.ResourceName == desired.ResourceName && current.Source == desired.Source && current.CreateOperationID == desired.CreateOperationID {
			if desired.UID == "" {
				desired.UID = current.UID
			}
			*current = desired
			return i
		}
	}
	ds.Status.PodTemplateResourceStatuses = append(ds.Status.PodTemplateResourceStatuses, desired)
	return len(ds.Status.PodTemplateResourceStatuses) - 1
}

// buildPodSpec creates the pod spec from templates and overrides.
// Supports both structured podTemplate and Go-templated podTemplateString.
// Now supports multi-document YAML where the first document can be a bare PodSpec,
// a full Pod manifest, or a full Deployment/DaemonSet manifest.
// Returns a PodTemplateRenderResult containing the PodSpec, optional workload, and metadata.
func debugSessionSelectorLabels(ds *breakglassv1alpha1.DebugSession) map[string]string {
	name := "unknown"
	if ds != nil && ds.Name != "" {
		name = ds.Name
	}
	return map[string]string{
		DebugSessionLabelKey:    name,
		DebugSessionUIDLabelKey: debugSessionIdentity(ds),
	}
}

func (c *DebugSessionController) buildPodSpec(ds *breakglassv1alpha1.DebugSession, template *breakglassv1alpha1.DebugSessionTemplate, podTemplate *breakglassv1alpha1.DebugPodTemplate) (*PodTemplateRenderResult, error) {
	var renderResult *PodTemplateRenderResult

	// Build render context for template rendering (podTemplateString, podOverridesTemplate)
	renderCtx := c.buildPodRenderContext(ds, template)

	// Determine pod spec source: podTemplateString takes priority over podTemplateRef
	if template.Spec.PodTemplateString != "" {
		// Render podTemplateString as Go template (from DebugSessionTemplate)
		result, err := c.renderPodTemplateStringMultiDoc(template.Spec.PodTemplateString, renderCtx)
		if err != nil {
			return nil, fmt.Errorf("failed to render podTemplateString: %w", err)
		}
		renderResult = result
	} else if podTemplate != nil {
		// Use DebugPodTemplate - check for templateString first, then structured template
		if podTemplate.Spec.TemplateString != "" {
			// Render DebugPodTemplate's templateString as Go template
			result, err := c.renderPodTemplateStringMultiDoc(podTemplate.Spec.TemplateString, renderCtx)
			if err != nil {
				return nil, fmt.Errorf("failed to render DebugPodTemplate templateString: %w", err)
			}
			renderResult = result
		} else if podTemplate.Spec.Template != nil {
			// Use structured pod template (no multi-doc support for structured templates)
			renderResult = &PodTemplateRenderResult{
				PodSpec: c.convertDebugPodSpec(podTemplate.Spec.Template.DeepCopy().Spec),
			}
		} else {
			return nil, fmt.Errorf("DebugPodTemplate %s has neither template nor templateString", podTemplate.Name)
		}
	} else {
		renderResult = &PodTemplateRenderResult{}
	}

	spec := &renderResult.PodSpec
	restrictedCatalogue, catalogueIntent, err := restrictedCatalogueProfile(template, podTemplate)
	if err != nil {
		return nil, err
	}
	if restrictedCatalogue {
		if err := validateRestrictedCatalogueResources(renderResult.AdditionalResources); err != nil {
			return nil, err
		}
	}

	// Apply podOverridesTemplate if specified (Go template producing overrides YAML)
	if template.Spec.PodOverridesTemplate != "" {
		overrides, err := c.renderPodOverridesTemplate(template.Spec.PodOverridesTemplate, renderCtx)
		if err != nil {
			return nil, fmt.Errorf("failed to render podOverridesTemplate: %w", err)
		}
		if restrictedCatalogue {
			if err := validateRestrictedCatalogueOverrides(overrides); err != nil {
				return nil, err
			}
		}
		if err := c.applyPodOverridesStruct(spec, overrides); err != nil {
			return nil, fmt.Errorf("apply podOverridesTemplate: %w", err)
		}
	}

	// Apply static overrides from session template (legacy support)
	if template.Spec.PodOverrides != nil && template.Spec.PodOverrides.Spec != nil {
		overrides := template.Spec.PodOverrides.Spec
		if restrictedCatalogue {
			if err := validateRestrictedCatalogueOverrides(overrides); err != nil {
				return nil, err
			}
		}
		if err := c.applyPodOverridesStruct(spec, overrides); err != nil {
			return nil, fmt.Errorf("apply static pod overrides: %w", err)
		}
	}

	// Apply affinity overrides
	if template.Spec.AffinityOverrides != nil {
		spec.Affinity = template.Spec.AffinityOverrides
	}

	// Add tolerations
	if len(template.Spec.AdditionalTolerations) > 0 {
		spec.Tolerations = append(spec.Tolerations, template.Spec.AdditionalTolerations...)
	}

	// Merge node selector from session request
	if len(ds.Spec.NodeSelector) > 0 {
		if spec.NodeSelector == nil {
			spec.NodeSelector = make(map[string]string)
		}
		for k, v := range ds.Spec.NodeSelector {
			if existing, ok := spec.NodeSelector[k]; ok && existing != v {
				return nil, fmt.Errorf("session nodeSelector %q=%q conflicts with the template selector value %q", k, v, existing)
			}
			spec.NodeSelector[k] = v
		}
	}

	// Apply resolved scheduling constraints from session
	// These are computed at session creation time and take precedence
	if ds.Spec.ResolvedSchedulingConstraints != nil {
		if err := c.applySchedulingConstraints(spec, ds.Spec.ResolvedSchedulingConstraints); err != nil {
			return nil, fmt.Errorf("apply resolved scheduling constraints: %w", err)
		}
	} else if template.Spec.SchedulingConstraints != nil {
		// Fallback to template constraints if session doesn't have resolved constraints
		if err := c.applySchedulingConstraints(spec, template.Spec.SchedulingConstraints); err != nil {
			return nil, fmt.Errorf("apply template scheduling constraints: %w", err)
		}
	}

	if template.Spec.ResourceQuota != nil {
		if err := enforceContainerResources(template.Spec.ResourceQuota, spec.Containers, spec.InitContainers); err != nil {
			return nil, err
		}
	}

	// Verify if terminal sharing is enabled and inject multiplexer command
	if template.Spec.TerminalSharing != nil && template.Spec.TerminalSharing.Enabled && len(spec.Containers) > 0 {
		container := &spec.Containers[0]

		provider := template.Spec.TerminalSharing.Provider
		if provider == "" {
			provider = "tmux"
		}

		sessionName := ds.Name
		if len(sessionName) > 32 {
			sessionName = sessionName[:32]
		}

		// Only wrap if explicit command is set, otherwise we risk masking entrypoint
		if len(container.Command) > 0 {
			// Construct child command
			childCmd := slices.Concat(container.Command, container.Args)

			if provider == "tmux" {
				// tmux new-session -A -s <name> <cmd...>
				// -A: attach to existing session if it exists
				container.Command = []string{"tmux", "new-session", "-A", "-s", sessionName}
				container.Args = childCmd
			} else if provider == "screen" {
				// screen -xRR -S <name> <cmd...>
				// -xRR: Attach to existing, or create new (multi-display mode)
				container.Command = []string{"screen", "-xRR", "-S", sessionName}
				container.Args = childCmd
			}
		}
	}

	if err := c.ensureTerminalRecordingConfigured(template); err != nil {
		return nil, fmt.Errorf("reject terminal recording: %w", err)
	}
	if restrictedCatalogue {
		if err := validateRestrictedCataloguePodSpec(spec, catalogueIntent); err != nil {
			return nil, err
		}
	}

	return renderResult, nil
}

const (
	catalogueProfileLabel  = "breakglass.t-caas.telekom.com/catalogue-profile"
	catalogueIntentLabel   = "breakglass.t-caas.telekom.com/catalogue-intent"
	catalogueElevatedLabel = "breakglass.t-caas.telekom.com/elevated"
	catalogueSnapshotLabel = "breakglass.t-caas.telekom.com/catalogue-snapshot"
)

func restrictedCatalogueProfile(template *breakglassv1alpha1.DebugSessionTemplate, podTemplate *breakglassv1alpha1.DebugPodTemplate) (bool, string, error) {
	templateLabels := template.Labels
	if len(templateLabels) == 0 {
		templateLabels = template.Spec.Labels
	}
	templateProfile := templateLabels[catalogueProfileLabel]
	podProfile := ""
	if podTemplate != nil {
		podProfile = podTemplate.Labels[catalogueProfileLabel]
	}
	if templateProfile == "" && podProfile == "" {
		return false, "", nil
	}
	if templateProfile == "" || podProfile == "" || templateProfile != podProfile {
		return false, "", fmt.Errorf("catalogue profile identity must match across session and pod templates")
	}
	templateIntent := templateLabels[catalogueIntentLabel]
	podIntent := podTemplate.Labels[catalogueIntentLabel]
	if templateIntent == "" || templateIntent != podIntent {
		return false, "", fmt.Errorf("catalogue intent identity must match across session and pod templates")
	}
	templateElevated := templateLabels[catalogueElevatedLabel]
	podElevated := podTemplate.Labels[catalogueElevatedLabel]
	if templateElevated != podElevated || (templateElevated != "true" && templateElevated != "false") {
		return false, "", fmt.Errorf("catalogue elevation identity must be explicit and match across session and pod templates")
	}
	return templateElevated == "false", templateIntent, nil
}

func validateRestrictedCatalogueOverrides(overrides *breakglassv1alpha1.DebugPodSpecOverrides) error {
	if overrides == nil {
		return nil
	}
	if (overrides.HostNetwork != nil && *overrides.HostNetwork) ||
		(overrides.HostPID != nil && *overrides.HostPID) ||
		(overrides.HostIPC != nil && *overrides.HostIPC) {
		return fmt.Errorf("restricted catalogue profiles cannot enable host namespaces through pod overrides")
	}
	for _, container := range overrides.Containers {
		if container.SecurityContext != nil || container.Resources != nil || len(container.Env) > 0 {
			return fmt.Errorf("restricted catalogue profile container %q may override only command and args", container.Name)
		}
	}
	return nil
}

func validateRestrictedCataloguePodSpec(spec *corev1.PodSpec, intent string) error {
	if spec.HostNetwork || spec.HostPID || spec.HostIPC {
		return fmt.Errorf("restricted catalogue profiles cannot use host namespaces")
	}
	if spec.SecurityContext == nil || spec.SecurityContext.RunAsNonRoot == nil || !*spec.SecurityContext.RunAsNonRoot {
		return fmt.Errorf("restricted catalogue profiles must run as non-root")
	}
	if spec.SecurityContext.RunAsUser != nil && *spec.SecurityContext.RunAsUser == 0 {
		return fmt.Errorf("restricted catalogue profiles cannot override the pod user to root")
	}
	if spec.SecurityContext.RunAsGroup != nil && *spec.SecurityContext.RunAsGroup == 0 {
		return fmt.Errorf("restricted catalogue profiles cannot override the pod group to root")
	}
	if err := validateRestrictedAppArmor(spec.SecurityContext.AppArmorProfile); err != nil {
		return err
	}
	if err := validateRestrictedSELinux(spec.SecurityContext.SELinuxOptions); err != nil {
		return err
	}
	if err := validateRestrictedSysctls(spec.SecurityContext.Sysctls); err != nil {
		return err
	}
	if spec.SecurityContext.WindowsOptions != nil && spec.SecurityContext.WindowsOptions.HostProcess != nil && *spec.SecurityContext.WindowsOptions.HostProcess {
		return fmt.Errorf("restricted catalogue profiles cannot use a Windows host process")
	}
	podSeccompValid := false
	if spec.SecurityContext.SeccompProfile != nil {
		if err := validateRestrictedSeccomp(spec.SecurityContext.SeccompProfile); err != nil {
			return err
		}
		podSeccompValid = true
	}
	if intent == "cluster-validation" {
		if spec.ServiceAccountName == "" || spec.ServiceAccountName == "default" || spec.AutomountServiceAccountToken == nil || !*spec.AutomountServiceAccountToken {
			return fmt.Errorf("cluster-validation requires its explicit dedicated service account identity")
		}
	} else if spec.ServiceAccountName != "" || spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		return fmt.Errorf("restricted catalogue profiles cannot receive a Kubernetes service account identity")
	}
	dumpInputReadOnly := false
	dumpInputMounts := 0
	if intent == "dump-access" {
		containers := append(append([]corev1.Container{}, spec.InitContainers...), spec.Containers...)
		for _, container := range containers {
			for _, mount := range container.VolumeMounts {
				if mount.Name != "input" {
					continue
				}
				dumpInputMounts++
				if mount.MountPath != "/input" || !mount.ReadOnly {
					return fmt.Errorf("dump-access input volume mounts must have exactly one read-only mount at /input")
				}
				dumpInputReadOnly = true
			}
		}
		if dumpInputMounts != 1 {
			return fmt.Errorf("dump-access requires exactly one read-only input volume mount at /input")
		}
	}
	for _, volume := range spec.Volumes {
		source := volume.VolumeSource
		approvedDumpInput := intent == "dump-access" && volume.Name == "input" && dumpInputReadOnly &&
			(source.HostPath != nil || source.PersistentVolumeClaim != nil)
		if source.EmptyDir == nil && source.ConfigMap == nil && source.DownwardAPI == nil && !approvedDumpInput {
			return fmt.Errorf("restricted catalogue profile volume %q uses a disallowed source", volume.Name)
		}
	}
	containers := slices.Concat(spec.InitContainers, spec.Containers)
	for _, container := range containers {
		if err := validateRestrictedContainerSurface(container.Name, container.SecurityContext, container.Ports, container.LivenessProbe, container.ReadinessProbe, container.StartupProbe, container.Lifecycle); err != nil {
			return err
		}
		security := container.SecurityContext
		if security == nil || security.ReadOnlyRootFilesystem == nil || !*security.ReadOnlyRootFilesystem ||
			(security.Privileged != nil && *security.Privileged) ||
			security.AllowPrivilegeEscalation == nil || *security.AllowPrivilegeEscalation ||
			security.Capabilities == nil || len(security.Capabilities.Add) > 0 || !dropsAllCapabilities(security.Capabilities.Drop) {
			return fmt.Errorf("restricted catalogue profile container %q violates its security boundary", container.Name)
		}
		if security.RunAsNonRoot != nil && !*security.RunAsNonRoot {
			return fmt.Errorf("restricted catalogue profile container %q cannot disable non-root execution", container.Name)
		}
		if security.RunAsUser != nil && *security.RunAsUser == 0 {
			return fmt.Errorf("restricted catalogue profile container %q cannot run as root", container.Name)
		}
		if security.RunAsGroup != nil && *security.RunAsGroup == 0 {
			return fmt.Errorf("restricted catalogue profile container %q cannot use root group", container.Name)
		}
		if security.ProcMount != nil && *security.ProcMount != corev1.DefaultProcMount {
			return fmt.Errorf("restricted catalogue profile container %q cannot use an unmasked proc mount", container.Name)
		}
		if security.WindowsOptions != nil && security.WindowsOptions.HostProcess != nil && *security.WindowsOptions.HostProcess {
			return fmt.Errorf("restricted catalogue profile container %q cannot use a host process", container.Name)
		}
		if security.SeccompProfile != nil {
			if err := validateRestrictedSeccomp(security.SeccompProfile); err != nil {
				return fmt.Errorf("restricted catalogue profile container %q: %w", container.Name, err)
			}
		} else if !podSeccompValid {
			return fmt.Errorf("restricted catalogue profile container %q requires a confined seccomp profile", container.Name)
		}
		for _, env := range container.Env {
			if env.ValueFrom != nil {
				if intent == "cluster-validation" && ((env.Name == "VALIDATOR_POD_NAME" && env.ValueFrom.FieldRef != nil && env.ValueFrom.FieldRef.FieldPath == "metadata.name") ||
					(env.Name == "VALIDATOR_POD_NAMESPACE" && env.ValueFrom.FieldRef != nil && env.ValueFrom.FieldRef.FieldPath == "metadata.namespace")) {
					continue
				}
				return fmt.Errorf("restricted catalogue profile container %q cannot source environment variable %q", container.Name, env.Name)
			}
		}
		if len(container.EnvFrom) > 0 {
			return fmt.Errorf("restricted catalogue profile container %q cannot use envFrom", container.Name)
		}
	}
	for _, container := range spec.EphemeralContainers {
		if err := validateRestrictedContainerSurface(container.Name, container.SecurityContext, container.Ports, nil, nil, nil, nil); err != nil {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q: %w", container.Name, err)
		}
		security := container.SecurityContext
		if security == nil || security.ReadOnlyRootFilesystem == nil || !*security.ReadOnlyRootFilesystem ||
			(security.Privileged != nil && *security.Privileged) ||
			security.AllowPrivilegeEscalation == nil || *security.AllowPrivilegeEscalation ||
			security.Capabilities == nil || len(security.Capabilities.Add) > 0 || !dropsAllCapabilities(security.Capabilities.Drop) {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q violates its security boundary", container.Name)
		}
		if security.RunAsNonRoot != nil && !*security.RunAsNonRoot {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q cannot disable non-root execution", container.Name)
		}
		if security.RunAsUser != nil && *security.RunAsUser == 0 {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q cannot run as root", container.Name)
		}
		if security.RunAsGroup != nil && *security.RunAsGroup == 0 {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q cannot use root group", container.Name)
		}
		if security.SeccompProfile != nil {
			if err := validateRestrictedSeccomp(security.SeccompProfile); err != nil {
				return fmt.Errorf("restricted catalogue profile ephemeral container %q: %w", container.Name, err)
			}
		} else if !podSeccompValid {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q requires a confined seccomp profile", container.Name)
		}
		if len(container.Env) > 0 || len(container.EnvFrom) > 0 {
			return fmt.Errorf("restricted catalogue profile ephemeral container %q cannot source environment variables", container.Name)
		}
	}
	return nil
}

func validateRestrictedContainerSurface(name string, security *corev1.SecurityContext, ports []corev1.ContainerPort, liveness, readiness, startup *corev1.Probe, lifecycle *corev1.Lifecycle) error {
	if security == nil {
		return nil
	}
	if err := validateRestrictedAppArmor(security.AppArmorProfile); err != nil {
		return fmt.Errorf("restricted catalogue profile container %q: %w", name, err)
	}
	if err := validateRestrictedSELinux(security.SELinuxOptions); err != nil {
		return fmt.Errorf("restricted catalogue profile container %q: %w", name, err)
	}
	for _, port := range ports {
		if port.HostPort != 0 {
			return fmt.Errorf("restricted catalogue profile container %q cannot use hostPort", name)
		}
	}
	for probeName, probe := range map[string]*corev1.Probe{"liveness": liveness, "readiness": readiness, "startup": startup} {
		if probe != nil && probe.HTTPGet != nil && probe.HTTPGet.Host != "" {
			return fmt.Errorf("restricted catalogue profile container %q cannot use a host in %s probe", name, probeName)
		}
	}
	if lifecycle != nil {
		for hookName, hook := range map[string]*corev1.LifecycleHandler{"postStart": lifecycle.PostStart, "preStop": lifecycle.PreStop} {
			if hook != nil && hook.HTTPGet != nil && hook.HTTPGet.Host != "" {
				return fmt.Errorf("restricted catalogue profile container %q cannot use a host in %s lifecycle hook", name, hookName)
			}
		}
	}
	return nil
}

func validateRestrictedAppArmor(profile *corev1.AppArmorProfile) error {
	if profile == nil {
		return nil
	}
	switch profile.Type {
	case corev1.AppArmorProfileTypeRuntimeDefault:
		if profile.LocalhostProfile != nil {
			return fmt.Errorf("restricted catalogue profiles cannot set a localhost AppArmor name with RuntimeDefault")
		}
	case corev1.AppArmorProfileTypeLocalhost:
		if profile.LocalhostProfile == nil || strings.TrimSpace(*profile.LocalhostProfile) == "" {
			return fmt.Errorf("restricted catalogue profiles require a localhost AppArmor profile name")
		}
	case corev1.AppArmorProfileTypeUnconfined:
		return fmt.Errorf("restricted catalogue profiles cannot use an unconfined AppArmor profile")
	default:
		return fmt.Errorf("restricted catalogue profiles require RuntimeDefault or named Localhost AppArmor")
	}
	return nil
}

func validateRestrictedSELinux(options *corev1.SELinuxOptions) error {
	if options == nil {
		return nil
	}
	if options.User != "" || options.Role != "" {
		return fmt.Errorf("restricted catalogue profiles cannot set SELinux user or role")
	}
	if options.Type != "" {
		switch options.Type {
		case "container_t", "container_init_t", "container_kvm_t", "container_engine_t":
		default:
			return fmt.Errorf("restricted catalogue profiles cannot use SELinux type %q", options.Type)
		}
	}
	return nil
}

func validateRestrictedSysctls(sysctls []corev1.Sysctl) error {
	allowed := map[string]struct{}{
		"kernel.shm_rmid_forced":              {},
		"net.ipv4.ip_local_port_range":        {},
		"net.ipv4.ip_unprivileged_port_start": {},
		"net.ipv4.tcp_syncookies":             {},
		"net.ipv4.ping_group_range":           {},
		"net.ipv4.ip_local_reserved_ports":    {},
		"net.ipv4.tcp_keepalive_time":         {},
		"net.ipv4.tcp_fin_timeout":            {},
		"net.ipv4.tcp_keepalive_intvl":        {},
		"net.ipv4.tcp_keepalive_probes":       {},
	}
	for _, sysctl := range sysctls {
		if _, ok := allowed[sysctl.Name]; !ok {
			return fmt.Errorf("restricted catalogue profiles cannot use unsafe sysctl %q", sysctl.Name)
		}
	}
	return nil
}

func validateRestrictedCatalogueAnnotations(annotations map[string]string) error {
	for key := range annotations {
		if strings.HasPrefix(key, "container.apparmor.security.beta.kubernetes.io/") {
			return fmt.Errorf("restricted catalogue profiles cannot use legacy AppArmor annotations")
		}
	}
	return nil
}

func validateRestrictedWorkloadAnnotations(workload ctrlclient.Object) error {
	var annotations map[string]string
	switch typed := workload.(type) {
	case *appsv1.Deployment:
		annotations = typed.Spec.Template.Annotations
	case *appsv1.DaemonSet:
		annotations = typed.Spec.Template.Annotations
	case *batchv1.Job:
		annotations = typed.Spec.Template.Annotations
	default:
		return nil
	}
	return validateRestrictedCatalogueAnnotations(annotations)
}

func dropsAllCapabilities(drop []corev1.Capability) bool {
	for _, capability := range drop {
		if capability == "ALL" {
			return true
		}
	}
	return false
}

func validateRestrictedSeccomp(profile *corev1.SeccompProfile) error {
	if profile == nil {
		return fmt.Errorf("restricted catalogue profiles require a confined seccomp profile")
	}
	switch profile.Type {
	case corev1.SeccompProfileTypeRuntimeDefault:
		return nil
	case corev1.SeccompProfileTypeLocalhost:
		if profile.LocalhostProfile == nil || strings.TrimSpace(*profile.LocalhostProfile) == "" {
			return fmt.Errorf("restricted catalogue profiles require a localhost seccomp profile name")
		}
		return nil
	default:
		return fmt.Errorf("restricted catalogue profiles require RuntimeDefault or named Localhost seccomp")
	}
}

// validateRestrictedCatalogueResources is intentionally a small allowlist. A
// restricted catalogue item may carry a namespaced ConfigMap for deterministic
// input data, but cannot create a resource with its own controller, identity,
// network, storage, or cluster scope. Namespaces are omitted so deployment
// always assigns the session target namespace.
func validateRestrictedCatalogueResources(resources []*unstructured.Unstructured) error {
	for _, resource := range resources {
		if resource == nil {
			return fmt.Errorf("restricted catalogue profiles cannot contain empty additional resources")
		}
		if resource.GetAPIVersion() != "v1" || resource.GetKind() != "ConfigMap" {
			return fmt.Errorf("restricted catalogue profiles may only carry core/v1 ConfigMap additional resources")
		}
		if resource.GetNamespace() != "" {
			return fmt.Errorf("restricted catalogue ConfigMap %q must omit namespace so it stays in the session target namespace", resource.GetName())
		}
		if resource.GetName() == "" || resource.GetGenerateName() != "" {
			return fmt.Errorf("restricted catalogue ConfigMaps require a fixed name")
		}
		if len(resource.GetFinalizers()) > 0 || len(resource.GetOwnerReferences()) > 0 {
			return fmt.Errorf("restricted catalogue ConfigMap %q cannot define finalizers or owner references", resource.GetName())
		}
	}
	return nil
}

// buildPodRenderContext creates the render context for pod templates.
// This is a subset of AuxiliaryResourceContext, focused on pod rendering.
func (c *DebugSessionController) buildPodRenderContext(ds *breakglassv1alpha1.DebugSession, template *breakglassv1alpha1.DebugSessionTemplate) breakglassv1alpha1.AuxiliaryResourceContext {
	ctx := breakglassv1alpha1.AuxiliaryResourceContext{
		Session: breakglassv1alpha1.AuxiliaryResourceSessionContext{
			UID:         string(ds.UID),
			Name:        ds.Name,
			Namespace:   ds.Namespace,
			Cluster:     ds.Spec.Cluster,
			RequestedBy: ds.Spec.RequestedBy,
			Reason:      ds.Spec.Reason,
		},
		Target: breakglassv1alpha1.AuxiliaryResourceTargetContext{
			Namespace:   ds.Spec.TargetNamespace,
			ClusterName: ds.Spec.Cluster,
		},
		Template: breakglassv1alpha1.AuxiliaryResourceTemplateContext{
			Name:        ds.Spec.TemplateRef,
			DisplayName: template.Spec.DisplayName,
		},
		Labels: map[string]string{
			"app.kubernetes.io/managed-by":                  "breakglass",
			"breakglass.t-caas.telekom.com/session":         ds.Name,
			"breakglass.t-caas.telekom.com/session-cluster": ds.Spec.Cluster,
		},
		Annotations: map[string]string{
			"breakglass.t-caas.telekom.com/created-by": ds.Spec.RequestedBy,
		},
		Now: time.Now().UTC().Format(time.RFC3339),
	}

	if ds.Status.Approval != nil {
		ctx.Session.ApprovedBy = ds.Status.Approval.ApprovedBy
	}
	if ds.Status.ExpiresAt != nil {
		ctx.Session.ExpiresAt = ds.Status.ExpiresAt.Format(time.RFC3339)
	}
	if template.Spec.TargetNamespace != "" && ctx.Target.Namespace == "" {
		ctx.Target.Namespace = template.Spec.TargetNamespace
	}

	// Build Vars from extraDeployValues with defaults from template
	ctx.Vars = c.buildVarsFromSession(ds, &template.Spec)

	return ctx
}

// buildVarsFromSession extracts user-provided variable values from session spec
// and applies defaults from template definition.
func (c *DebugSessionController) buildVarsFromSession(
	ds *breakglassv1alpha1.DebugSession,
	templateSpec *breakglassv1alpha1.DebugSessionTemplateSpec,
) map[string]string {
	vars := make(map[string]string)
	disabled := make(map[string]bool)

	// Apply defaults from template variable definitions
	if templateSpec != nil {
		for _, varDef := range templateSpec.ExtraDeployVariables {
			disabled[varDef.Name] = varDef.Disabled
			if !varDef.Disabled && varDef.Default != nil && len(varDef.Default.Raw) > 0 {
				vars[varDef.Name] = extractJSONValueForPod(varDef.Default.Raw)
			}
		}
	}

	// Override with user-provided values
	for name, jsonVal := range ds.Spec.ExtraDeployValues {
		if disabled[name] {
			continue
		}
		vars[name] = extractJSONValueForPod(jsonVal.Raw)
	}

	return vars
}

// extractJSONValueForPod extracts string representation from JSON.
// Local copy to avoid import cycles.
func extractJSONValueForPod(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}

	var strVal string
	if err := json.Unmarshal(raw, &strVal); err == nil {
		return strVal
	}

	var boolVal bool
	if err := json.Unmarshal(raw, &boolVal); err == nil {
		return fmt.Sprintf("%t", boolVal)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err == nil {
		if number, ok := decoded.(json.Number); ok {
			return number.String()
		}
	}

	var arrVal []string
	if err := json.Unmarshal(raw, &arrVal); err == nil {
		return strings.Join(arrVal, ",")
	}

	return string(raw)
}

// PodTemplateRenderResult contains the result of rendering a multi-document pod template.

const (
	motdEnvName       = "BREAKGLASS_MOTD"
	runbookURLEnvName = "BREAKGLASS_RUNBOOK_URL"

	// motdProfileAnnotation carries motdProfileScript on the pod template; a
	// downward API volume projects it read-only into every regular container.
	motdProfileAnnotation = "breakglass.t-caas.telekom.com/motd-profile"
	motdVolumeName        = "breakglass-motd"
	motdMountPath         = "/etc/breakglass-motd"
	motdProfileFile       = "profile.sh"
	motdProfilePath       = motdMountPath + "/" + motdProfileFile
)

// motdProfileScript prints the exported MOTD once per exec session. POSIX sh,
// ash and dash read it through ENV on interactive start; bash runs it through
// PROMPT_COMMAND. Non-interactive commands (kubectl exec -- cmd) never read it,
// and the stdout TTY check keeps forced-interactive pipelines (sh -ic cmd > f) clean.
const motdProfileScript = `# Breakglass DebugSession message of the day (managed by the controller).
if [ -z "${BREAKGLASS_MOTD_SHOWN-}" ] && [ -n "${BREAKGLASS_MOTD-}" ] && [ -t 1 ]; then
  BREAKGLASS_MOTD_SHOWN=1
  export BREAKGLASS_MOTD_SHOWN
  printf '%s\n' "$BREAKGLASS_MOTD"
  if [ -n "${BREAKGLASS_RUNBOOK_URL-}" ]; then printf 'Runbook: %s\n' "$BREAKGLASS_RUNBOOK_URL"; fi
  printf '\n'
fi
`

var motdControllerEnvNames = []string{motdEnvName, runbookURLEnvName, "BREAKGLASS_MOTD_SHOWN"}

// injectMOTD exports the effective MOTD to every regular container and mounts
// the shell hook that prints it when an interactive shell starts, so plain
// `kubectl exec -it <pod> -- sh` (or bash) shows it. The hook arrives through a
// read-only downward API volume and works with readOnlyRootFilesystem.
// Controller values replace template-provided MOTD variables; template ENV or
// PROMPT_COMMAND values are kept, so such shells skip the hook. When container
// names are given, only those containers receive the hook (pod copies keep the
// copied application containers unchanged). The caller must also set
// motdProfileAnnotation on the pod.
func injectMOTD(spec *corev1.PodSpec, motd *breakglassv1alpha1.MessageOfTheDay, containers ...string) {
	if spec == nil || motd == nil {
		return
	}
	values := []corev1.EnvVar{{Name: motdEnvName, Value: motd.Message}}
	if motd.RunbookURL != "" {
		values = append(values, corev1.EnvVar{Name: runbookURLEnvName, Value: motd.RunbookURL})
	}
	// Reuse our own hook volume; never replace a template or copied volume
	// that other containers, including init containers, may still mount.
	hookFieldPath := "metadata.annotations['" + motdProfileAnnotation + "']"
	isHookVolume := func(v corev1.Volume) bool {
		return v.DownwardAPI != nil && len(v.DownwardAPI.Items) == 1 &&
			v.DownwardAPI.Items[0].FieldRef != nil && v.DownwardAPI.Items[0].FieldRef.FieldPath == hookFieldPath
	}
	volumeName := motdVolumeName
	for i := 1; slices.ContainsFunc(spec.Volumes, func(v corev1.Volume) bool { return v.Name == volumeName && !isHookVolume(v) }); i++ {
		volumeName = fmt.Sprintf("%s-%d", motdVolumeName, i)
	}
	hooks := []corev1.EnvVar{
		{Name: "ENV", Value: motdProfilePath},
		{Name: "PROMPT_COMMAND", Value: ". " + motdProfilePath},
	}
	for i := range spec.Containers {
		c := &spec.Containers[i]
		if len(containers) > 0 && !slices.Contains(containers, c.Name) {
			continue
		}
		env := slices.DeleteFunc(c.Env, func(e corev1.EnvVar) bool {
			return slices.Contains(motdControllerEnvNames, e.Name) || slices.Contains(hooks, e)
		})
		env = append(env, values...)
		for _, hook := range hooks {
			if !slices.ContainsFunc(env, func(e corev1.EnvVar) bool { return e.Name == hook.Name }) {
				env = append(env, hook)
			}
		}
		c.Env = env
		c.VolumeMounts = slices.DeleteFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool {
			return m.Name == volumeName || m.MountPath == motdMountPath
		})
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: volumeName, MountPath: motdMountPath, ReadOnly: true})
	}
	spec.Volumes = slices.DeleteFunc(spec.Volumes, func(v corev1.Volume) bool { return v.Name == volumeName })
	spec.Volumes = append(spec.Volumes, corev1.Volume{
		Name: volumeName,
		VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{
			Items: []corev1.DownwardAPIVolumeFile{{
				Path:     motdProfileFile,
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: hookFieldPath},
			}},
		}},
	})
}

// sessionMOTD returns the effective MOTD from the session's approved template
// and binding snapshots.
func sessionMOTD(ds *breakglassv1alpha1.DebugSession) (*breakglassv1alpha1.MessageOfTheDay, error) {
	if ds == nil || ds.Status.ResolvedTemplate == nil {
		return nil, nil
	}
	var binding *breakglassv1alpha1.DebugSessionClusterBindingSpec
	if ds.Status.ResolvedBindingSpec != nil {
		binding = &breakglassv1alpha1.DebugSessionClusterBindingSpec{}
		if err := json.Unmarshal(ds.Status.ResolvedBindingSpec.Raw, binding); err != nil {
			return nil, fmt.Errorf("decode approved binding snapshot: %w", err)
		}
	}
	return breakglassv1alpha1.EffectiveDebugSessionMOTD(ds.Status.ResolvedTemplate, binding), nil
}

// injectPodMOTD adds the MOTD hook and its annotation to a controller-built pod.
func injectPodMOTD(pod *corev1.Pod, motd *breakglassv1alpha1.MessageOfTheDay, containers ...string) {
	if pod == nil || motd == nil {
		return
	}
	injectMOTD(&pod.Spec, motd, containers...)
	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}
	pod.Annotations[motdProfileAnnotation] = motdProfileScript
}
