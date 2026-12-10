package breakglass

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	webhookv1alpha1 "github.com/telekom/k8s-breakglass/internal/webhook/v1alpha1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestPatchDebugSessionStatusWithOptimisticLockRequiresResourceVersion(t *testing.T) {
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "debug-session",
			Namespace: "default",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			Message: "unchanged",
		},
	}

	mutateCalled := false
	err := PatchDebugSessionStatusWithOptimisticLock(context.Background(), nil, session, func(status *breakglassv1alpha1.DebugSessionStatus) {
		mutateCalled = true
		status.Message = "mutated"
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing resourceVersion")
	assert.False(t, mutateCalled)
	assert.Equal(t, "unchanged", session.Status.Message)
}

func TestPatchDebugSessionStatusWithOptimisticLockKeepsTerminalState(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "terminal", Namespace: "default", ResourceVersion: "1"},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateExpired},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()

	err := PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, session.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.State = breakglassv1alpha1.DebugSessionStateActive
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "terminal state")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, fakeClient.Get(context.Background(), types.NamespacedName{Name: session.Name, Namespace: session.Namespace}, &stored))
	assert.Equal(t, breakglassv1alpha1.DebugSessionStateExpired, stored.Status.State)
}

func TestStatusHelpersFreezeTemplateIdentityMarker(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "identity-marker", Namespace: "default"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{},
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	desired.Status.ResolvedTemplateIdentityCaptured = true

	err := ApplyDebugSessionStatus(context.Background(), fakeClient, desired)
	require.ErrorContains(t, err, "identity marker")

	err = PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, current.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.ResolvedTemplateIdentityCaptured = true
	})
	require.ErrorContains(t, err, "identity marker")
}

func TestStatusHelpersRejectGroupProvenancePromotion(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "group-promotion", Namespace: "default"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			AuthenticatedUserGroups: []string{"untrusted"},
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	desired.Status.AuthenticatedUserGroupsCaptured = true

	require.ErrorContains(t, validateDebugSessionStatusMutation(current.Status, desired.Status, time.Now()), "provenance")
	require.ErrorContains(t, ApplyDebugSessionStatus(context.Background(), fakeClient, desired), "provenance")
}

func TestStatusHelpersFreezeVariablePolicyAfterTemplatePersistence(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "variable-policy", Namespace: "default"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate:               &breakglassv1alpha1.DebugSessionTemplateSpec{},
			ResolvedTemplateVariablePolicy: []breakglassv1alpha1.ExtraDeployVariable{{Name: "approved"}},
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	desired.Status.ResolvedTemplateVariablePolicy[0].Name = "changed"

	assert.ErrorContains(t, validateDebugSessionStatusMutation(current.Status, desired.Status, time.Now()), "variable policy")
	require.ErrorContains(t, ApplyDebugSessionStatus(context.Background(), fakeClient, desired), "variable policy")
	require.ErrorContains(t, PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, current.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.ResolvedTemplateVariablePolicy[0].Name = "changed"
	}), "variable policy")
}

func TestStatusHelpersFreezeBindingSnapshotAfterTemplatePersistence(t *testing.T) {
	for name, mutate := range map[string]func(*breakglassv1alpha1.DebugSessionStatus){
		"capture marker": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedBindingSnapshotCaptured = true
		},
		"binding reference": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedBinding = &breakglassv1alpha1.ResolvedBindingRef{Name: "binding"}
		},
		"binding spec": func(status *breakglassv1alpha1.DebugSessionStatus) {
			status.ResolvedBindingSpec = &apiextensionsv1.JSON{Raw: []byte(`{"clusters":["cluster"]}`)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
			current := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "binding-mutation", Namespace: "default"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{},
				},
			}
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			desired := current.DeepCopy()
			mutate(&desired.Status)
			require.Error(t, ApplyDebugSessionStatus(context.Background(), fakeClient, desired))
			require.Error(t, PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, current.DeepCopy(), mutate))
		})
	}
}

func TestStatusHelpersFreezePartialBindingSpec(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "partial-binding", Namespace: "default"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedBindingSpec: &apiextensionsv1.JSON{Raw: []byte(`{"clusters":["cluster"]}`)},
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	desired.Status.ResolvedBindingSpec = nil
	require.ErrorContains(t, ApplyDebugSessionStatus(context.Background(), fakeClient, desired), "binding snapshot")
	require.ErrorContains(t, PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, current.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.ResolvedBindingSpec = nil
	}), "binding snapshot")
}

func TestStatusHelpersFreezePodSnapshotAfterTemplatePersistence(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "pod-snapshot", Namespace: "default"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{},
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	desired.Status.ResolvedPodTemplate = &apiextensionsv1.JSON{Raw: []byte(`{"spec":{}}`)}
	require.ErrorContains(t, ApplyDebugSessionStatus(context.Background(), fakeClient, desired), "pod-template snapshot")
	require.ErrorContains(t, PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, current.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.ResolvedPodTemplate = &apiextensionsv1.JSON{Raw: []byte(`{"spec":{}}`)}
	}), "pod-template snapshot")
}

func TestPatchDebugSessionStatusWithOptimisticLockCannotRenewAtExpiry(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	expiredAt := metav1.NewTime(time.Now().Add(-time.Second).Truncate(time.Second))
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-renewal", Namespace: "default", ResourceVersion: "1"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: &expiredAt,
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()

	err := PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, session.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		renewed := metav1.NewTime(expiredAt.Add(time.Hour))
		status.ExpiresAt = &renewed
		status.RenewalCount++
	})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired active session")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, fakeClient.Get(context.Background(), types.NamespacedName{Name: session.Name, Namespace: session.Namespace}, &stored))
	require.NotNil(t, stored.Status.ExpiresAt)
	assert.True(t, stored.Status.ExpiresAt.Equal(&expiredAt))
}

func TestPatchDebugSessionStatusRejectsMissingExpiryResurrection(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "missing-expiry", Namespace: "default", ResourceVersion: "1"},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()

	err := PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, session.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
		status.ExpiresAt = &expiresAt
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must become terminal")

	err = PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, session.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.State = breakglassv1alpha1.DebugSessionStateFailed
	})
	require.NoError(t, err)
}

func TestApplyDebugSessionStatusRejectsMissingExpiryResurrection(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "missing-expiry-apply", Namespace: "default"},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	future := metav1.NewTime(time.Now().Add(time.Hour))
	desired.Status.ExpiresAt = &future

	err := ApplyDebugSessionStatus(context.Background(), fakeClient, desired)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must become terminal")
}

func TestApplyDebugSessionStatusRejectsRejectedResurrection(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	current := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "rejected-apply", Namespace: "default"},
		Status:     breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateRejected},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := current.DeepCopy()
	desired.Status.State = breakglassv1alpha1.DebugSessionStateActive
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	desired.Status.ExpiresAt = &expiresAt

	err := ApplyDebugSessionStatus(context.Background(), fakeClient, desired)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "terminal state")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, fakeClient.Get(context.Background(), client.ObjectKeyFromObject(current), &stored))
	assert.Equal(t, breakglassv1alpha1.DebugSessionStateRejected, stored.Status.State)
}

func TestApplyDebugSessionStatusRejectsJoinLeaveAfterExpiry(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	expired := metav1.NewTime(time.Now().Add(-time.Minute))
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-join-leave", Namespace: "default"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: &expired,
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	desired := session.DeepCopy()
	desired.Status.Message = "participant left"
	err := ApplyDebugSessionStatus(context.Background(), fakeClient, desired)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired active session")

	terminal := session.DeepCopy()
	terminal.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
	require.NoError(t, ApplyDebugSessionStatus(context.Background(), fakeClient, terminal))
}

func TestApplyDebugSessionStatusRecordsExpiredPreparedOutcome(t *testing.T) {
	for _, idle := range []bool{false, true} {
		for _, outcome := range []breakglassv1alpha1.KubectlDebugOperationState{breakglassv1alpha1.KubectlDebugOperationFailed, breakglassv1alpha1.KubectlDebugOperationUnknown, breakglassv1alpha1.KubectlDebugOperationCompleted} {
			t.Run(fmt.Sprintf("idle=%t/%s", idle, outcome), func(t *testing.T) {
				scheme := runtime.NewScheme()
				require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
				expired := metav1.NewTime(time.Now().Add(-time.Minute))
				if idle {
					expired = metav1.NewTime(time.Now().Add(time.Hour))
				}
				preparedAt := metav1.Now()
				current := &breakglassv1alpha1.DebugSession{
					ObjectMeta: metav1.ObjectMeta{Name: "expired-operation", Namespace: "default"},
					Spec: breakglassv1alpha1.DebugSessionSpec{
						Cluster:     "cluster",
						TemplateRef: "template",
						RequestedBy: "user@example.com",
					},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State:     breakglassv1alpha1.DebugSessionStateActive,
						ExpiresAt: &expired,
						KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{{
							ID:    "operation",
							Kind:  "ephemeral-container",
							State: breakglassv1alpha1.KubectlDebugOperationPrepared,
							TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
								Namespace: "default", Name: "target", UID: "target-uid",
							},
							EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
								Name: "debugger", Image: "busybox", ContainerDigest: "digest", SecurityContextDigest: "security",
							},
							RequestedBy: "user@example.com", PreparedAt: preparedAt,
						}}},
					},
				}
				if idle {
					activity := metav1.NewTime(time.Now().Add(-2 * time.Minute))
					current.Status.LastActivity = &activity
					current.Status.ResolvedTemplate = &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "1m"}}
				}
				fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(current).
					WithStatusSubresource(current).Build()
				stored := &breakglassv1alpha1.DebugSession{}
				require.NoError(t, fakeClient.Get(context.Background(), client.ObjectKeyFromObject(current), stored))
				old := stored.DeepCopy()
				desired := stored.DeepCopy()
				completedAt := metav1.Now()
				desired.Status.KubectlDebugStatus.Operations[0].State = outcome
				desired.Status.KubectlDebugStatus.Operations[0].CompletedAt = &completedAt
				desired.Status.KubectlDebugStatus.Operations[0].Message = "expired before target write"
				require.True(t, breakglassv1alpha1.AllowsExpiredActiveEphemeralOperationOutcome(old.Status, desired.Status, time.Now()))

				require.NoError(t, ApplyDebugSessionStatus(context.Background(), fakeClient, desired))
				_, err := (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, desired)
				require.NoError(t, err)

				invalid := desired.DeepCopy()
				invalid.Status.Message = "unrelated status change"
				_, err = (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, invalid)
				require.Error(t, err)

				for _, alter := range []func(*breakglassv1alpha1.DebugSessionStatus){
					func(status *breakglassv1alpha1.DebugSessionStatus) {
						status.AllowedPods = []breakglassv1alpha1.AllowedPodRef{{Name: "grant"}}
					},
					func(status *breakglassv1alpha1.DebugSessionStatus) { status.ActivityCount++ },
					func(status *breakglassv1alpha1.DebugSessionStatus) {
						next := metav1.NewTime(time.Now())
						status.LastActivity = &next
					},
					func(status *breakglassv1alpha1.DebugSessionStatus) {
						status.ExpiresAt = &metav1.Time{Time: time.Now().Add(2 * time.Hour)}
						status.RenewalCount++
					},
					func(status *breakglassv1alpha1.DebugSessionStatus) {
						status.KubectlDebugStatus.EphemeralContainersInjected = []breakglassv1alpha1.EphemeralContainerRef{{PodName: "grant"}}
					},
				} {
					invalid := desired.DeepCopy()
					alter(&invalid.Status)
					require.False(t, breakglassv1alpha1.AllowsExpiredActiveEphemeralOperationOutcome(old.Status, invalid.Status, time.Now()))
					require.Error(t, validateDebugSessionStatusMutation(old.Status, invalid.Status, time.Now()))
					_, err := (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, invalid)
					require.Error(t, err)
				}
			})
		}
	}
}

func TestDebugSessionValidateUpdatePreparedOperationCompleteness(t *testing.T) {
	preparedAt := metav1.Now()
	valid := breakglassv1alpha1.KubectlDebugOperation{
		ID:    "operation",
		Kind:  "ephemeral-container",
		State: breakglassv1alpha1.KubectlDebugOperationPrepared,
		TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
			Namespace: "default", Name: "target", UID: types.UID("target-uid"),
		},
		EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
			Name: "debugger", Image: "busybox", ContainerDigest: "container-digest", SecurityContextDigest: "security-digest",
		},
		RequestedBy: "operator@example.com", PreparedAt: preparedAt,
	}
	newSession := func(operation breakglassv1alpha1.KubectlDebugOperation) (*breakglassv1alpha1.DebugSession, *breakglassv1alpha1.DebugSession) {
		expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
		old := &breakglassv1alpha1.DebugSession{Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster", TemplateRef: "template", RequestedBy: "operator@example.com"}, Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expiresAt, KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{}}}
		newObj := old.DeepCopy()
		newObj.Status.KubectlDebugStatus.Operations = []breakglassv1alpha1.KubectlDebugOperation{operation}
		return old, newObj
	}
	tests := []struct {
		name   string
		mutate func(*breakglassv1alpha1.KubectlDebugOperation)
	}{
		{name: "unsupported kind", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.Kind = "pod-copy" }},
		{name: "missing target namespace", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.TargetPod.Namespace = "" }},
		{name: "dotted target namespace", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) {
			operation.TargetPod.Namespace = "invalid.namespace"
		}},
		{name: "overlong target namespace", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) {
			operation.TargetPod.Namespace = strings.Repeat("a", 64)
		}},
		{name: "missing target name", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.TargetPod.Name = "" }},
		{name: "missing target UID", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.TargetPod.UID = "" }},
		{name: "missing container name", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.EphemeralContainer.Name = "" }},
		{name: "missing image", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.EphemeralContainer.Image = "" }},
		{name: "missing container digest", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) {
			operation.EphemeralContainer.ContainerDigest = ""
		}},
		{name: "missing security digest", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) {
			operation.EphemeralContainer.SecurityContextDigest = ""
		}},
		{name: "missing actor", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.RequestedBy = "" }},
		{name: "missing prepared timestamp", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.PreparedAt = metav1.Time{} }},
		{name: "terminal completion metadata", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) {
			completedAt := metav1.Now()
			operation.CompletedAt = &completedAt
		}},
		{name: "terminal message metadata", mutate: func(operation *breakglassv1alpha1.KubectlDebugOperation) { operation.Message = "completed" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			operation := valid
			test.mutate(&operation)
			old, newObj := newSession(operation)
			_, err := (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, newObj)
			require.Error(t, err)
		})
	}
	_, unchanged := newSession(breakglassv1alpha1.KubectlDebugOperation{ID: "legacy", State: breakglassv1alpha1.KubectlDebugOperationPrepared})
	old := unchanged.DeepCopy()
	unchanged.Status.Message = "legacy operation retained"
	_, err := (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, unchanged)
	require.NoError(t, err)
	old, accepted := newSession(valid)
	_, err = (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), old, accepted)
	require.NoError(t, err)
}

func TestApplyDebugSessionStatusRejectsStaleFullSnapshot(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	live := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "stale-apply", Namespace: "default", ResourceVersion: "2"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:   breakglassv1alpha1.DebugSessionStateActive,
			Message: "newer controller update",
		},
	}
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(live).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	stale := live.DeepCopy()
	stale.ResourceVersion = "1"
	stale.Status.Message = "stale snapshot"

	err := ApplyDebugSessionStatus(context.Background(), fakeClient, stale)
	require.Error(t, err)
	assert.True(t, apierrors.IsConflict(err))
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, fakeClient.Get(context.Background(), client.ObjectKeyFromObject(live), &stored))
	assert.Equal(t, "newer controller update", stored.Status.Message)
}

func TestPatchDebugSessionStatusWithOptimisticLockLeavesInputUnchangedOnConflict(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))

	live := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "debug-session",
			Namespace:       "default",
			ResourceVersion: "2",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			Message: "live",
		},
	}
	stale := live.DeepCopy()
	stale.ResourceVersion = "1"
	stale.Status.Message = "stale"

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(live).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()

	err := PatchDebugSessionStatusWithOptimisticLock(context.Background(), fakeClient, stale, func(status *breakglassv1alpha1.DebugSessionStatus) {
		status.Message = "mutated"
	})

	require.Error(t, err)
	assert.True(t, apierrors.IsConflict(err))
	assert.Equal(t, "stale", stale.Status.Message)

	var fetched breakglassv1alpha1.DebugSession
	require.NoError(t, fakeClient.Get(context.Background(), types.NamespacedName{Name: "debug-session", Namespace: "default"}, &fetched))
	assert.Equal(t, "live", fetched.Status.Message)
}

func TestTerminalStatusRetriesPreserveLiveRetention(t *testing.T) {
	for _, mode := range []string{"apply", "patch"} {
		for _, unset := range []string{"nil", "zero"} {
			t.Run(mode+"/"+unset, func(t *testing.T) {
				scheme := runtime.NewScheme()
				require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
				deadline := metav1.NewTime(time.Now().Add(time.Hour).Truncate(time.Second))
				session := &breakglassv1alpha1.DebugSession{
					ObjectMeta: metav1.ObjectMeta{Name: "retained", Namespace: "default", UID: "retained-uid"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateTerminated, RetainedUntil: &deadline,
						ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{RetainFor: "2h"}},
					},
				}
				hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).Build()
				for range 2 {
					require.NoError(t, hub.Get(t.Context(), client.ObjectKeyFromObject(session), session))
					mutate := func(status *breakglassv1alpha1.DebugSessionStatus) {
						status.RetainedUntil = nil
						if unset == "zero" {
							status.RetainedUntil = &metav1.Time{}
						}
					}
					if mode == "apply" {
						mutate(&session.Status)
						require.NoError(t, ApplyDebugSessionStatus(t.Context(), hub, session))
					} else {
						require.NoError(t, PatchDebugSessionStatusWithOptimisticLock(t.Context(), hub, session, mutate))
					}
					require.NoError(t, hub.Get(t.Context(), client.ObjectKeyFromObject(session), session))
					require.Equal(t, &deadline, session.Status.RetainedUntil)
				}
			})
		}
	}
}

func TestDebugSessionLifecycleStatusGuardsPreserveLiveObject(t *testing.T) {
	for _, name := range []string{"activity count", "activity timestamp", "retention timestamp", "nonterminal retention", "idle expired"} {
		t.Run(name, func(t *testing.T) {
			now := metav1.NewTime(time.Now().Add(-time.Hour))
			future := metav1.NewTime(time.Now().Add(time.Hour))
			session := &breakglassv1alpha1.DebugSession{ObjectMeta: metav1.ObjectMeta{Name: "guard", Namespace: "default", UID: "guard-uid"}, Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future, LastActivity: &now, ActivityCount: 2}}
			if name == "retention timestamp" {
				session.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
				session.Status.RetainedUntil = &future
			}

			if name == "idle expired" {
				session.Status.ResolvedTemplate = &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "1m"}}
			}
			scheme := runtime.NewScheme()
			require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).Build()
			require.NoError(t, hub.Get(context.Background(), client.ObjectKeyFromObject(session), session))
			desired := session.DeepCopy()
			switch name {
			case "activity count":
				desired.Status.ActivityCount--
			case "activity timestamp":
				desired.Status.LastActivity = nil
			case "retention timestamp":
				desired.Status.RetainedUntil = &now
			case "nonterminal retention":
				desired.Status.RetainedUntil = &future
			case "idle expired":
				desired.Status.Message = "continue"
			}
			requestedStatus := desired.Status
			if name == "activity count" || name == "activity timestamp" {
				require.NoError(t, ApplyDebugSessionStatus(context.Background(), hub, desired))
				require.NoError(t, hub.Get(context.Background(), client.ObjectKeyFromObject(session), session))
				require.Error(t, PatchDebugSessionStatusWithOptimisticLock(context.Background(), hub, session.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) { *status = requestedStatus }))
			} else {
				require.Error(t, ApplyDebugSessionStatus(context.Background(), hub, desired))
				require.Error(t, PatchDebugSessionStatusWithOptimisticLock(context.Background(), hub, session.DeepCopy(), func(status *breakglassv1alpha1.DebugSessionStatus) { *status = requestedStatus }))
			}
			var stored breakglassv1alpha1.DebugSession
			require.NoError(t, hub.Get(context.Background(), client.ObjectKeyFromObject(session), &stored))
			require.Equal(t, session.Status, stored.Status)
		})
	}
}
