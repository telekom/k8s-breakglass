// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestAuxiliaryLostCreateResponseRemainsUnresolved(t *testing.T) {
	for _, tc := range []struct {
		name       string
		additional bool
		disappears bool
	}{
		{name: "primary-present"},
		{name: "primary-disappeared", disappears: true},
		{name: "additional-present", additional: true},
		{name: "additional-disappeared", additional: true, disappears: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "hub", UID: "session-uid"},
			}
			documents := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: interrupted\n"
			if tc.additional {
				documents = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: first\n---\n" + documents
			}
			template := &breakglassv1alpha1.DebugSessionTemplateSpec{
				RequiredAuxiliaryResourceCategories: []string{"required"},
				AuxiliaryResources: []breakglassv1alpha1.AuxiliaryResource{{
					Name: "fixture", Category: "required", DeleteAfter: ptrBool(true),
					FailurePolicy:  breakglassv1alpha1.AuxiliaryResourceFailurePolicyFail,
					TemplateString: documents,
				}},
			}
			session.Status.ResolvedTemplate = template.DeepCopy()
			creates := 0
			applies := 0
			target := fake.NewClientBuilder().WithScheme(testScheme()).WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if obj.GetName() == "first" {
						obj.SetUID("first-uid")
						return c.Create(ctx, obj, opts...)
					}
					creates++
					require.Len(t, session.Status.AuxiliaryResourceStatuses, 1)
					status := session.Status.AuxiliaryResourceStatuses[0]
					if tc.additional {
						require.Len(t, status.AdditionalResources, 1)
						require.NotEmpty(t, status.AdditionalResources[0].CreateOperationID)
						require.Empty(t, status.AdditionalResources[0].UID)
					} else {
						require.NotEmpty(t, status.CreateOperationID)
						require.Empty(t, status.UID)
					}
					created := obj.DeepCopyObject().(client.Object)
					created.SetUID("created-uid")
					require.NoError(t, c.Create(ctx, created, opts...))
					return apierrors.NewTimeoutError("response lost", 1)
				},
				Apply: func(context.Context, client.WithWatch, runtime.ApplyConfiguration, ...client.ApplyOption) error {
					applies++
					return nil
				},
			}).Build()
			manager := newTestAuxiliaryResourceManager()
			persist := func(status breakglassv1alpha1.AuxiliaryResourceStatus) error {
				session.Status.AuxiliaryResourceStatuses = mergeAuxiliaryStatuses(session.Status.AuxiliaryResourceStatuses, []breakglassv1alpha1.AuxiliaryResourceStatus{status})
				return nil
			}
			deploy := func() error {
				statuses, err := manager.DeployAuxiliaryResourcesForPhaseWithFenceAndPersist(ctx, session, template, nil, target, "target", true, nil, persist)
				session.Status.AuxiliaryResourceStatuses = mergeAuxiliaryStatuses(session.Status.AuxiliaryResourceStatuses, statuses)
				return err
			}
			require.ErrorContains(t, deploy(), "creation outcome is unresolved")
			live := &unstructured.Unstructured{}
			live.SetAPIVersion("v1")
			live.SetKind("ConfigMap")
			key := client.ObjectKey{Name: "interrupted", Namespace: "target"}
			require.NoError(t, target.Get(ctx, key, live))
			require.Equal(t, "created-uid", string(live.GetUID()))
			require.ErrorContains(t, deploy(), "creation outcome is unresolved")
			if tc.disappears {
				require.NoError(t, target.Delete(ctx, live))
				template.AuxiliaryResources[0].TemplateString += "data:\n  version: changed\n"
				require.ErrorContains(t, deploy(), "creation outcome is unresolved")
			}
			require.Equal(t, 1, creates, "an ambiguous prior create must not be reissued")
			require.Zero(t, applies)
			status := session.Status.AuxiliaryResourceStatuses[0]
			if tc.additional {
				require.Equal(t, "first-uid", status.UID)
				require.Len(t, status.AdditionalResources, 1)
				require.Empty(t, status.AdditionalResources[0].UID)
				require.NotEmpty(t, status.AdditionalResources[0].CreateOperationID)
			} else {
				require.Empty(t, status.UID)
				require.NotEmpty(t, status.CreateOperationID)
			}
			require.Error(t, manager.CleanupAuxiliaryResources(ctx, session, target))
			if !tc.disappears {
				require.NoError(t, target.Get(ctx, key, live))
				require.Equal(t, "created-uid", string(live.GetUID()))
			}
		})
	}
}
