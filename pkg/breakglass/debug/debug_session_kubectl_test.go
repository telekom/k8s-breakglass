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

package debug

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	webhookv1alpha1 "github.com/telekom/k8s-breakglass/internal/webhook/v1alpha1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
)

func stalePreparedAt() metav1.Time {
	return metav1.NewTime(time.Now().Add(-ephemeralOperationRecoveryGrace - time.Second))
}

func newTestKubectlDebugHandler(client ctrlclient.Client, provider ClientProviderInterface) *KubectlDebugHandler {
	return NewKubectlDebugHandler(client, provider).withIdentity(debugSessionReadIdentity{legacyAllowed: true})
}

func newTestKubectlDebugHandlerWithReader(client ctrlclient.Client, reader ctrlclient.Reader, provider ClientProviderInterface) *KubectlDebugHandler {
	return NewKubectlDebugHandlerWithReader(client, reader, provider).withIdentity(debugSessionReadIdentity{legacyAllowed: true})
}

// mockClientProvider is a test implementation of ClientProviderInterface
type mockClientProvider struct {
	clients       map[string]ctrlclient.Client
	err           error
	configured    *breakglassv1alpha1.ClusterConfig
	events        *[]string
	validateCalls int
	validateErrAt int
	validateErr   error
}

type timedOutDebugSessionReader struct {
	t *testing.T
	ctrlclient.Reader
	blockWhen <-chan struct{}
	blocked   chan struct{}
	once      sync.Once
}

func (r *timedOutDebugSessionReader) Get(ctx context.Context, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
	select {
	case <-r.blockWhen:
		r.once.Do(func() { close(r.blocked) })
		deadline, bounded := ctx.Deadline()
		require.True(r.t, bounded, "post-mutation reads must have a deadline")
		require.NoError(r.t, ctx.Err(), "request cancellation must not cancel outcome persistence")
		remaining := time.Until(deadline)
		require.Positive(r.t, remaining)
		require.LessOrEqual(r.t, remaining, orphanCleanupTimeout)
		return context.DeadlineExceeded
	default:
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (m *mockClientProvider) GetClient(_ context.Context, clusterName string) (ctrlclient.Client, error) {
	if m.err != nil {
		return nil, m.err
	}
	if client, ok := m.clients[clusterName]; ok {
		return client, nil
	}
	return nil, nil
}

func (m *mockClientProvider) GetClientForPrivilegedOperation(ctx context.Context, clusterName string) (ctrlclient.Client, *breakglassv1alpha1.ClusterConfig, error) {
	targetClient, err := m.GetClient(ctx, clusterName)
	if err != nil {
		return nil, nil, err
	}
	configured := m.configured
	if configured == nil {
		configured = &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{Name: clusterName, Namespace: "default", UID: types.UID(clusterName + "-uid")},
		}
	}
	return targetClient, configured.DeepCopy(), nil
}

func (m *mockClientProvider) ValidatePrivilegedOperationClusterConfig(_ context.Context, _ *breakglassv1alpha1.ClusterConfig) error {
	m.validateCalls++
	if m.events != nil {
		*m.events = append(*m.events, "validate-cluster-config")
	}
	if m.validateErr != nil && (m.validateErrAt == 0 || m.validateCalls == m.validateErrAt) {
		return m.validateErr
	}
	return nil
}

func newKubectlTestScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = breakglassv1alpha1.AddToScheme(scheme)
	return scheme
}

func TestKubectlDebugHandler_ValidateEphemeralContainerRequest(t *testing.T) {
	scheme := newKubectlTestScheme()

	tests := []struct {
		name         string
		session      *breakglassv1alpha1.DebugSession
		namespace    string
		podName      string
		image        string
		capabilities []string
		runAsNonRoot bool
		privileged   bool
		expectError  bool
		errorContain string
		wantHTTP     int
	}{
		{
			name: "valid request",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:       true,
								AllowedImages: []string{"busybox:*", "alpine:*"},
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			capabilities: nil,
			runAsNonRoot: false,
			expectError:  false,
		},
		{
			name: "no resolved template",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			expectError:  true,
			errorContain: "no resolved template",
			wantHTTP:     http.StatusBadRequest,
		},
		{
			name: "ephemeral containers not configured",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: nil,
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			expectError:  true,
			errorContain: "ephemeral containers not configured",
			wantHTTP:     http.StatusBadRequest,
		},
		{
			name: "ephemeral containers disabled",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled: false,
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			expectError:  true,
			errorContain: "not enabled",
			wantHTTP:     http.StatusBadRequest,
		},
		{
			name: "namespace denied",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:          true,
								DeniedNamespaces: &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"kube-system", "kube-*"}},
							},
						},
					},
				},
			},
			namespace:    "kube-system",
			podName:      "test-pod",
			image:        "busybox:latest",
			expectError:  true,
			errorContain: "namespace kube-system is not allowed",
			wantHTTP:     http.StatusForbidden,
		},
		{
			name: "image not allowed",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:       true,
								AllowedImages: []string{"busybox:*"},
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "malicious:latest",
			expectError:  true,
			errorContain: "image malicious:latest is not in the allowed list",
			wantHTTP:     http.StatusForbidden,
		},
		{
			name: "requires image digest",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:            true,
								RequireImageDigest: true,
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			expectError:  true,
			errorContain: "must use @sha256: digest",
			wantHTTP:     http.StatusForbidden,
		},
		{
			name: "valid with image digest",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:            true,
								RequireImageDigest: true,
							},
						},
					},
				},
			},
			namespace:   "default",
			podName:     "test-pod",
			image:       "busybox@sha256:abc123def456",
			expectError: false,
		},
		{
			name: "capability not allowed",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:         true,
								MaxCapabilities: []string{"NET_ADMIN"},
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			capabilities: []string{"SYS_ADMIN"},
			expectError:  true,
			errorContain: "capability SYS_ADMIN is not allowed",
			wantHTTP:     http.StatusForbidden,
		},
		{
			name: "requires non-root",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:        true,
								RequireNonRoot: true,
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			runAsNonRoot: false,
			expectError:  true,
			errorContain: "must run as non-root",
			wantHTTP:     http.StatusForbidden,
		},
		{
			name: "privileged denied unless explicitly allowed",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:         true,
								AllowPrivileged: false,
							},
						},
					},
				},
			},
			namespace:    "default",
			podName:      "test-pod",
			image:        "busybox:latest",
			privileged:   true,
			expectError:  true,
			errorContain: "privileged ephemeral containers are not allowed",
			wantHTTP:     http.StatusForbidden,
		},
		{
			name: "privileged allowed when configured",
			session: &breakglassv1alpha1.DebugSession{
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
							EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
								Enabled:         true,
								AllowPrivileged: true,
							},
						},
					},
				},
			},
			namespace:   "default",
			podName:     "test-pod",
			image:       "busybox:latest",
			privileged:  true,
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := fake.NewClientBuilder().WithScheme(scheme).Build()
			handler := newTestKubectlDebugHandler(client, nil)

			err := handler.ValidateEphemeralContainerRequest(
				context.Background(),
				tt.session,
				tt.namespace,
				tt.podName,
				tt.image,
				tt.capabilities,
				tt.runAsNonRoot,
				tt.privileged,
			)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorContain)
				assert.Equal(t, tt.wantHTTP, kubectlDebugOperationHTTPStatus(err))
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestKubectlDebugHandler_ValidateEphemeralContainerRequestNamespaceSelectors(t *testing.T) {
	scheme := newKubectlTestScheme()

	session := &breakglassv1alpha1.DebugSession{
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
						Enabled: true,
					},
				},
			},
		},
	}
	prodNamespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "production",
			Labels: map[string]string{"env": "prod"},
		},
	}

	tests := []struct {
		name             string
		allowed          *breakglassv1alpha1.NamespaceFilter
		denied           *breakglassv1alpha1.NamespaceFilter
		targetObjects    []ctrlclient.Object
		expectError      bool
		expectedErrorMsg string
		wantHTTP         int
	}{
		{
			name: "allowed selector matches namespace labels",
			allowed: &breakglassv1alpha1.NamespaceFilter{
				SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
					{MatchLabels: map[string]string{"env": "prod"}},
				},
			},
			targetObjects: []ctrlclient.Object{prodNamespace},
		},
		{
			name: "allowed selector blocks non matching namespace labels",
			allowed: &breakglassv1alpha1.NamespaceFilter{
				SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
					{MatchLabels: map[string]string{"env": "staging"}},
				},
			},
			targetObjects:    []ctrlclient.Object{prodNamespace},
			expectError:      true,
			expectedErrorMsg: "namespace production is not allowed",
			wantHTTP:         http.StatusForbidden,
		},
		{
			name: "denied selector blocks matching namespace labels",
			denied: &breakglassv1alpha1.NamespaceFilter{
				SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
					{MatchLabels: map[string]string{"env": "prod"}},
				},
			},
			targetObjects:    []ctrlclient.Object{prodNamespace},
			expectError:      true,
			expectedErrorMsg: "namespace production is not allowed",
			wantHTTP:         http.StatusForbidden,
		},
		{
			name: "selector lookup treats missing namespace as request error",
			allowed: &breakglassv1alpha1.NamespaceFilter{
				SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
					{MatchLabels: map[string]string{"env": "prod"}},
				},
			},
			expectError:      true,
			expectedErrorMsg: "namespace production not found",
			wantHTTP:         http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testSession := session.DeepCopy()
			testSession.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.AllowedNamespaces = tt.allowed
			testSession.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.DeniedNamespaces = tt.denied

			targetClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(tt.targetObjects...).
				Build()
			hubClient := fake.NewClientBuilder().WithScheme(scheme).Build()
			handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
				clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
			})

			err := handler.ValidateEphemeralContainerRequest(
				context.Background(),
				testSession,
				"production",
				"test-pod",
				"busybox:latest",
				nil,
				false,
				false,
			)

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.expectedErrorMsg)
				assert.Equal(t, tt.wantHTTP, kubectlDebugOperationHTTPStatus(err))
			} else {
				require.NoError(t, err)
			}
		})
	}

	t.Run("selector lookup uses handler client when provider is nil", func(t *testing.T) {
		testSession := session.DeepCopy()
		testSession.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.AllowedNamespaces = &breakglassv1alpha1.NamespaceFilter{
			SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
				{MatchLabels: map[string]string{"env": "prod"}},
			},
		}

		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(prodNamespace).
			Build()
		handler := newTestKubectlDebugHandler(hubClient, nil)

		err := handler.ValidateEphemeralContainerRequest(
			context.Background(),
			testSession,
			"production",
			"test-pod",
			"busybox:latest",
			nil,
			false,
			false,
		)

		require.NoError(t, err)
	})
}

func TestKubectlDebugHandler_ValidateEphemeralContainerRequestBindingNamespaceFilter(t *testing.T) {
	session := &breakglassv1alpha1.DebugSession{
		Spec: breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{Enabled: true},
				},
			},
			ResolvedBindingSpec: &apiextensionsv1.JSON{Raw: []byte(`{"kubectlDebugTargetNamespaces":{"ephemeralContainers":{"patterns":["tenant-*"]}}}`)},
		},
	}
	targetClient := fake.NewClientBuilder().
		WithScheme(newKubectlTestScheme()).
		WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production"}}).
		Build()
	handler := newTestKubectlDebugHandler(fake.NewClientBuilder().WithScheme(newKubectlTestScheme()).Build(), &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	err := handler.ValidateEphemeralContainerRequest(
		context.Background(), session, "production", "app", "busybox:latest", nil, false, false,
	)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "namespace production is not allowed")
	assert.Equal(t, http.StatusForbidden, kubectlDebugOperationHTTPStatus(err))
}

func TestResolvedKubectlDebugTargetNamespaceFilterRejectsInvalidSnapshot(t *testing.T) {
	for _, operation := range []string{"ephemeralContainers", "podCopy"} {
		for _, filter := range []string{
			`{"selectorTerms":[{}]}`,
			`{"selectorTerms":[{"matchExpressions":[{"key":"team","operator":"In"}]}]}`,
			`{"selectorTerms":[{"matchExpressions":[{"key":"team","operator":"Exists","values":["payments"]}]}]}`,
		} {
			t.Run(operation+"/"+filter, func(t *testing.T) {
				ds := &breakglassv1alpha1.DebugSession{Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedBindingSpec: &apiextensionsv1.JSON{
						Raw: []byte(fmt.Sprintf(`{"kubectlDebugTargetNamespaces":{"%s":%s}}`, operation, filter)),
					},
				}}
				_, err := resolvedKubectlDebugTargetNamespaceFilter(ds, operation)
				require.Error(t, err)
			})
		}
	}
}

func TestKubectlDebugHandler_isNamespaceAllowed(t *testing.T) {
	handler := &KubectlDebugHandler{}

	tests := []struct {
		name      string
		namespace string
		allowed   *breakglassv1alpha1.NamespaceFilter
		denied    *breakglassv1alpha1.NamespaceFilter
		expected  bool
	}{
		{
			name:      "no restrictions",
			namespace: "anything",
			allowed:   nil,
			denied:    nil,
			expected:  true,
		},
		{
			name:      "explicitly denied",
			namespace: "kube-system",
			allowed:   nil,
			denied:    &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"kube-system"}},
			expected:  false,
		},
		{
			name:      "denied by pattern",
			namespace: "kube-public",
			allowed:   nil,
			denied:    &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"kube-*"}},
			expected:  false,
		},
		{
			name:      "allowed list only - match",
			namespace: "default",
			allowed:   &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"default", "app-*"}},
			denied:    nil,
			expected:  true,
		},
		{
			name:      "allowed list only - no match",
			namespace: "other",
			allowed:   &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"default", "app-*"}},
			denied:    nil,
			expected:  false,
		},
		{
			name:      "allowed by pattern",
			namespace: "app-frontend",
			allowed:   &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"default", "app-*"}},
			denied:    nil,
			expected:  true,
		},
		{
			name:      "denied takes precedence",
			namespace: "app-secret",
			allowed:   &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"app-*"}},
			denied:    &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"app-secret"}},
			expected:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := handler.isNamespaceAllowed(tt.namespace, tt.allowed, tt.denied)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestKubectlDebugHandler_isImageAllowed(t *testing.T) {
	handler := &KubectlDebugHandler{}

	tests := []struct {
		name     string
		image    string
		allowed  []string
		expected bool
	}{
		{
			name:     "no restrictions",
			image:    "anything:latest",
			allowed:  nil,
			expected: true,
		},
		{
			name:     "exact match",
			image:    "busybox:latest",
			allowed:  []string{"busybox:latest"},
			expected: true,
		},
		{
			name:     "exact entry does not allow longer prefix",
			image:    "registry.example.com/debug:1.0.0-backdoored",
			allowed:  []string{"registry.example.com/debug:1.0.0"},
			expected: false,
		},
		{
			name:     "wildcard match",
			image:    "busybox:1.35",
			allowed:  []string{"busybox:*"},
			expected: true,
		},
		{
			name:     "prefix match",
			image:    "gcr.io/myproject/myimage:v1",
			allowed:  []string{"gcr.io/myproject/*"},
			expected: true,
		},
		{
			name:     "no match",
			image:    "malicious:latest",
			allowed:  []string{"busybox:*", "alpine:*"},
			expected: false,
		},
		{
			name:     "digest pattern match",
			image:    "busybox@sha256:abc123",
			allowed:  []string{"busybox@sha256:*"},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := handler.isImageAllowed(tt.image, tt.allowed)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestKubectlDebugHandler_DigestGlobSuffixEnforced(t *testing.T) {
	handler := &KubectlDebugHandler{}
	digest := strings.Repeat("b", 64)
	matchingDigest := strings.Repeat("b", 60) + "aaaa"
	pattern := "busybox@sha256:*aaaa"

	assert.False(t, handler.isImageAllowed("busybox@sha256:"+digest, []string{pattern}))
	assert.True(t, handler.isImageAllowed("busybox@sha256:"+matchingDigest, []string{pattern}))
	assert.True(t, handler.isImageAllowed("busybox@sha256:"+digest, []string{"busybox@sha256:*"}))
	assert.True(t, handler.isImageAllowed("busybox@sha256:"+digest, []string{"busybox@sha256:" + digest}))
}

func TestKubectlDebugHandler_hasImageDigest(t *testing.T) {
	handler := &KubectlDebugHandler{}

	tests := []struct {
		name     string
		image    string
		expected bool
	}{
		{
			name:     "tag only",
			image:    "busybox:latest",
			expected: false,
		},
		{
			name:     "sha256 digest",
			image:    "busybox@sha256:abc123def456",
			expected: true,
		},
		{
			name:     "no tag or digest",
			image:    "busybox",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := handler.hasImageDigest(tt.image)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestKubectlDebugHandler_isCapabilityAllowed(t *testing.T) {
	handler := &KubectlDebugHandler{}

	tests := []struct {
		name     string
		cap      string
		maxCaps  []string
		expected bool
	}{
		{
			name:     "no restrictions",
			cap:      "SYS_ADMIN",
			maxCaps:  nil,
			expected: true,
		},
		{
			name:     "allowed",
			cap:      "NET_ADMIN",
			maxCaps:  []string{"NET_ADMIN", "SYS_PTRACE"},
			expected: true,
		},
		{
			name:     "not allowed",
			cap:      "SYS_ADMIN",
			maxCaps:  []string{"NET_ADMIN"},
			expected: false,
		},
		{
			name:     "case insensitive",
			cap:      "net_admin",
			maxCaps:  []string{"NET_ADMIN"},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := handler.isCapabilityAllowed(tt.cap, tt.maxCaps)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSanitizeLabel(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "valid label",
			input:    "valid-label_123",
			expected: "valid-label_123",
		},
		{
			name:     "email address",
			input:    "user@example.com",
			expected: "user_example.com",
		},
		{
			name:     "special characters",
			input:    "my/path:value!",
			expected: "my_path_value_",
		},
		{
			name:     "too long",
			input:    "this-is-a-very-long-label-value-that-exceeds-the-kubernetes-maximum-of-63-characters",
			expected: "this-is-a-very-long-label-value-that-exceeds-the-kubernetes-max",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sanitizeLabel(tt.input)
			assert.Equal(t, tt.expected, result)
			assert.LessOrEqual(t, len(result), 63)
		})
	}
}

func TestKubectlDebugHandler_InjectEphemeralContainer(t *testing.T) {
	scheme := newKubectlTestScheme()

	// Create a test pod
	testPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pod",
			Namespace: "default",
			UID:       "pod-test-uid",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name:  "main",
					Image: "nginx:latest",
				},
			},
		},
	}

	// Create a test session
	testSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-session",
			Namespace: "default",
			UID:       "session-test-uid",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:                "test-cluster",
			RequestedBy:            "subject-123",
			RequestedByEmail:       "operator@example.com",
			IdentityProviderName:   "idp-a",
			IdentityProviderIssuer: "https://idp-a.example",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: func() *metav1.Time {
				at := metav1.NewTime(time.Now().UTC().Add(time.Hour))
				return &at
			}(),
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
						Enabled: true,
					},
				},
			},
		},
	}

	// Create clients
	targetClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testPod).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, subResourceName string, obj ctrlclient.Object, _ ...ctrlclient.SubResourceUpdateOption) error {
				if subResourceName == "ephemeralcontainers" {
					return cl.Update(ctx, obj)
				}
				return cl.SubResource(subResourceName).Update(ctx, obj)
			},
		}).
		Build()

	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testSession).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()

	mockProvider := &mockClientProvider{
		clients: map[string]ctrlclient.Client{
			"test-cluster": targetClient,
		},
	}

	handler := newTestKubectlDebugHandler(hubClient, mockProvider).withIdentity(debugSessionReadIdentity{
		username: "subject-123", email: "operator@example.com", provider: "idp-a", issuer: "https://idp-a.example",
	})

	t.Run("inject ephemeral container", func(t *testing.T) {
		err := handler.InjectEphemeralContainer(
			context.Background(),
			testSession,
			"default",
			"test-pod",
			"debugger",
			"busybox:latest",
			[]string{"sh"},
			nil,
			"subject-123",
		)

		require.NoError(t, err)
		storedPod := &corev1.Pod{}
		require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKey{Name: "test-pod", Namespace: "default"}, storedPod))
		require.Len(t, storedPod.Spec.EphemeralContainers, 1)
		assert.Equal(t, "debugger", storedPod.Spec.EphemeralContainers[0].Name)
		var storedSession breakglassv1alpha1.DebugSession
		require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(testSession), &storedSession))
		operation := storedSession.Status.KubectlDebugStatus.Operations[0]
		assert.Equal(t, "subject-123", operation.RequestedBy)
		assert.Equal(t, "operator@example.com", operation.RequestedByEmail)
		assert.Equal(t, "idp-a", operation.IdentityProviderName)
		assert.Equal(t, "https://idp-a.example", operation.IdentityProviderIssuer)
	})

	t.Run("container already exists", func(t *testing.T) {
		// Add existing ephemeral container to pod
		podWithEC := testPod.DeepCopy()
		podWithEC.Spec.EphemeralContainers = []corev1.EphemeralContainer{
			{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:  "existing",
					Image: "busybox:latest",
				},
			},
		}

		targetClient2 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(podWithEC).
			Build()

		mockProvider2 := &mockClientProvider{
			clients: map[string]ctrlclient.Client{
				"test-cluster": targetClient2,
			},
		}

		handler2 := newTestKubectlDebugHandler(hubClient, mockProvider2).withIdentity(debugSessionReadIdentity{
			username: "subject-123", email: "operator@example.com", provider: "idp-a", issuer: "https://idp-a.example",
		})

		err := handler2.InjectEphemeralContainer(
			context.Background(),
			testSession,
			"default",
			"test-pod",
			"existing", // Same name as existing
			"busybox:latest",
			[]string{"sh"},
			nil,
			"subject-123",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "already exists")
	})
}

func TestKubectlDebugHandler_InjectEphemeralContainerSecurityContextFence(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*breakglassv1alpha1.EphemeralContainersConfig, *corev1.SecurityContext)
		wantError bool
	}{
		{name: "host process", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			value := true
			sc.WindowsOptions = &corev1.WindowsSecurityContextOptions{HostProcess: &value}
		}, wantError: true},
		{name: "privilege escalation", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			value := true
			sc.AllowPrivilegeEscalation = &value
		}, wantError: true},
		{name: "unmasked proc mount", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			value := corev1.UnmaskedProcMount
			sc.ProcMount = &value
		}, wantError: true},
		{name: "unconfined seccomp", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			sc.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}
		}, wantError: true},
		{name: "unconfined apparmor", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			sc.AppArmorProfile = &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}
		}, wantError: true},
		{name: "selinux user", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			sc.SELinuxOptions = &corev1.SELinuxOptions{User: "unconfined_u"}
		}, wantError: true},
		{name: "selinux role", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			sc.SELinuxOptions = &corev1.SELinuxOptions{Role: "unconfined_r"}
		}, wantError: true},
		{name: "unsafe selinux type", configure: func(_ *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			sc.SELinuxOptions = &corev1.SELinuxOptions{Type: "spc_t"}
		}, wantError: true},
		{name: "root user with non-root policy", configure: func(ec *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			ec.RequireNonRoot = true
			nonRoot := true
			user := int64(0)
			sc.RunAsNonRoot = &nonRoot
			sc.RunAsUser = &user
		}, wantError: true},
		{name: "safe fields preserved", configure: func(ec *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			ec.RequireNonRoot = true
			nonRoot := true
			noEscalation := false
			readOnly := true
			defaultProcMount := corev1.DefaultProcMount
			sc.RunAsNonRoot = &nonRoot
			sc.AllowPrivilegeEscalation = &noEscalation
			sc.ReadOnlyRootFilesystem = &readOnly
			sc.ProcMount = &defaultProcMount
			sc.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
			sc.AppArmorProfile = &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeRuntimeDefault}
			sc.SELinuxOptions = &corev1.SELinuxOptions{Type: "container_t"}
		}},
		{name: "privileged policy allows explicit fields", configure: func(ec *breakglassv1alpha1.EphemeralContainersConfig, sc *corev1.SecurityContext) {
			ec.AllowPrivileged = true
			privileged := true
			escalation := true
			procMount := corev1.UnmaskedProcMount
			hostProcess := true
			sc.Privileged = &privileged
			sc.AllowPrivilegeEscalation = &escalation
			sc.ProcMount = &procMount
			sc.WindowsOptions = &corev1.WindowsSecurityContextOptions{HostProcess: &hostProcess}
			sc.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			session := newEphemeralOperationTestSession()
			securityContext := &corev1.SecurityContext{}
			test.configure(session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers, securityContext)
			updates := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
			}).WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
				if name == "ephemeralcontainers" {
					updates++
				}
				return cl.Update(ctx, obj)
			}}).Build()
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})
			err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, securityContext, "test-user@example.com")
			if test.wantError {
				require.Error(t, err)
				var operationErr *kubectlDebugOperationError
				require.ErrorAs(t, err, &operationErr)
				assert.Equal(t, kubectlDebugOperationErrorPolicy, operationErr.kind)
				assert.Zero(t, updates)
			} else {
				require.NoError(t, err)
				assert.Equal(t, 1, updates)
				storedPod := &corev1.Pod{}
				require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKey{Name: "target", Namespace: "default"}, storedPod))
				require.Len(t, storedPod.Spec.EphemeralContainers, 1)
				assert.Equal(t, securityContext, storedPod.Spec.EphemeralContainers[0].SecurityContext)
			}
			stored := &breakglassv1alpha1.DebugSession{}
			require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), stored))
			if test.wantError {
				assert.Nil(t, stored.Status.KubectlDebugStatus)
			}
		})
	}
}

func TestKubectlDebugHandler_InjectEphemeralContainerDefaultsPrivilegeEscalation(t *testing.T) {
	for _, test := range []struct {
		name            string
		requested       *corev1.SecurityContext
		template        *corev1.SecurityContext
		allowPrivileged bool
		podOS           *corev1.PodOS
	}{
		{name: "both contexts omitted", podOS: &corev1.PodOS{Name: corev1.Linux}},
		{name: "request omits field", requested: &corev1.SecurityContext{ReadOnlyRootFilesystem: boolPtr(true)}},
		{name: "template omits field", template: &corev1.SecurityContext{RunAsNonRoot: boolPtr(true)}},
		{name: "privileged policy preserves omission", allowPrivileged: true},
		{name: "Windows pod preserves omitted context", podOS: &corev1.PodOS{Name: corev1.Windows}},
	} {
		t.Run(test.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			session := newEphemeralOperationTestSession()
			session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.SecurityContext = test.template
			session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.AllowPrivileged = test.allowPrivileged
			requestBefore := test.requested.DeepCopy()
			target := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
				Spec:       corev1.PodSpec{OS: test.podOS, Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
			}).WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, _ string, obj ctrlclient.Object, _ ...ctrlclient.SubResourceUpdateOption) error {
				return cl.Update(ctx, obj)
			}}).Build()
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}})

			err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", nil, test.requested, "test-user@example.com")
			require.NoError(t, err)
			stored := &corev1.Pod{}
			require.NoError(t, target.Get(context.Background(), ctrlclient.ObjectKey{Name: "target", Namespace: "default"}, stored))
			require.Len(t, stored.Spec.EphemeralContainers, 1)
			securityContext := stored.Spec.EphemeralContainers[0].SecurityContext
			assert.Equal(t, requestBefore, test.requested)
			if test.allowPrivileged || test.podOS != nil && test.podOS.Name == corev1.Windows {
				assert.Nil(t, securityContext)
			} else {
				require.NotNil(t, securityContext)
				require.NotNil(t, securityContext.AllowPrivilegeEscalation)
				assert.False(t, *securityContext.AllowPrivilegeEscalation)
			}
			require.NoError(t, handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", nil, test.requested, "test-user@example.com"))
			require.NoError(t, target.Get(context.Background(), ctrlclient.ObjectKey{Name: "target", Namespace: "default"}, stored))
			require.Len(t, stored.Spec.EphemeralContainers, 1)
		})
	}
}

func TestEffectiveEphemeralSecurityContext(t *testing.T) {
	requested := &corev1.SecurityContext{
		RunAsUser:              ptrInt64Value(0),
		ReadOnlyRootFilesystem: boolPtr(false),
		Capabilities:           &corev1.Capabilities{Add: []corev1.Capability{"NET_RAW"}},
	}

	session := newEphemeralOperationTestSession()
	got, err := effectiveEphemeralSecurityContext(session, requested)
	require.NoError(t, err)
	assert.Same(t, requested, got, "without a template securityContext the request is used unchanged")

	session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.SecurityContext = &corev1.SecurityContext{
		ReadOnlyRootFilesystem: boolPtr(true),
	}
	got, err = effectiveEphemeralSecurityContext(session, requested)
	require.NoError(t, err)
	assert.Equal(t, &corev1.SecurityContext{
		RunAsUser:              ptrInt64Value(0),
		ReadOnlyRootFilesystem: boolPtr(true),
		Capabilities:           &corev1.Capabilities{Add: []corev1.Capability{"NET_RAW"}},
	}, got, "template fields win, unset template fields keep the request value")
	assert.False(t, *requested.ReadOnlyRootFilesystem, "the request is not mutated")

	got, err = effectiveEphemeralSecurityContext(session, nil)
	require.NoError(t, err)
	assert.Equal(t, session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.SecurityContext, got)

	// Template capabilities replace the requested capabilities as a whole,
	// and a template allowPrivilegeEscalation false wins over the request.
	session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.SecurityContext = &corev1.SecurityContext{
		AllowPrivilegeEscalation: boolPtr(false),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
	requested.AllowPrivilegeEscalation = boolPtr(true)
	got, err = effectiveEphemeralSecurityContext(session, requested)
	require.NoError(t, err)
	assert.False(t, *got.AllowPrivilegeEscalation)
	assert.Equal(t, &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, got.Capabilities, "the request add list is dropped")
}

func TestKubectlDebugHandler_InjectEphemeralContainerTemplateSecurityContext(t *testing.T) {
	tests := []struct {
		name           string
		template       *corev1.SecurityContext
		requireNonRoot bool
		wantError      bool
	}{
		{name: "read-only root filesystem is enforced", template: &corev1.SecurityContext{ReadOnlyRootFilesystem: boolPtr(true)}},
		{name: "template cannot exceed allowPrivileged", template: &corev1.SecurityContext{Privileged: boolPtr(true)}, wantError: true},
		{name: "template cannot run as root under requireNonRoot", template: &corev1.SecurityContext{RunAsNonRoot: boolPtr(false), RunAsUser: ptrInt64Value(0)}, requireNonRoot: true, wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			session := newEphemeralOperationTestSession()
			session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.SecurityContext = test.template
			session.Status.ResolvedTemplate.KubectlDebug.EphemeralContainers.RequireNonRoot = test.requireNonRoot
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
			}).WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, _ string, obj ctrlclient.Object, _ ...ctrlclient.SubResourceUpdateOption) error {
				return cl.Update(ctx, obj)
			}}).Build()
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})
			requested := &corev1.SecurityContext{RunAsUser: ptrInt64Value(0), ReadOnlyRootFilesystem: boolPtr(false)}

			err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, requested, "test-user@example.com")

			storedPod := &corev1.Pod{}
			require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKey{Name: "target", Namespace: "default"}, storedPod))
			if test.wantError {
				var operationErr *kubectlDebugOperationError
				require.ErrorAs(t, err, &operationErr)
				assert.Equal(t, kubectlDebugOperationErrorPolicy, operationErr.kind)
				assert.Empty(t, storedPod.Spec.EphemeralContainers)
				return
			}
			require.NoError(t, err)
			require.Len(t, storedPod.Spec.EphemeralContainers, 1)
			assert.Equal(t, &corev1.SecurityContext{RunAsUser: ptrInt64Value(0), ReadOnlyRootFilesystem: boolPtr(true), AllowPrivilegeEscalation: boolPtr(false)},
				storedPod.Spec.EphemeralContainers[0].SecurityContext)
		})
	}
}

func ptrInt64Value(value int64) *int64 { return &value }

func newEphemeralOperationTestSession() *breakglassv1alpha1.DebugSession {
	expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
	return &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "operation-session",
			Namespace: "default",
			UID:       "operation-session-uid",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: &expiresAt,
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{Enabled: true},
				},
			},
		},
	}
}

func TestKubectlDebugHandler_EphemeralOperationIntentPrecedesTargetMutation(t *testing.T) {
	scheme := newKubectlTestScheme()
	statusErr := errors.New("simulated durable intent write failure")
	updates := 0
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
				if name == "ephemeralcontainers" {
					updates++
				}
				return cl.SubResource(name).Update(ctx, obj, opts...)
			},
		}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(newEphemeralOperationTestSession()).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(_ context.Context, _ ctrlclient.Client, name string, _ ctrlclient.Object, _ ctrlclient.Patch, _ ...ctrlclient.SubResourcePatchOption) error {
				if name == "status" {
					return statusErr
				}
				return nil
			},
		}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	err := handler.InjectEphemeralContainer(context.Background(), newEphemeralOperationTestSession(), "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "persist ephemeral-container operation intent")
	assert.Zero(t, updates, "target mutation must not be attempted when durable intent cannot be written")

	storedPod := &corev1.Pod{}
	require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "default", Name: "target"}, storedPod))
	assert.Empty(t, storedPod.Spec.EphemeralContainers)
}

func TestKubectlDebugHandler_DeterministicEphemeralMutationErrorsFailOperation(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "forbidden", err: apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "target", errors.New("denied"))},
		{name: "invalid", err: apierrors.NewInvalid(schema.GroupKind{Kind: "Pod"}, "target", nil)},
		{name: "conflict", err: apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, "target", errors.New("conflict"))},
		{name: "not found", err: apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "target")},
		{name: "unauthorized", err: apierrors.NewUnauthorized("unauthorized")},
	} {
		t.Run(test.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			target := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}}}
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(target).WithInterceptorFuncs(interceptor.Funcs{
				SubResourceUpdate: func(_ context.Context, _ ctrlclient.Client, name string, _ ctrlclient.Object, _ ...ctrlclient.SubResourceUpdateOption) error {
					if name == "ephemeralcontainers" {
						return test.err
					}
					return nil
				},
			}).Build()
			session := newEphemeralOperationTestSession()
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).Build()
			handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})
			err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
			require.Error(t, err)
			stored := &breakglassv1alpha1.DebugSession{}
			require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), stored))
			require.NotNil(t, stored.Status.KubectlDebugStatus)
			require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
			assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationFailed, stored.Status.KubectlDebugStatus.Operations[0].State)
		})
	}
}

func TestKubectlDebugHandler_CanceledPreWritePersistsFailedOutcome(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	session.Spec.TemplateRef = "test-template"
	targetPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
	}
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	canceled := false
	var prepared *breakglassv1alpha1.DebugSession
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			err := cl.Get(ctx, key, obj, opts...)
			if err == nil && !canceled {
				if live, ok := obj.(*breakglassv1alpha1.DebugSession); ok && live.Status.KubectlDebugStatus != nil {
					for _, operation := range live.Status.KubectlDebugStatus.Operations {
						if operation.State == breakglassv1alpha1.KubectlDebugOperationPrepared {
							prepared = live.DeepCopy()
							canceled = true
							cancelRequest()
							break
						}
					}
				}
			}
			return err
		},
	}).Build()
	targetWrites := 0
	target := fake.NewClientBuilder().WithScheme(scheme).WithObjects(targetPod).WithInterceptorFuncs(interceptor.Funcs{
		SubResourceUpdate: func(_ context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
			if name == "ephemeralcontainers" {
				targetWrites++
			}
			return cl.SubResource(name).Update(context.Background(), obj, opts...)
		},
	}).Build()
	handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}})

	err := handler.InjectEphemeralContainer(requestCtx, session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, targetWrites)
	stored := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), stored))
	require.NotNil(t, stored.Status.KubectlDebugStatus)
	require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationFailed, stored.Status.KubectlDebugStatus.Operations[0].State)
	require.NotNil(t, prepared)
	_, validationErr := (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), prepared, stored)
	require.NoError(t, validationErr)
}

func TestKubectlDebugHandler_ExpiryAfterIntentFailsOperationWithoutTargetWrite(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	session.Spec.TemplateRef = "template"
	expiry := metav1.NewTime(time.Now().UTC().Truncate(time.Second).Add(3 * time.Second))
	session.Status.ExpiresAt = &expiry
	var preparedBefore *breakglassv1alpha1.DebugSession
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
	}
	targetWrites := 0
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).WithInterceptorFuncs(interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
			if name == "ephemeralcontainers" {
				targetWrites++
			}
			return cl.SubResource(name).Update(ctx, obj, opts...)
		},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
			if err := cl.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if live, ok := obj.(*breakglassv1alpha1.DebugSession); ok && live.Status.KubectlDebugStatus != nil {
				for _, operation := range live.Status.KubectlDebugStatus.Operations {
					if operation.State == breakglassv1alpha1.KubectlDebugOperationPrepared {
						if preparedBefore == nil {
							require.True(t, time.Now().Before(expiry.Time), "intent must be persisted before expiry")
							preparedBefore = live.DeepCopy()
							time.Sleep(time.Until(expiry.Time) + time.Millisecond)
						}
						break
					}
				}
			}
			return nil
		},
	}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
	require.Error(t, err)
	require.Zero(t, targetWrites, "expiry after durable intent must prevent the target write")

	after := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), after))
	require.Equal(t, breakglassv1alpha1.DebugSessionStateActive, after.Status.State)
	require.NotNil(t, after.Status.KubectlDebugStatus)
	require.Len(t, after.Status.KubectlDebugStatus.Operations, 1)
	require.Equal(t, breakglassv1alpha1.KubectlDebugOperationFailed, after.Status.KubectlDebugStatus.Operations[0].State)
	require.NotNil(t, preparedBefore)
	require.True(t, after.Status.ExpiresAt.Time.Equal(expiry.Time), "failure evidence must not change persisted expiry")
	_, validationErr := (&webhookv1alpha1.DebugSessionCustomValidator{}).ValidateUpdate(context.Background(), preparedBefore, after)
	require.NoError(t, validationErr)
}

func TestDeterministicEphemeralContainerUpdateErrorDoesNotClassifyTransientFailures(t *testing.T) {
	assert.False(t, isDeterministicEphemeralContainerUpdateError(errors.New("connection reset")))
	assert.False(t, isDeterministicEphemeralContainerUpdateError(apierrors.NewTooManyRequests("retry later", 1)))
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRejectsDuplicateTuple(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	first := newEphemeralContainerOperation(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
	}, container, "test-user@example.com")
	second := first
	second.ID = "different-operation"

	existing, err := handler.prepareEphemeralContainerOperation(context.Background(), session, first)
	require.NoError(t, err)
	assert.Nil(t, existing)
	existing, err = handler.prepareEphemeralContainerOperation(context.Background(), session, second)
	require.NoError(t, err)
	require.NotNil(t, existing)
	assert.Equal(t, first.ID, existing.ID)

	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, first.ID, stored.Status.KubectlDebugStatus.Operations[0].ID)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRejectsPreparedDigestCollision(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	first := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")
	conflicting := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, desiredEphemeralContainerForIntent("debugger", "alpine:latest", []string{"sh"}, nil), "operator@example.com")

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, first)
	require.NoError(t, err)
	_, err = handler.prepareEphemeralContainerOperation(context.Background(), session, conflicting)
	require.ErrorContains(t, err, "already prepared with different content")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRejectsRetainedUnknownReplay(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	unknown := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")
	unknown.State = breakglassv1alpha1.KubectlDebugOperationUnknown
	unknown.ID = "unknown-operation"
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{unknown}}
	require.NoError(t, hubClient.Status().Update(context.Background(), session))

	conflicting := unknown
	conflicting.ID = "new-operation"
	conflicting.State = breakglassv1alpha1.KubectlDebugOperationPrepared
	conflicting.CompletedAt = nil
	conflicting.EphemeralContainer.ContainerDigest = "different-digest"
	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, conflicting)
	require.ErrorContains(t, err, "Unknown outcome")

	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, stored.Status.KubectlDebugStatus.Operations[0].State)

	differentPod := conflicting
	differentPod.ID = "different-pod"
	differentPod.State = breakglassv1alpha1.KubectlDebugOperationPrepared
	differentPod.TargetPod.UID = "replacement-uid"
	_, err = handler.prepareEphemeralContainerOperation(context.Background(), &stored, differentPod)
	require.NoError(t, err)
	var afterDifferentPod breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &afterDifferentPod))
	assert.Len(t, afterDifferentPod.Status.KubectlDebugStatus.Operations, 2)
	failedSession := newEphemeralOperationTestSession()
	failedSession.Name = "failed-operation-session"
	failed := unknown
	failed.State = breakglassv1alpha1.KubectlDebugOperationFailed
	completedAt := metav1.Now()
	failed.CompletedAt = &completedAt
	failedSession.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{failed}}
	require.NoError(t, hubClient.Create(context.Background(), failedSession))
	retry := conflicting
	retry.ID = "failed-retry"
	retry.State = breakglassv1alpha1.KubectlDebugOperationPrepared
	_, err = handler.prepareEphemeralContainerOperation(context.Background(), failedSession, retry)
	require.NoError(t, err)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationConflictRejectsUnknownReplay(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	requested := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")
	requested.ID = "requested"
	seed := requested
	seed.ID = "seed"
	var conflicted bool
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying ctrlclient.Client, subResource string, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.SubResourcePatchOption) error {
			if !conflicted && subResource == "status" {
				conflicted = true
				var current breakglassv1alpha1.DebugSession
				require.NoError(t, underlying.Get(ctx, ctrlclient.ObjectKeyFromObject(session), &current))
				// A concurrent writer first persists intent, then records an ambiguous outcome.
				assertOperationMergeAdmission(t, nil, []breakglassv1alpha1.KubectlDebugOperation{seed})
				current.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{seed}}
				require.NoError(t, underlying.Status().Update(ctx, &current))
				require.NoError(t, underlying.Get(ctx, ctrlclient.ObjectKeyFromObject(session), &current))
				unknown := current.Status.KubectlDebugStatus.Operations[0]
				unknown.State = breakglassv1alpha1.KubectlDebugOperationUnknown
				completedAt := metav1.Now()
				unknown.CompletedAt = &completedAt
				assertOperationMergeAdmission(t, current.Status.KubectlDebugStatus.Operations, []breakglassv1alpha1.KubectlDebugOperation{unknown})
				current.Status.KubectlDebugStatus.Operations = []breakglassv1alpha1.KubectlDebugOperation{unknown}
				require.NoError(t, underlying.Status().Update(ctx, &current))
				return apierrors.NewConflict(schema.GroupResource{Group: "breakglass.t-caas.telekom.com", Resource: "debugsessions"}, session.Name, errors.New("raced"))
			}
			return underlying.Status().Patch(ctx, obj, patch, opts...)
		}}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, requested)
	require.ErrorContains(t, err, "Unknown outcome")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, stored.Status.KubectlDebugStatus.Operations[0].State)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRejectsConcurrentPreparedDigestCollision(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	conflicting := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, desiredEphemeralContainerForIntent("debugger", "alpine:latest", []string{"sh"}, nil), "operator@example.com")
	var conflicted bool
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying ctrlclient.Client, subResource string, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.SubResourcePatchOption) error {
			if !conflicted && subResource == "status" {
				conflicted = true
				var current breakglassv1alpha1.DebugSession
				require.NoError(t, underlying.Get(ctx, ctrlclient.ObjectKeyFromObject(session), &current))
				current.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{conflicting}}
				require.NoError(t, underlying.Status().Update(ctx, &current))
				return apierrors.NewConflict(schema.GroupResource{Group: "breakglass.t-caas.telekom.com", Resource: "debugsessions"}, session.Name, errors.New("raced"))
			}
			return underlying.Status().Patch(ctx, obj, patch, opts...)
		}}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	requested := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, requested)
	require.ErrorContains(t, err, "already prepared with different content")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, conflicting.ID, stored.Status.KubectlDebugStatus.Operations[0].ID)
}

func TestKubectlDebugHandler_InjectEphemeralContainerRejectsRetainedUnknownWithoutTargetMutation(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	unknown := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, container, "test-user@example.com")
	unknown.State = breakglassv1alpha1.KubectlDebugOperationUnknown
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{unknown}}
	updates := 0
	target := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}}}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
			if name == "ephemeralcontainers" {
				updates++
			}
			return cl.SubResource(name).Update(ctx, obj, opts...)
		}}).Build()
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).Build()
	handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}})
	err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
	require.ErrorContains(t, err, "Unknown outcome")
	assert.Zero(t, updates)
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
}

func TestKubectlDebugHandler_CompactedUnknownStillRequiresLiveAuthorization(t *testing.T) {
	for _, test := range []struct {
		name                 string
		existing, authorized bool
	}{
		{"existing container denied", true, true},
		{"absent container new authorized request", false, true},
		{"absent container unauthorized request denied", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			session := newEphemeralOperationTestSession()
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}}}
			container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
			unknown := newEphemeralContainerOperation(pod, container, "test-user@example.com")
			unknown.State = breakglassv1alpha1.KubectlDebugOperationUnknown
			completedAt := metav1.Now()
			unknown.CompletedAt = &completedAt
			history := []breakglassv1alpha1.KubectlDebugOperation{unknown}
			for i := 0; i < breakglassv1alpha1.MaxKubectlDebugOperationHistory; i++ {
				completed := newEphemeralContainerOperation(pod, desiredEphemeralContainerForIntent(fmt.Sprintf("later-%d", i), "busybox:latest", []string{"sh"}, nil), "test-user@example.com")
				completed.State = breakglassv1alpha1.KubectlDebugOperationCompleted
				completed.CompletedAt = &completedAt
				history = append(history, completed)
			}
			session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: terminalKubectlDebugOperations(history)}
			require.Nil(t, findKubectlDebugOperation(&session.Status, unknown.ID), "the bounded history must actually have compacted Unknown")
			if test.existing {
				pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{container}
			}
			updates := 0
			target := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
				if name == "ephemeralcontainers" {
					updates++
				}
				return cl.Update(ctx, obj)
			}}).Build()
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).Build()
			before := &breakglassv1alpha1.DebugSession{}
			require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), before))
			handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}})
			user := "test-user@example.com"
			if !test.authorized {
				user = "unrelated@example.com"
			}
			err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, user)
			if test.existing || !test.authorized {
				require.Error(t, err)
				if test.existing {
					require.ErrorContains(t, err, "already exists")
				}
				require.Zero(t, updates)
				stored := &breakglassv1alpha1.DebugSession{}
				require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), stored))
				require.Equal(t, before.Status.KubectlDebugStatus.Operations, stored.Status.KubectlDebugStatus.Operations)
			} else {
				require.NoError(t, err)
				require.Equal(t, 1, updates)
				stored := &corev1.Pod{}
				require.NoError(t, target.Get(context.Background(), ctrlclient.ObjectKeyFromObject(pod), stored))
				require.Len(t, stored.Spec.EphemeralContainers, 1)
				require.Equal(t, "debugger", stored.Spec.EphemeralContainers[0].Name)
			}
		})
	}
}

func TestKubectlDebugHandler_PrepareEphemeralOperationPersistsProviderIdentity(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperationWithIdentity(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
	}, container, debugSessionReadIdentity{
		username: "subject-123", email: "operator@example.com", provider: "idp-a", issuer: "https://idp-a.example",
	})

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, operation)
	require.NoError(t, err)
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	got := stored.Status.KubectlDebugStatus.Operations[0]
	assert.Equal(t, "subject-123", got.RequestedBy)
	assert.Equal(t, "operator@example.com", got.RequestedByEmail)
	assert.Equal(t, "idp-a", got.IdentityProviderName)
	assert.Equal(t, "https://idp-a.example", got.IdentityProviderIssuer)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRejectsNewIdentityAtCapacity(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	refs := make([]breakglassv1alpha1.EphemeralContainerRef, 256)
	for i := range refs {
		refs[i] = breakglassv1alpha1.EphemeralContainerRef{Namespace: "default", PodName: fmt.Sprintf("pod-%d", i), PodUID: fmt.Sprintf("uid-%d", i), ContainerName: "debugger"}
	}
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{EphemeralContainersInjected: refs}
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperation(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "new-pod", Namespace: "default", UID: "new-uid"},
	}, container, "operator@example.com")

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, operation)
	require.ErrorContains(t, err, "capacity of 256")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Len(t, stored.Status.KubectlDebugStatus.EphemeralContainersInjected, 256)
	assert.Empty(t, stored.Status.KubectlDebugStatus.Operations)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRecomputesCapacityAfterConflict(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	refs := make([]breakglassv1alpha1.EphemeralContainerRef, 255)
	for i := range refs {
		refs[i] = breakglassv1alpha1.EphemeralContainerRef{Namespace: "default", PodName: fmt.Sprintf("pod-%d", i), PodUID: fmt.Sprintf("uid-%d", i), ContainerName: "debugger"}
	}
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{EphemeralContainersInjected: refs}
	var conflicted bool
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying ctrlclient.Client, subResource string, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.SubResourcePatchOption) error {
			if !conflicted && subResource == "status" {
				conflicted = true
				var current breakglassv1alpha1.DebugSession
				require.NoError(t, underlying.Get(ctx, ctrlclient.ObjectKeyFromObject(session), &current))
				current.Status.KubectlDebugStatus.EphemeralContainersInjected = append(current.Status.KubectlDebugStatus.EphemeralContainersInjected, breakglassv1alpha1.EphemeralContainerRef{Namespace: "default", PodName: "racer", PodUID: "racer-uid", ContainerName: "debugger"})
				require.NoError(t, underlying.Status().Update(ctx, &current))
				return apierrors.NewConflict(schema.GroupResource{Group: "breakglass.t-caas.telekom.com", Resource: "debugsessions"}, session.Name, errors.New("raced"))
			}
			return underlying.Status().Patch(ctx, obj, patch, opts...)
		}}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "new-pod", Namespace: "default", UID: "new-uid"}}, container, "operator@example.com")

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, operation)
	require.ErrorContains(t, err, "capacity of 256")
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Len(t, stored.Status.KubectlDebugStatus.EphemeralContainersInjected, 256)
	assert.Empty(t, stored.Status.KubectlDebugStatus.Operations)
}

func TestKubectlDebugHandler_PrepareEphemeralOperationCountsPreparedReservations(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	refs := make([]breakglassv1alpha1.EphemeralContainerRef, 255)
	for i := range refs {
		refs[i] = breakglassv1alpha1.EphemeralContainerRef{Namespace: "default", PodName: fmt.Sprintf("pod-%d", i), PodUID: fmt.Sprintf("uid-%d", i), ContainerName: "debugger"}
	}
	reserved := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "reserved", Namespace: "default", UID: "reserved-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{EphemeralContainersInjected: refs, Operations: []breakglassv1alpha1.KubectlDebugOperation{reserved}}
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	operation := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "new-pod", Namespace: "default", UID: "new-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, operation)
	require.ErrorContains(t, err, "capacity of 256")
}

func TestKubectlDebugHandler_PrepareEphemeralOperationRejectsLegacyOversizedInventory(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	refs := make([]breakglassv1alpha1.EphemeralContainerRef, 257)
	for i := range refs {
		refs[i] = breakglassv1alpha1.EphemeralContainerRef{Namespace: "default", PodName: fmt.Sprintf("pod-%d", i), PodUID: fmt.Sprintf("uid-%d", i), ContainerName: "debugger"}
	}
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{EphemeralContainersInjected: refs}
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	operation := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "new-pod", Namespace: "default", UID: "new-uid"}}, desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil), "operator@example.com")

	_, err := handler.prepareEphemeralContainerOperation(context.Background(), session, operation)
	require.ErrorContains(t, err, "capacity of 256")
}

func TestKubectlDebugHandler_RecoveryPreservesProviderIdentity(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperationWithIdentity(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
	}, container, debugSessionReadIdentity{
		username: "subject-123", email: "operator@example.com", provider: "idp-b", issuer: "https://idp-b.example",
	})
	operation.PreparedAt = stalePreparedAt()
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{operation}}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{container}},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), session))
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	got := stored.Status.KubectlDebugStatus.Operations[0]
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationCompleted, got.State)
	assert.Equal(t, "subject-123", got.RequestedBy)
	assert.Equal(t, "operator@example.com", got.RequestedByEmail)
	assert.Equal(t, "idp-b", got.IdentityProviderName)
	assert.Equal(t, "https://idp-b.example", got.IdentityProviderIssuer)
}

func TestKubectlDebugHandler_RecoveryCompletesAtAuthorizationCapacity(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperation(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"}}, container, "operator@example.com")
	operation.PreparedAt = stalePreparedAt()
	refs := make([]breakglassv1alpha1.EphemeralContainerRef, 256)
	for i := range refs {
		refs[i] = breakglassv1alpha1.EphemeralContainerRef{Namespace: "default", PodName: fmt.Sprintf("pod-%d", i), PodUID: fmt.Sprintf("uid-%d", i), ContainerName: "debugger"}
	}
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{EphemeralContainersInjected: refs, Operations: []breakglassv1alpha1.KubectlDebugOperation{operation}}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{container}},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), session))
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationCompleted, stored.Status.KubectlDebugStatus.Operations[0].State)
	assert.Len(t, stored.Status.KubectlDebugStatus.EphemeralContainersInjected, 257)
}

func TestKubectlDebugHandler_RecoverySkipsFreshPreparedOperation(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperation(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
	}, container, "test-user@example.com")
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{operation}}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
	}).Build()
	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), session))
	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationPrepared, stored.Status.KubectlDebugStatus.Operations[0].State)
}

func TestKubectlDebugHandler_CompletionReplacesStaleAllowedPodUID(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperation(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "new-pod-uid"},
	}, container, "test-user@example.com")
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{operation}}
	session.Status.AllowedPods = []breakglassv1alpha1.AllowedPodRef{
		{Namespace: "default", Name: "target", UID: "old-pod-uid", NodeName: "old-node", Ready: true},
		{Namespace: "default", Name: "other", UID: "unrelated-uid"},
	}
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})
	ref := &breakglassv1alpha1.EphemeralContainerRef{
		PodName: "target", Namespace: "default", PodUID: "new-pod-uid",
		ContainerName: "debugger", Image: "busybox:latest", InjectedAt: operation.PreparedAt, InjectedBy: operation.RequestedBy,
	}

	require.NoError(t, handler.completeEphemeralContainerOperation(context.Background(), session, operation.ID, breakglassv1alpha1.KubectlDebugOperationCompleted, "", ref))

	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	require.Len(t, stored.Status.AllowedPods, 2)
	assert.Equal(t, "new-pod-uid", stored.Status.AllowedPods[0].UID)
	assert.Empty(t, stored.Status.AllowedPods[0].NodeName, "replacement must not inherit the old Pod node")
	assert.True(t, stored.Status.AllowedPods[0].Ready)
	assert.Equal(t, "unrelated-uid", stored.Status.AllowedPods[1].UID)
}

func TestKubectlDebugHandler_RecoveryReplacesStaleAllowedPodUID(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	container := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	operation := newEphemeralContainerOperation(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "new-pod-uid"},
	}, container, "test-user@example.com")
	operation.PreparedAt = stalePreparedAt()
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{operation}}
	session.Status.AllowedPods = []breakglassv1alpha1.AllowedPodRef{
		{Namespace: "default", Name: "target", UID: "old-pod-uid", NodeName: "old-node", Ready: true},
		{Namespace: "default", Name: "other", UID: "unrelated-uid"},
	}
	targetPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "new-pod-uid"},
		Spec:       corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{container}},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(targetPod).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), session))

	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	require.Len(t, stored.Status.AllowedPods, 2)
	assert.Equal(t, "new-pod-uid", stored.Status.AllowedPods[0].UID)
	assert.Empty(t, stored.Status.AllowedPods[0].NodeName, "replacement must not inherit the old Pod node")
	assert.True(t, stored.Status.AllowedPods[0].Ready)
	assert.Equal(t, "unrelated-uid", stored.Status.AllowedPods[1].UID)
}

func TestKubectlDebugHandler_EphemeralOperationRecoversAfterOutcomeWriteFailure(t *testing.T) {
	scheme := newKubectlTestScheme()
	statusPatches := 0
	targetUpdates := 0
	statusErr := errors.New("simulated outcome write failure")
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
				if name == "ephemeralcontainers" {
					targetUpdates++
					return cl.Update(ctx, obj)
				}
				return cl.SubResource(name).Update(ctx, obj, opts...)
			},
		}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(newEphemeralOperationTestSession()).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(ctx context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.SubResourcePatchOption) error {
				if name == "status" {
					statusPatches++
					if statusPatches == 2 {
						return statusErr
					}
				}
				return cl.SubResource(name).Patch(ctx, obj, patch, opts...)
			},
		}).Build()
	provider := &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}}
	handler := newTestKubectlDebugHandler(hubClient, provider)
	session := newEphemeralOperationTestSession()

	err := handler.InjectEphemeralContainer(context.Background(), session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
	require.Error(t, err, "the interrupted outcome write must be reported")

	var afterFailure breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &afterFailure))
	require.NotNil(t, afterFailure.Status.KubectlDebugStatus)
	require.Len(t, afterFailure.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationPrepared, afterFailure.Status.KubectlDebugStatus.Operations[0].State)
	var changedPod corev1.Pod
	require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "default", Name: "target"}, &changedPod))
	require.Len(t, changedPod.Spec.EphemeralContainers, 1, "the target mutation must remain observable for recovery")
	afterFailure.Status.KubectlDebugStatus.Operations[0].PreparedAt = stalePreparedAt()

	// A fresh handler models a controller restart. Once the status writer is
	// healthy again, recovery inspects the exact Pod UID and container request,
	// then commits the existing operation without re-applying the mutation.
	statusPatches = 2
	restarted := newTestKubectlDebugHandler(hubClient, provider)
	require.NoError(t, restarted.RecoverPendingKubectlDebugOperations(context.Background(), &afterFailure))

	var recovered breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &recovered))
	require.Len(t, recovered.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationCompleted, recovered.Status.KubectlDebugStatus.Operations[0].State)
	require.Len(t, recovered.Status.KubectlDebugStatus.EphemeralContainersInjected, 1)
	assert.Equal(t, "debugger", recovered.Status.KubectlDebugStatus.EphemeralContainersInjected[0].ContainerName)
	assert.Len(t, changedPod.Spec.EphemeralContainers, 1, "recovery must not duplicate the target mutation")

	// Retrying the original API operation after recovery must be an idempotent
	// success, not an "already exists" error or a second subresource update.
	require.NoError(t, restarted.InjectEphemeralContainer(context.Background(), &recovered,
		"default", "target", "debugger", "busybox:latest", []string{"sh"}, nil,
		"test-user@example.com"))
	assert.Equal(t, 1, targetUpdates, "an idempotent retry must not update the target twice")
}

func TestKubectlDebugHandler_CanceledRequestBoundsOutcomePersistence(t *testing.T) {
	scheme := newKubectlTestScheme()
	mutationDone := make(chan struct{})
	targetPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
	}
	requestCtx, cancelRequest := context.WithCancel(context.Background())
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(targetPod).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(_ context.Context, cl ctrlclient.Client, name string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
				if name == "ephemeralcontainers" {
					// The target mutation succeeds even though the API request is
					// canceled immediately afterward.
					err := cl.Update(context.Background(), obj)
					close(mutationDone)
					cancelRequest()
					return err
				}
				return cl.SubResource(name).Update(context.Background(), obj, opts...)
			},
		}).Build()
	session := newEphemeralOperationTestSession()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	reader := &timedOutDebugSessionReader{
		t:         t,
		Reader:    hubClient,
		blockWhen: mutationDone,
		blocked:   make(chan struct{}),
	}
	handler := newTestKubectlDebugHandlerWithReader(hubClient, reader, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	started := time.Now()
	err := handler.InjectEphemeralContainer(requestCtx, session, "default", "target", "debugger", "busybox:latest", []string{"sh"}, nil, "test-user@example.com")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(started), time.Second, "a canceled request must not leave post-mutation reads unbounded")
	select {
	case <-reader.blocked:
	case <-time.After(time.Second):
		t.Fatal("post-mutation live read was not reached")
	}

	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	require.NotNil(t, stored.Status.KubectlDebugStatus)
	require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationPrepared, stored.Status.KubectlDebugStatus.Operations[0].State, "prepared evidence must remain for recovery when outcome persistence times out")
	var changedPod corev1.Pod
	require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(targetPod), &changedPod))
	assert.Len(t, changedPod.Spec.EphemeralContainers, 1, "the successful target mutation must remain observable")
}

func TestKubectlDebugHandler_EphemeralOperationAmbiguousTargetIsNotGuessed(t *testing.T) {
	scheme := newKubectlTestScheme()
	prepared := newEphemeralOperationTestSession()
	desiredContainer := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	desired := breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
		Name:                  "debugger",
		Image:                 "busybox:latest",
		Command:               []string{"sh"},
		ContainerDigest:       ephemeralContainerDigest(&desiredContainer),
		SecurityContextDigest: securityContextDigest(nil),
		TTY:                   true,
		Stdin:                 true,
	}
	prepared.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{{
		ID: "ambiguous-operation", Kind: kubectlDebugOperationKindEphemeralContainer, State: breakglassv1alpha1.KubectlDebugOperationPrepared,
		TargetPod:          breakglassv1alpha1.KubectlDebugOperationTargetPod{Namespace: "default", Name: "target", UID: "original-uid"},
		EphemeralContainer: desired, RequestedBy: "test-user@example.com", PreparedAt: stalePreparedAt(),
	}}}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "replacement-uid"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(prepared).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), prepared))
	var recovered breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(prepared), &recovered))
	require.Len(t, recovered.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, recovered.Status.KubectlDebugStatus.Operations[0].State)
	assert.Empty(t, recovered.Status.KubectlDebugStatus.EphemeralContainersInjected, "an identity mismatch must not be recorded as success")
}

func TestKubectlDebugHandler_CleanupTerminalizesUnsupportedPreparedOperation(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{Operations: []breakglassv1alpha1.KubectlDebugOperation{{
		ID: "legacy-operation", Kind: "legacy-debug-mode", State: breakglassv1alpha1.KubectlDebugOperationPrepared,
		PreparedAt: metav1.Now(),
	}}}
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(session).Build()
	handler := newTestKubectlDebugHandler(hub, nil)

	require.NoError(t, handler.CleanupKubectlDebugResources(context.Background(), session))
	stored := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, hub.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), stored))
	require.NotNil(t, stored.Status.KubectlDebugStatus)
	require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, stored.Status.KubectlDebugStatus.Operations[0].State)
	assert.Empty(t, stored.Status.KubectlDebugStatus.EphemeralContainersInjected)
}

func TestKubectlDebugHandler_EphemeralOperationRecoveryRequiresTTYAndStdinMatch(t *testing.T) {
	scheme := newKubectlTestScheme()
	prepared := newEphemeralOperationTestSession()
	prepared.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{
		Operations: []breakglassv1alpha1.KubectlDebugOperation{{
			ID:    "tty-stdin-mismatch",
			Kind:  kubectlDebugOperationKindEphemeralContainer,
			State: breakglassv1alpha1.KubectlDebugOperationPrepared,
			TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
				Namespace: "default",
				Name:      "target",
				UID:       "target-uid",
			},
			EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
				Name:                  "debugger",
				Image:                 "busybox:latest",
				Command:               []string{"sh"},
				ContainerDigest:       ephemeralContainerDigest(&corev1.EphemeralContainer{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debugger", Image: "busybox:latest", Command: []string{"sh"}, ImagePullPolicy: corev1.PullIfNotPresent, TTY: true, Stdin: true}}),
				SecurityContextDigest: securityContextDigest(nil),
				TTY:                   true,
				Stdin:                 true,
			},
			RequestedBy: "test-user@example.com",
			PreparedAt:  stalePreparedAt(),
		}},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "app:v1"}},
			EphemeralContainers: []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:  "debugger",
					Image: "busybox:latest",
					TTY:   true,
					Stdin: false,
					Command: []string{
						"sh",
					},
				},
			}},
		},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(prepared).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), prepared))
	var recovered breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(prepared), &recovered))
	require.Len(t, recovered.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, recovered.Status.KubectlDebugStatus.Operations[0].State)
	assert.Empty(t, recovered.Status.KubectlDebugStatus.EphemeralContainersInjected)
}

func TestKubectlDebugHandler_EphemeralOperationRecoveryRequiresExactContainerDigest(t *testing.T) {
	scheme := newKubectlTestScheme()
	prepared := newEphemeralOperationTestSession()
	requested := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	prepared.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{
		Operations: []breakglassv1alpha1.KubectlDebugOperation{{
			ID:    "digest-mismatch",
			Kind:  kubectlDebugOperationKindEphemeralContainer,
			State: breakglassv1alpha1.KubectlDebugOperationPrepared,
			TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
				Namespace: "default",
				Name:      "target",
				UID:       "target-uid",
			},
			EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
				Name:                  "debugger",
				Image:                 "busybox:latest",
				Command:               []string{"sh"},
				ContainerDigest:       ephemeralContainerDigest(&requested),
				SecurityContextDigest: securityContextDigest(nil),
				TTY:                   true,
				Stdin:                 true,
			},
			RequestedBy: "test-user@example.com",
			PreparedAt:  stalePreparedAt(),
		}},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "app:v1"}},
			EphemeralContainers: []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:            "debugger",
					Image:           "busybox:other",
					Command:         []string{"sh"},
					ImagePullPolicy: corev1.PullIfNotPresent,
					TTY:             true,
					Stdin:           true,
				},
			}},
		},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(prepared).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.RecoverPendingKubectlDebugOperations(context.Background(), prepared))
	var recovered breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(prepared), &recovered))
	require.Len(t, recovered.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, recovered.Status.KubectlDebugStatus.Operations[0].State)
	assert.Empty(t, recovered.Status.KubectlDebugStatus.EphemeralContainersInjected)
}

func TestEphemeralContainerDigestIgnoresAPIDefaultedFields(t *testing.T) {
	requested := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	readBack := requested
	readBack.TerminationMessagePath = "/dev/termination-log"
	readBack.TerminationMessagePolicy = corev1.TerminationMessageReadFile
	intent := &breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
		Name:                  requested.Name,
		Image:                 requested.Image,
		Command:               requested.Command,
		ContainerDigest:       ephemeralContainerDigest(&requested),
		SecurityContextDigest: securityContextDigest(nil),
		TTY:                   requested.TTY,
		Stdin:                 requested.Stdin,
	}

	assert.True(t, ephemeralContainerIntentEqual(intent, readBack.Name, readBack.Image, readBack.Command, readBack.TTY, readBack.Stdin, readBack.SecurityContext, ephemeralContainerDigest(&readBack)))
	readBack.ImagePullPolicy = corev1.PullAlways
	assert.False(t, ephemeralContainerIntentEqual(intent, readBack.Name, readBack.Image, readBack.Command, readBack.TTY, readBack.Stdin, readBack.SecurityContext, ephemeralContainerDigest(&readBack)))
	readBack.ImagePullPolicy = requested.ImagePullPolicy
	readBack.Image = "busybox:other"
	assert.False(t, ephemeralContainerIntentEqual(intent, readBack.Name, readBack.Image, readBack.Command, readBack.TTY, readBack.Stdin, readBack.SecurityContext, ephemeralContainerDigest(&readBack)))
}

func TestKubectlDebugHandler_InjectEphemeralContainerIdempotentWhenCompletedOperationExists(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{
		Operations: []breakglassv1alpha1.KubectlDebugOperation{{
			ID:    "completed-op",
			Kind:  kubectlDebugOperationKindEphemeralContainer,
			State: breakglassv1alpha1.KubectlDebugOperationCompleted,
			TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
				Namespace: "default",
				Name:      "target",
				UID:       "target-uid",
			},
			EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
				Name:                  "debugger",
				Image:                 "busybox:latest",
				Command:               []string{"sh"},
				ContainerDigest:       ephemeralContainerDigest(&corev1.EphemeralContainer{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debugger", Image: "busybox:latest", Command: []string{"sh"}, ImagePullPolicy: corev1.PullIfNotPresent, TTY: true, Stdin: true}}),
				SecurityContextDigest: securityContextDigest(nil),
				TTY:                   true,
				Stdin:                 true,
			},
			RequestedBy: "test-user@example.com",
			PreparedAt:  stalePreparedAt(),
		}},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "default", UID: "target-uid"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "app:v1"}},
			EphemeralContainers: []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:    "debugger",
					Image:   "busybox:latest",
					Command: []string{"sh"},
					TTY:     true,
					Stdin:   true,
				},
			}},
		},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).Build()
	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	err := handler.InjectEphemeralContainer(
		context.Background(),
		session.DeepCopy(),
		"default",
		"target",
		"debugger",
		"busybox:latest",
		[]string{"sh"},
		nil,
		"test-user@example.com",
	)
	require.NoError(t, err)

	var storedPod corev1.Pod
	require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "default", Name: "target"}, &storedPod))
	require.Len(t, storedPod.Spec.EphemeralContainers, 1)
}

func TestKubectlDebugHandler_CompleteEphemeralContainerOperationDoesNotOverwriteTerminalOutcome(t *testing.T) {
	scheme := newKubectlTestScheme()
	session := newEphemeralOperationTestSession()
	requested := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
	session.Status.KubectlDebugStatus = &breakglassv1alpha1.KubectlDebugStatus{
		Operations: []breakglassv1alpha1.KubectlDebugOperation{{
			ID:    "terminal-op",
			Kind:  kubectlDebugOperationKindEphemeralContainer,
			State: breakglassv1alpha1.KubectlDebugOperationCompleted,
			TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
				Namespace: "default",
				Name:      "target",
				UID:       "target-uid",
			},
			EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
				Name:                  "debugger",
				Image:                 "busybox:latest",
				Command:               []string{"sh"},
				ContainerDigest:       ephemeralContainerDigest(&requested),
				SecurityContextDigest: securityContextDigest(nil),
				TTY:                   true,
				Stdin:                 true,
			},
			RequestedBy: "test-user@example.com",
			PreparedAt:  stalePreparedAt(),
		}},
	}
	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{})

	err := handler.completeEphemeralContainerOperation(
		context.Background(),
		session.DeepCopy(),
		"terminal-op",
		breakglassv1alpha1.KubectlDebugOperationFailed,
		"should-not-overwrite",
		nil,
	)
	require.NoError(t, err)

	var stored breakglassv1alpha1.DebugSession
	require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(session), &stored))
	require.NotNil(t, stored.Status.KubectlDebugStatus)
	require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
	assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationCompleted, stored.Status.KubectlDebugStatus.Operations[0].State)
	assert.Empty(t, stored.Status.KubectlDebugStatus.Operations[0].Message)
}

func TestKubectlDebugHandler_InjectEphemeralContainerPreservesLiveStatusFromStaleSession(t *testing.T) {
	scheme := newKubectlTestScheme()
	ctx := context.Background()
	oldExpiry := metav1.NewTime(time.Now().UTC().Add(15 * time.Minute))
	renewedExpiry := metav1.NewTime(time.Now().UTC().Add(45 * time.Minute))

	targetClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "app-pod",
				Namespace: "production",
				UID:       "pod-app-uid",
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "myapp:v1"}},
			},
		}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, subResourceName string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
				if subResourceName == "ephemeralcontainers" {
					return nil
				}
				return cl.SubResource(subResourceName).Update(ctx, obj, opts...)
			},
		}).
		Build()

	liveSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-session-12345678",
			Namespace:       "default",
			UID:             "session-live-uid",
			ResourceVersion: "2",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:        breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt:    &renewedExpiry,
			RenewalCount: 1,
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{
				User:     "active@example.com",
				Role:     breakglassv1alpha1.ParticipantRoleParticipant,
				JoinedAt: metav1.Now(),
			}},
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
						Enabled: true,
					},
				},
			},
		},
	}
	staleSession := liveSession.DeepCopy()
	staleSession.ResourceVersion = "1"
	staleSession.Status.ExpiresAt = &oldExpiry
	staleSession.Status.RenewalCount = 0
	staleSession.Status.Participants = nil

	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(liveSession).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	err := handler.InjectEphemeralContainer(
		ctx,
		staleSession,
		"production",
		"app-pod",
		"debugger",
		"busybox:latest",
		[]string{"sh"},
		nil,
		"active@example.com",
	)
	require.NoError(t, err)

	stored := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, hubClient.Get(ctx, ctrlclient.ObjectKey{Name: liveSession.Name, Namespace: liveSession.Namespace}, stored))
	require.NotNil(t, stored.Status.ExpiresAt)
	assert.WithinDuration(t, renewedExpiry.Time, stored.Status.ExpiresAt.Time, time.Second)
	assert.Equal(t, int32(1), stored.Status.RenewalCount)
	require.Len(t, stored.Status.Participants, 1)
	assert.Equal(t, "active@example.com", stored.Status.Participants[0].User)
	require.NotNil(t, stored.Status.KubectlDebugStatus)
	require.Len(t, stored.Status.KubectlDebugStatus.EphemeralContainersInjected, 1)
	assert.Equal(t, "debugger", stored.Status.KubectlDebugStatus.EphemeralContainersInjected[0].ContainerName)
	assert.Contains(t, stored.Status.AllowedPods, breakglassv1alpha1.AllowedPodRef{
		Namespace: "production",
		Name:      "app-pod",
		UID:       "pod-app-uid",
		Ready:     true,
	})
}

func TestKubectlDebugHandler_InjectEphemeralContainerFinalSessionFence(t *testing.T) {
	scheme := newKubectlTestScheme()
	expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
	liveSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "fenced-session", Namespace: "default", UID: "session-fenced-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: &expiresAt,
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode:         breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{Enabled: true}},
			},
		},
	}

	tests := []struct {
		name          string
		idle          bool
		mutateSession func(*breakglassv1alpha1.DebugSession)
		mutatePod     func(*corev1.Pod)
	}{
		{name: "idle expired", idle: true, mutateSession: func(ds *breakglassv1alpha1.DebugSession) {
			at := metav1.NewTime(time.Now().Add(-2 * time.Minute))
			ds.Status.LastActivity = &at
		}},
		{name: "missing expiry", mutateSession: func(ds *breakglassv1alpha1.DebugSession) { ds.Status.ExpiresAt = nil }},
		{name: "equal expiry", mutateSession: func(ds *breakglassv1alpha1.DebugSession) { at := metav1.Now(); ds.Status.ExpiresAt = &at }},
		{name: "past expiry", mutateSession: func(ds *breakglassv1alpha1.DebugSession) {
			at := metav1.NewTime(time.Now().UTC().Add(-time.Hour))
			ds.Status.ExpiresAt = &at
		}},
		{name: "replaced", mutateSession: func(ds *breakglassv1alpha1.DebugSession) { ds.UID = "replacement-uid" }},
		{name: "changed template", mutateSession: func(ds *breakglassv1alpha1.DebugSession) { ds.Status.ResolvedTemplate = nil }},
		{name: "replaced pod", mutatePod: func(pod *corev1.Pod) { pod.UID = "replacement-pod-uid" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "target", Namespace: "production", UID: "pod-original-uid"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}}}
			targetGets := 0
			targetUpdates := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					targetGets++
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if targetGets > 1 && tt.mutatePod != nil {
						tt.mutatePod(obj.(*corev1.Pod))
					}
					return nil
				},
				SubResourceUpdate: func(context.Context, ctrlclient.Client, string, ctrlclient.Object, ...ctrlclient.SubResourceUpdateOption) error {
					targetUpdates++
					return nil
				},
			}).Build()

			hubObject := liveSession.DeepCopy()
			hubObject.Status.ExpiresAt = &expiresAt
			if tt.idle {
				at := metav1.Now()
				hubObject.Status.LastActivity = &at
				hubObject.Status.ResolvedTemplate.Constraints = &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "1m"}
			}
			candidate := hubObject.DeepCopy()
			hubGets := 0
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(hubObject).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					hubGets++
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if hubGets > 1 && tt.mutateSession != nil {
						tt.mutateSession(obj.(*breakglassv1alpha1.DebugSession))
					}
					return nil
				},
			}).Build()

			handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})
			err := handler.InjectEphemeralContainer(context.Background(), candidate, "production", "target", "debug", "busybox:latest", nil, nil, "operator@example.com")
			require.Error(t, err)
			assert.Zero(t, targetUpdates, "denied mutation must not update target Pod")
		})
	}
}

func TestKubectlDebugHandler_InjectEphemeralContainerRepeatsNamespacePolicyAtMutation(t *testing.T) {
	scheme := newKubectlTestScheme()
	expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "namespace-fence", Namespace: "default", UID: "namespace-fence-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expiresAt,
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{
					Enabled: true,
					AllowedNamespaces: &breakglassv1alpha1.NamespaceFilter{SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{
						MatchLabels: map[string]string{"debug": "allowed"},
					}}},
				}},
			},
		},
	}
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	namespaceReads := 0
	updates := 0
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", Labels: map[string]string{"debug": "allowed"}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "pod-uid"}},
	).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
			if err := cl.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if ns, ok := obj.(*corev1.Namespace); ok {
				namespaceReads++
				if namespaceReads > 1 {
					ns.Labels = map[string]string{"debug": "denied"}
				}
			}
			return nil
		},
		SubResourceUpdate: func(context.Context, ctrlclient.Client, string, ctrlclient.Object, ...ctrlclient.SubResourceUpdateOption) error {
			updates++
			return nil
		},
	}).Build()
	handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

	require.NoError(t, handler.ValidateEphemeralContainerRequest(context.Background(), session, "production", "app", "busybox:stable", nil, false, false))
	err := handler.InjectEphemeralContainer(context.Background(), session, "production", "app", "debugger", "busybox:stable", nil, nil, "operator@example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no longer allowed")
	assert.Zero(t, updates, "namespace policy revoked before the privileged boundary must prevent the target update")
}

func TestKubectlDebugHandler_PrivilegedWritesFenceClusterConfig(t *testing.T) {
	tests := []struct {
		name      string
		operation func(context.Context, *KubectlDebugHandler, *breakglassv1alpha1.DebugSession) error
		objects   []ctrlclient.Object
	}{
		{
			name: "ephemeral update",
			objects: []ctrlclient.Object{
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "pod-uid"}},
			},
			operation: func(ctx context.Context, handler *KubectlDebugHandler, session *breakglassv1alpha1.DebugSession) error {
				return handler.InjectEphemeralContainer(ctx, session, "production", "app", "debugger", "busybox:stable", nil, nil, "operator@example.com")
			},
		},
		{
			name: "pod copy create",
			objects: []ctrlclient.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: "production-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "debug-copies", UID: "debug-copies-uid"}},
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "pod-uid"}},
			},
			operation: func(ctx context.Context, handler *KubectlDebugHandler, session *breakglassv1alpha1.DebugSession) error {
				_, err := handler.CreatePodCopy(ctx, session, "production", "app", "", "operator@example.com")
				return err
			},
		},
		{
			name: "node debug create",
			objects: []ctrlclient.Object{
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "debug-namespace-uid"}},
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-uid"}},
			},
			operation: func(ctx context.Context, handler *KubectlDebugHandler, session *breakglassv1alpha1.DebugSession) error {
				_, err := handler.CreateNodeDebugPod(ctx, session, "worker-1", "operator@example.com")
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, outcome := range []struct {
				name        string
				validateErr error
				wantEvents  []string
			}{
				{name: "unchanged", wantEvents: []string{"validate-cluster-config", "target-write"}},
				{name: "changed", validateErr: errors.New("ClusterConfig default/test-cluster spec changed"), wantEvents: []string{"validate-cluster-config"}},
			} {
				t.Run(outcome.name, func(t *testing.T) {
					scheme := newKubectlTestScheme()
					expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
					session := &breakglassv1alpha1.DebugSession{
						ObjectMeta: metav1.ObjectMeta{Name: "cluster-fence-session", Namespace: "default", UID: "session-uid"},
						Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
						Status: breakglassv1alpha1.DebugSessionStatus{
							State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expiresAt,
							ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
								Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug, TargetNamespace: "breakglass-debug",
								KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
									EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{Enabled: true},
									PodCopy:             &breakglassv1alpha1.PodCopyConfig{Enabled: true, TargetNamespace: "production"},
									NodeDebug:           &breakglassv1alpha1.NodeDebugConfig{Enabled: true},
								},
							},
						},
					}
					events := []string{}
					targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tt.objects...).WithInterceptorFuncs(interceptor.Funcs{
						Create: func(context.Context, ctrlclient.WithWatch, ctrlclient.Object, ...ctrlclient.CreateOption) error {
							events = append(events, "target-write")
							return nil
						},
						SubResourceUpdate: func(context.Context, ctrlclient.Client, string, ctrlclient.Object, ...ctrlclient.SubResourceUpdateOption) error {
							events = append(events, "target-write")
							return nil
						},
					}).Build()
					hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
					provider := &mockClientProvider{
						clients:     map[string]ctrlclient.Client{"test-cluster": targetClient},
						events:      &events,
						validateErr: outcome.validateErr,
					}
					handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, provider)

					err := tt.operation(context.Background(), handler, session.DeepCopy())
					if outcome.validateErr != nil {
						require.Error(t, err)
						assert.Contains(t, err.Error(), "target cluster configuration changed")
					} else {
						require.NoError(t, err)
					}
					assert.Equal(t, 1, provider.validateCalls, "the ClusterConfig must be read at the final write fence")
					assert.Equal(t, outcome.wantEvents, events, "the final live ClusterConfig read must be immediately before the target write")
				})
			}
		})
	}
}

func TestCreateNodeDebugPodRefencesClusterConfigBeforePolicyExceptionRetry(t *testing.T) {
	shortPolicyExceptionWindow(t, time.Minute)
	scheme := newKubectlTestScheme()
	expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
	createdAt := time.Now().UTC().Format(time.RFC3339)
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "retry-fence-session", Namespace: "default", UID: "session-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expiresAt,
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug, TargetNamespace: "breakglass-debug",
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{NodeDebug: &breakglassv1alpha1.NodeDebugConfig{Enabled: true}},
			},
			AuxiliaryResourceStatuses: []breakglassv1alpha1.AuxiliaryResourceStatus{{
				Kind: "PolicyException", APIVersion: "policies.kyverno.io/v1", Created: true, CreatedAt: &createdAt,
			}},
		},
	}
	events := []string{}
	creates := 0
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "debug-namespace-uid"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-uid"}},
	).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(context.Context, ctrlclient.WithWatch, ctrlclient.Object, ...ctrlclient.CreateOption) error {
			creates++
			events = append(events, "target-write")
			return webhookDenial()
		},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	provider := &mockClientProvider{
		clients:       map[string]ctrlclient.Client{"test-cluster": targetClient},
		events:        &events,
		validateErr:   errors.New("ClusterConfig default/test-cluster spec changed"),
		validateErrAt: 2,
	}
	handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, provider)

	_, err := handler.CreateNodeDebugPod(context.Background(), session.DeepCopy(), "worker-1", "operator@example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target cluster configuration changed")
	assert.Equal(t, 1, creates, "a changed ClusterConfig must stop the admission retry before another create")
	assert.Equal(t, []string{"validate-cluster-config", "target-write", "validate-cluster-config"}, events)
}

func TestCreateNodeDebugPodRefencesNamespaceBeforePolicyExceptionRetry(t *testing.T) {
	shortPolicyExceptionWindow(t, time.Minute)
	scheme := newKubectlTestScheme()
	expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
	createdAt := time.Now().UTC().Format(time.RFC3339)
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "retry-namespace-session", Namespace: "default", UID: "session-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expiresAt,
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug, TargetNamespace: "breakglass-debug",
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{NodeDebug: &breakglassv1alpha1.NodeDebugConfig{Enabled: true}},
			},
			AuxiliaryResourceStatuses: []breakglassv1alpha1.AuxiliaryResourceStatus{{
				Kind: "PolicyException", APIVersion: "policies.kyverno.io/v1", Created: true, CreatedAt: &createdAt,
			}},
		},
	}
	creates := 0
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "debug-namespace-uid"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-uid"}},
	).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
			if _, ok := obj.(*corev1.Pod); !ok {
				return c.Create(ctx, obj, opts...)
			}
			creates++
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug"}}
			require.NoError(t, c.Delete(ctx, ns))
			require.NoError(t, c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "replaced-namespace-uid"}}))
			return webhookDenial()
		},
	}).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	provider := &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}}
	handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, provider)

	_, err := handler.CreateNodeDebugPod(context.Background(), session.DeepCopy(), "worker-1", "operator@example.com")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "node debug namespace breakglass-debug changed")
	assert.Equal(t, 1, creates, "a replaced debug namespace must stop the admission retry before another create")
}

func TestKubectlDebugHandler_CreatePodCopyNamespaceBoundary(t *testing.T) {
	for _, test := range []struct {
		name        string
		source      string
		destination string
		wantAllowed bool
	}{
		{name: "default destination is cross namespace", source: "production"},
		{name: "explicit cross namespace", source: "production", destination: "debug-copies"},
		{name: "explicit same namespace", source: "production", destination: "production", wantAllowed: true},
		{name: "default destination is same namespace", source: "debug-copies", wantAllowed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			scheme := newKubectlTestScheme()
			session := newEphemeralOperationTestSession()
			session.Status.ResolvedTemplate.KubectlDebug.PodCopy = &breakglassv1alpha1.PodCopyConfig{Enabled: true, TargetNamespace: test.destination}
			source := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: test.source, UID: "source-uid"},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1"}}},
			}
			creates, otherMutations := 0, 0
			target := fake.NewClientBuilder().WithScheme(scheme).WithObjects(source,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: "production-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "debug-copies", UID: "debug-copies-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					return cl.Create(ctx, obj, opts...)
				},
				Update: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.UpdateOption) error {
					otherMutations++
					return cl.Update(ctx, obj, opts...)
				},
				Patch: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.PatchOption) error {
					otherMutations++
					return cl.Patch(ctx, obj, patch, opts...)
				},
				Delete: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.DeleteOption) error {
					otherMutations++
					return cl.Delete(ctx, obj, opts...)
				},
			}).Build()
			statusWrites := 0
			hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
				WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, cl ctrlclient.Client, subresource string, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.SubResourcePatchOption) error {
					statusWrites++
					return cl.SubResource(subresource).Patch(ctx, obj, patch, opts...)
				}}).Build()
			handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}})

			sessionKey := ctrlclient.ObjectKeyFromObject(session)
			before := &breakglassv1alpha1.DebugSession{}
			require.NoError(t, hub.Get(ctx, sessionKey, before))
			pod, err := handler.CreatePodCopy(ctx, session, test.source, "app", "", "test-user@example.com")
			if test.wantAllowed {
				require.NoError(t, err)
				require.NotNil(t, pod)
				assert.Equal(t, test.source, pod.Namespace)
				assert.Equal(t, 1, creates)
				stored := &corev1.Pod{}
				require.NoError(t, target.Get(ctx, ctrlclient.ObjectKeyFromObject(pod), stored))
				assert.Equal(t, source.Spec.Containers, stored.Spec.Containers)
				return
			}
			assert.Error(t, err)
			var operationErr *kubectlDebugOperationError
			require.ErrorAs(t, err, &operationErr)
			assert.Equal(t, kubectlDebugOperationErrorPolicy, operationErr.kind)
			assert.Nil(t, pod)
			assert.Zero(t, creates)
			assert.Zero(t, otherMutations)
			assert.Zero(t, statusWrites)
			pods := &corev1.PodList{}
			require.NoError(t, target.List(ctx, pods))
			require.Len(t, pods.Items, 1)
			assert.Equal(t, "app", pods.Items[0].Name)
			assert.Equal(t, source.Spec, pods.Items[0].Spec)
			storedSession := &breakglassv1alpha1.DebugSession{}
			require.NoError(t, hub.Get(ctx, sessionKey, storedSession))
			assert.Equal(t, before.Status, storedSession.Status)
		})
	}
}

func TestKubectlDebugHandler_CreatePodCopy(t *testing.T) {
	scheme := newKubectlTestScheme()

	// Create test namespace
	testNs := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "debug-copies",
			UID:  "debug-copies-uid",
		},
	}

	productionNs := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "production",
			UID:  "production-uid",
		},
	}

	// Create a test pod to copy
	testPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app-pod",
			Namespace: "production",
			UID:       "pod-app-uid",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name:  "app",
					Image: "myapp:v1",
				},
			},
		},
	}

	// Create a test session
	testSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-session-12345678",
			Namespace: "default",
			UID:       "session-copy-uid",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: func() *metav1.Time {
				at := metav1.NewTime(time.Now().UTC().Add(time.Hour))
				return &at
			}(),
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					PodCopy: &breakglassv1alpha1.PodCopyConfig{
						Enabled:         true,
						TargetNamespace: "production",
						TTL:             "1h",
					},
				},
			},
		},
	}

	targetClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testPod, testNs, productionNs).
		Build()

	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testSession).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()

	mockProvider := &mockClientProvider{
		clients: map[string]ctrlclient.Client{
			"test-cluster": targetClient,
		},
	}

	handler := newTestKubectlDebugHandler(hubClient, mockProvider)

	t.Run("create pod copy", func(t *testing.T) {
		pod, err := handler.CreatePodCopy(
			context.Background(),
			testSession,
			"production",
			"app-pod",
			"busybox:latest",
			"test-user@example.com",
		)

		require.NoError(t, err)
		assert.NotNil(t, pod)
		assert.Contains(t, pod.Name, "debug-copy-app-pod")
		assert.Equal(t, "production", pod.Namespace)
		assert.Equal(t, corev1.RestartPolicyNever, pod.Spec.RestartPolicy)

		// Should have original container + debug container
		assert.Len(t, pod.Spec.Containers, 2)
		assert.Equal(t, "debugger", pod.Spec.Containers[1].Name)
		assert.Equal(t, "busybox:latest", pod.Spec.Containers[1].Image)
		assert.Empty(t, pod.Spec.Containers[1].ImagePullPolicy)
		assert.Nil(t, pod.Spec.Containers[1].SecurityContext, "no template securityContext keeps the previous behavior")

		// Check labels
		assert.Equal(t, testSession.Name, pod.Labels[DebugSessionLabelKey])
		assert.Equal(t, "true", pod.Labels["breakglass.telekom.com/debug-copy"])
	})

	t.Run("template security context is set on the debug container only", func(t *testing.T) {
		hardened := testSession.DeepCopy()
		hardened.Status.ResolvedTemplate.KubectlDebug.PodCopy.SecurityContext = &corev1.SecurityContext{
			ReadOnlyRootFilesystem:   boolPtr(true),
			RunAsNonRoot:             boolPtr(true),
			AllowPrivilegeEscalation: boolPtr(false),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		}
		hardenedHub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(hardened).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		sourcePod := testPod.DeepCopy()
		sourcePod.Spec.Containers[0].SecurityContext = &corev1.SecurityContext{ReadOnlyRootFilesystem: boolPtr(true), RunAsNonRoot: boolPtr(true)}
		hardenedTarget := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sourcePod, testNs.DeepCopy(), productionNs.DeepCopy()).Build()
		hardenedHandler := newTestKubectlDebugHandler(hardenedHub, &mockClientProvider{
			clients: map[string]ctrlclient.Client{"test-cluster": hardenedTarget},
		})

		pod, err := hardenedHandler.CreatePodCopy(context.Background(), hardened, "production", "app-pod", "busybox:latest", "test-user@example.com")

		require.NoError(t, err)
		require.Len(t, pod.Spec.Containers, 2)
		assert.Equal(t, sourcePod.Spec.Containers[0].SecurityContext, pod.Spec.Containers[0].SecurityContext,
			"copied application containers keep their own security context")
		assert.Equal(t, hardened.Status.ResolvedTemplate.KubectlDebug.PodCopy.SecurityContext, pod.Spec.Containers[1].SecurityContext)
		created := &corev1.Pod{}
		require.NoError(t, hardenedTarget.Get(context.Background(), ctrlclient.ObjectKeyFromObject(pod), created))
		require.NotNil(t, created.Spec.Containers[1].SecurityContext)
		assert.True(t, *created.Spec.Containers[1].SecurityContext.ReadOnlyRootFilesystem)
	})

	t.Run("pod copy disabled", func(t *testing.T) {
		disabledSession := testSession.DeepCopy()
		disabledSession.Status.ResolvedTemplate.KubectlDebug.PodCopy.Enabled = false
		disabledHub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(disabledSession).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		disabledHandler := newTestKubectlDebugHandler(disabledHub, mockProvider)

		_, err := disabledHandler.CreatePodCopy(
			context.Background(),
			disabledSession,
			"production",
			"app-pod",
			"",
			"test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "not enabled")
	})

	t.Run("different target namespace denied even if missing", func(t *testing.T) {
		sessionWithMissingNs := testSession.DeepCopy()
		sessionWithMissingNs.Status.ResolvedTemplate.KubectlDebug.PodCopy.TargetNamespace = "missing-namespace"
		missingNsHub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sessionWithMissingNs).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		missingNsHandler := newTestKubectlDebugHandler(missingNsHub, mockProvider)

		_, err := missingNsHandler.CreatePodCopy(
			context.Background(),
			sessionWithMissingNs,
			"production",
			"app-pod",
			"",
			"test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "must remain in source namespace")
	})

	t.Run("namespace allowed passes validation", func(t *testing.T) {
		sessionWithAllowed := testSession.DeepCopy()
		sessionWithAllowed.Status.ResolvedTemplate.KubectlDebug.PodCopy.AllowedNamespaces = &breakglassv1alpha1.NamespaceFilter{
			Patterns: []string{"production", "staging"},
		}

		targetClient2 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(testPod, testNs, productionNs).
			Build()
		hubClient2 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(sessionWithAllowed).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
			Build()
		handler2 := newTestKubectlDebugHandler(hubClient2, &mockClientProvider{
			clients: map[string]ctrlclient.Client{"test-cluster": targetClient2},
		})

		pod, err := handler2.CreatePodCopy(
			context.Background(),
			sessionWithAllowed,
			"production",
			"app-pod",
			"",
			"test-user@example.com",
		)

		require.NoError(t, err)
		assert.NotNil(t, pod)
	})

	t.Run("namespace denied is blocked", func(t *testing.T) {
		sessionWithDenied := testSession.DeepCopy()
		sessionWithDenied.Status.ResolvedTemplate.KubectlDebug.PodCopy.DeniedNamespaces = &breakglassv1alpha1.NamespaceFilter{
			Patterns: []string{"production", "kube-*"},
		}
		deniedHub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sessionWithDenied).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		deniedHandler := newTestKubectlDebugHandler(deniedHub, mockProvider)

		_, err := deniedHandler.CreatePodCopy(
			context.Background(),
			sessionWithDenied,
			"production",
			"app-pod",
			"",
			"test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "namespace production is not allowed for pod copy")
	})

	t.Run("no namespace filter configured passes", func(t *testing.T) {
		sessionNoFilter := testSession.DeepCopy()
		sessionNoFilter.Status.ResolvedTemplate.KubectlDebug.PodCopy.AllowedNamespaces = nil
		sessionNoFilter.Status.ResolvedTemplate.KubectlDebug.PodCopy.DeniedNamespaces = nil

		targetClient3 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(testPod, testNs, productionNs).
			Build()
		handler3 := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
			clients: map[string]ctrlclient.Client{"test-cluster": targetClient3},
		})

		pod, err := handler3.CreatePodCopy(
			context.Background(),
			sessionNoFilter,
			"production",
			"app-pod",
			"busybox:latest",
			"test-user@example.com",
		)

		require.NoError(t, err)
		assert.NotNil(t, pod)
	})

	t.Run("label selector allows matching namespace", func(t *testing.T) {
		labeledNs := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "production",
				UID:    "production-uid",
				Labels: map[string]string{"env": "prod"},
			},
		}
		sessionWithSelector := testSession.DeepCopy()
		sessionWithSelector.Status.ResolvedTemplate.KubectlDebug.PodCopy.AllowedNamespaces = &breakglassv1alpha1.NamespaceFilter{
			SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
				{MatchLabels: map[string]string{"env": "prod"}},
			},
		}

		targetClient4 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(testPod, testNs, labeledNs).
			Build()
		hubClient4 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(sessionWithSelector).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
			Build()
		handler4 := newTestKubectlDebugHandler(hubClient4, &mockClientProvider{
			clients: map[string]ctrlclient.Client{"test-cluster": targetClient4},
		})

		pod, err := handler4.CreatePodCopy(
			context.Background(),
			sessionWithSelector,
			"production",
			"app-pod",
			"",
			"test-user@example.com",
		)

		require.NoError(t, err)
		assert.NotNil(t, pod)
	})

	t.Run("label selector blocks non-matching namespace", func(t *testing.T) {
		sessionWithSelector := testSession.DeepCopy()
		sessionWithSelector.Status.ResolvedTemplate.KubectlDebug.PodCopy.AllowedNamespaces = &breakglassv1alpha1.NamespaceFilter{
			SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{
				{MatchLabels: map[string]string{"env": "staging"}},
			},
		}

		targetClient5 := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(testPod, testNs, productionNs).
			Build()
		handler5 := newTestKubectlDebugHandler(fake.NewClientBuilder().WithScheme(scheme).WithObjects(sessionWithSelector).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build(), &mockClientProvider{
			clients: map[string]ctrlclient.Client{"test-cluster": targetClient5},
		})

		_, err := handler5.CreatePodCopy(
			context.Background(),
			sessionWithSelector,
			"production",
			"app-pod",
			"",
			"test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "namespace production is not allowed for pod copy")
	})

	t.Run("binding source namespace allowlist is additive", func(t *testing.T) {
		sessionWithBindingFilter := testSession.DeepCopy()
		sessionWithBindingFilter.Status.ResolvedBindingSpec = &apiextensionsv1.JSON{
			Raw: []byte(`{"kubectlDebugTargetNamespaces":{"podCopy":{"patterns":["tenant-*"]}}}`),
		}
		hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sessionWithBindingFilter).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		handlerWithBindingFilter := newTestKubectlDebugHandler(hub, mockProvider)

		_, err := handlerWithBindingFilter.CreatePodCopy(
			context.Background(), sessionWithBindingFilter, "production", "app-pod", "", "test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "namespace production is not allowed for pod copy")
	})

	t.Run("binding source labels revoked before copy", func(t *testing.T) {
		session := testSession.DeepCopy()
		session.Status.ResolvedBindingSpec = &apiextensionsv1.JSON{
			Raw: []byte(`{"kubectlDebugTargetNamespaces":{"podCopy":{"selectorTerms":[{"matchLabels":{"team":"payments"}}]}}}`),
		}
		hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		sourceNS := productionNs.DeepCopy()
		sourceNS.Labels = map[string]string{"team": "payments"}
		reads, creates := 0, 0
		target := fake.NewClientBuilder().WithScheme(scheme).WithObjects(testPod, testNs, sourceNS).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if ns, ok := obj.(*corev1.Namespace); ok && key.Name == "production" {
						reads++
						if reads > 1 {
							ns.Labels = nil
						}
					}
					return nil
				},
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					return cl.Create(ctx, obj, opts...)
				},
			}).Build()
		handler := newTestKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}})
		pod, err := handler.CreatePodCopy(context.Background(), session, "production", "app-pod", "", "test-user@example.com")
		require.Error(t, err)
		assert.Nil(t, pod)
		assert.Contains(t, err.Error(), "no longer allowed for pod copy")
		assert.Zero(t, creates)
	})
}

func TestKubectlDebugHandler_CreatePodCopyDropsSourceEphemeralContainers(t *testing.T) {
	scheme := newKubectlTestScheme()
	targetNs := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "debug-copies", UID: "debug-copies-uid"}}
	sourceNs := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: "production-uid"}}
	sourcePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app-pod", Namespace: "production", UID: "pod-app-uid"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "myapp:v1"}},
			EphemeralContainers: []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debugger-earlier", Image: "busybox:latest"},
				TargetContainerName:      "app",
			}},
		},
	}
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "test-session-12345678", Namespace: "default", UID: "session-copy-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "test-user@example.com"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: func() *metav1.Time {
				at := metav1.NewTime(time.Now().UTC().Add(time.Hour))
				return &at
			}(),
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					PodCopy: &breakglassv1alpha1.PodCopyConfig{Enabled: true, TargetNamespace: "production", TTL: "1h"},
				},
			},
		},
	}
	targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sourcePod, targetNs, sourceNs).Build()
	hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	pod, err := handler.CreatePodCopy(context.Background(), session, "production", "app-pod", "busybox:latest", "test-user@example.com")
	require.NoError(t, err)
	assert.Empty(t, pod.Spec.EphemeralContainers, "API servers reject pods that set ephemeral containers on create")

	stored := &corev1.Pod{}
	require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(pod), stored))
	assert.Empty(t, stored.Spec.EphemeralContainers)

	source := &corev1.Pod{}
	require.NoError(t, targetClient.Get(context.Background(), ctrlclient.ObjectKeyFromObject(sourcePod), source))
	require.Len(t, source.Spec.EphemeralContainers, 1, "source pod must not be modified")
}

func TestKubectlDebugHandler_CreatePodCopyPreservesLiveStatusFromStaleSession(t *testing.T) {
	scheme := newKubectlTestScheme()
	ctx := context.Background()
	oldExpiry := metav1.NewTime(time.Now().UTC().Add(15 * time.Minute))
	renewedExpiry := metav1.NewTime(time.Now().UTC().Add(45 * time.Minute))

	targetClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "debug-copies", UID: "debug-copies-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: "production-uid"}},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "app-pod",
					Namespace: "production",
					UID:       "pod-copy-source-uid",
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "myapp:v1"}},
				},
			},
		).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
				obj.SetUID(types.UID("created-copy-uid"))
				return cl.Create(ctx, obj, opts...)
			},
		}).
		Build()

	liveSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-session-12345678",
			Namespace:       "default",
			UID:             "session-live-uid",
			ResourceVersion: "2",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:        breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt:    &renewedExpiry,
			RenewalCount: 1,
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{
				User:     "active@example.com",
				Role:     breakglassv1alpha1.ParticipantRoleParticipant,
				JoinedAt: metav1.Now(),
			}},
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					PodCopy: &breakglassv1alpha1.PodCopyConfig{
						Enabled:         true,
						TargetNamespace: "production",
						TTL:             "1h",
					},
				},
			},
		},
	}
	staleSession := liveSession.DeepCopy()
	staleSession.ResourceVersion = "1"
	staleSession.Status.ExpiresAt = &oldExpiry
	staleSession.Status.RenewalCount = 0
	staleSession.Status.Participants = nil

	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(liveSession).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	pod, err := handler.CreatePodCopy(ctx, staleSession, "production", "app-pod", "busybox:latest", "test-user@example.com")
	require.NoError(t, err)
	require.NotEmpty(t, pod.UID)

	stored := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, hubClient.Get(ctx, ctrlclient.ObjectKey{Name: liveSession.Name, Namespace: liveSession.Namespace}, stored))
	require.NotNil(t, stored.Status.ExpiresAt)
	assert.WithinDuration(t, renewedExpiry.Time, stored.Status.ExpiresAt.Time, time.Second)
	assert.Equal(t, int32(1), stored.Status.RenewalCount)
	require.Len(t, stored.Status.Participants, 1)
	assert.Equal(t, "active@example.com", stored.Status.Participants[0].User)
	require.NotNil(t, stored.Status.KubectlDebugStatus)
	require.Len(t, stored.Status.KubectlDebugStatus.CopiedPods, 1)
	assert.Equal(t, pod.Name, stored.Status.KubectlDebugStatus.CopiedPods[0].CopyName)
	assert.Contains(t, stored.Status.AllowedPods, breakglassv1alpha1.AllowedPodRef{
		Namespace: "production",
		Name:      pod.Name,
		UID:       string(pod.UID),
		Ready:     false,
	})
}

func TestPodCopyPostCreateFenceRollsBackBeforeStatusPatch(t *testing.T) {
	for _, change := range []string{"idle expiry", "hard expiry", "terminated"} {
		t.Run(change, func(t *testing.T) {
			expires := metav1.NewTime(time.Now().Add(time.Hour))
			activity := metav1.Now()
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "copy-race-session", Namespace: "default", UID: "session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expires, LastActivity: &activity,
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "operator", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:         breakglassv1alpha1.DebugSessionModeKubectlDebug,
						Constraints:  &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "1m"},
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{PodCopy: &breakglassv1alpha1.PodCopyConfig{Enabled: true, TargetNamespace: "production"}},
					},
				},
			}
			patches := 0
			hub := fake.NewClientBuilder().WithScheme(newKubectlTestScheme()).WithObjects(session).WithStatusSubresource(session).WithInterceptorFuncs(interceptor.Funcs{
				SubResourcePatch: func(ctx context.Context, cl ctrlclient.Client, sub string, obj ctrlclient.Object, patch ctrlclient.Patch, opts ...ctrlclient.SubResourcePatchOption) error {
					patches++
					return cl.SubResource(sub).Patch(ctx, obj, patch, opts...)
				},
			}).Build()
			creates := 0
			target := fake.NewClientBuilder().WithScheme(newKubectlTestScheme()).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: "production-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "debug-copies", UID: "copies-uid"}},
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "app-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
				creates++
				obj.SetUID("copy-uid")
				if err := cl.Create(ctx, obj, opts...); err != nil {
					return err
				}
				live := &breakglassv1alpha1.DebugSession{}
				require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKeyFromObject(session), live))
				past := metav1.NewTime(time.Now().Add(-time.Hour))
				switch change {
				case "idle expiry":
					live.Status.LastActivity = &past
				case "hard expiry":
					live.Status.ExpiresAt = &past
				case "terminated":
					live.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
				}
				return hub.Status().Update(ctx, live)
			}}).Build()
			handler := NewKubectlDebugHandler(hub, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": target}}).withIdentity(debugSessionReadIdentity{legacyAllowed: true})
			pod, err := handler.CreatePodCopy(t.Context(), session, "production", "app", "", "operator")
			require.ErrorContains(t, err, "pod copy was created after the session fence changed")
			require.Nil(t, pod)
			require.Equal(t, 1, creates)
			require.Zero(t, patches)
			pods := &corev1.PodList{}
			require.NoError(t, target.List(t.Context(), pods, ctrlclient.InNamespace("production")))
			require.Len(t, pods.Items, 1)
			assert.Equal(t, "app", pods.Items[0].Name)
			require.NoError(t, hub.Get(t.Context(), ctrlclient.ObjectKeyFromObject(session), session))
			require.Empty(t, session.Status.AllowedPods)
			require.Nil(t, session.Status.KubectlDebugStatus)
		})
	}
}

func TestKubectlDebugHandler_CreatePodCopyFailsClosedOnDestinationNamespaceUID(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		initialUID types.UID
		freshUID   types.UID
		want       string
	}{
		{name: "initial UID empty", initialUID: "", freshUID: "", want: "has no UID"},
		{name: "fresh UID empty", initialUID: "debug-copies-uid", freshUID: "", want: "changed during copy authorization"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "copy-uid-session", Namespace: "default", UID: "copy-uid-session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:     breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt: &expiresAt,
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:         breakglassv1alpha1.DebugSessionModeKubectlDebug,
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{PodCopy: &breakglassv1alpha1.PodCopyConfig{Enabled: true, TargetNamespace: "production"}},
					},
				},
			}
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			destinationReads := 0
			creates := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: scenario.initialUID}},
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "source-pod-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if ns, ok := obj.(*corev1.Namespace); ok && key.Name == "production" {
						destinationReads++
						if destinationReads > 3 {
							ns.UID = scenario.freshUID
						}
					}
					return nil
				},
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					return cl.Create(ctx, obj, opts...)
				},
			}).Build()
			handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

			pod, err := handler.CreatePodCopy(context.Background(), session, "production", "app", "", "operator@example.com")
			require.Error(t, err)
			assert.Nil(t, pod)
			assert.Contains(t, err.Error(), scenario.want)
			assert.Zero(t, creates)
		})
	}
}

func TestKubectlDebugHandler_CreateNodeDebugPod(t *testing.T) {
	scheme := newKubectlTestScheme()

	// Create test namespace
	testNs := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: "breakglass-debug",
			UID:  "breakglass-debug-uid",
		},
	}

	// Create a test node
	testNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "worker-1",
			UID:  "node-debug-uid",
			Labels: map[string]string{
				"node-role.kubernetes.io/worker": "true",
			},
		},
	}

	// Create a test session
	testSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-session-12345678",
			Namespace: "default",
			UID:       "session-node-uid",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: func() *metav1.Time {
				at := metav1.NewTime(time.Now().UTC().Add(time.Hour))
				return &at
			}(),
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode:            breakglassv1alpha1.DebugSessionModeKubectlDebug,
				TargetNamespace: "breakglass-debug",
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					NodeDebug: &breakglassv1alpha1.NodeDebugConfig{
						Enabled:       true,
						AllowedImages: []string{"busybox:stable"},
						HostNamespaces: &breakglassv1alpha1.HostNamespacesConfig{
							HostNetwork: true,
							HostPID:     true,
							HostIPC:     false,
						},
					},
				},
			},
		},
	}

	targetClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testNode, testNs).
		Build()

	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(testSession).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()

	mockProvider := &mockClientProvider{
		clients: map[string]ctrlclient.Client{
			"test-cluster": targetClient,
		},
	}

	handler := newTestKubectlDebugHandler(hubClient, mockProvider)

	t.Run("create node debug pod", func(t *testing.T) {
		pod, err := handler.CreateNodeDebugPod(
			context.Background(),
			testSession,
			"worker-1",
			"test-user@example.com",
		)

		require.NoError(t, err)
		assert.NotNil(t, pod)
		assert.Contains(t, pod.Name, "node-debugger-worker-1")
		assert.Equal(t, "breakglass-debug", pod.Namespace)
		assert.Equal(t, "worker-1", pod.Spec.NodeName)
		assert.True(t, pod.Spec.HostNetwork)
		assert.True(t, pod.Spec.HostPID)
		assert.False(t, pod.Spec.HostIPC)

		// Check container
		require.Len(t, pod.Spec.Containers, 1)
		assert.Equal(t, "debugger", pod.Spec.Containers[0].Name)
		assert.Equal(t, "busybox:stable", pod.Spec.Containers[0].Image)
		assert.True(t, *pod.Spec.Containers[0].SecurityContext.Privileged)
		require.NotNil(t, pod.Spec.AutomountServiceAccountToken)
		assert.False(t, *pod.Spec.AutomountServiceAccountToken, "privileged node debug pod must not mount a ServiceAccount token")
		assert.Empty(t, pod.Spec.ServiceAccountName)

		// Check host root mount
		require.Len(t, pod.Spec.Volumes, 1)
		assert.Equal(t, "host-root", pod.Spec.Volumes[0].Name)
	})

	t.Run("uses resolved session target namespace before template namespace", func(t *testing.T) {
		tenantNs := &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: "tenant-debug",
				UID:  "tenant-debug-uid",
			},
		}
		targetClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(testNode, tenantNs).
			Build()
		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(func() *breakglassv1alpha1.DebugSession {
				hubSession := testSession.DeepCopy()
				hubSession.Spec.TargetNamespace = "tenant-debug"
				return hubSession
			}()).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
			Build()
		handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
			clients: map[string]ctrlclient.Client{
				"test-cluster": targetClient,
			},
		})

		session := testSession.DeepCopy()
		session.Spec.TargetNamespace = "tenant-debug"
		session.Status.ResolvedTemplate.TargetNamespace = "breakglass-debug"

		pod, err := handler.CreateNodeDebugPod(
			context.Background(),
			session,
			"worker-1",
			"test-user@example.com",
		)

		require.NoError(t, err)
		assert.Equal(t, "tenant-debug", pod.Namespace)
	})

	t.Run("node debug disabled", func(t *testing.T) {
		disabledSession := testSession.DeepCopy()
		disabledSession.Status.ResolvedTemplate.KubectlDebug.NodeDebug.Enabled = false
		disabledHub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(disabledSession).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		disabledHandler := newTestKubectlDebugHandler(disabledHub, mockProvider)

		_, err := disabledHandler.CreateNodeDebugPod(
			context.Background(),
			disabledSession,
			"worker-1",
			"test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "not enabled")
	})

	t.Run("node selector mismatch", func(t *testing.T) {
		selectorSession := testSession.DeepCopy()
		selectorSession.Status.ResolvedTemplate.KubectlDebug.NodeDebug.NodeSelector = map[string]string{
			"special": "true",
		}
		selectorHub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(selectorSession).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
		selectorHandler := newTestKubectlDebugHandler(selectorHub, mockProvider)

		_, err := selectorHandler.CreateNodeDebugPod(
			context.Background(),
			selectorSession,
			"worker-1",
			"test-user@example.com",
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not match required selector")
	})
}

func TestKubectlDebugHandler_CreateNodeDebugPodFencesLiveNamespace(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		mutate func(*corev1.Namespace)
		want   string
	}{
		{
			name: "namespace deletion and recreation",
			mutate: func(ns *corev1.Namespace) {
				ns.UID = "recreated-namespace-uid"
			},
			want: "changed during pod authorization",
		},
		{
			name: "namespace allow label removed",
			mutate: func(ns *corev1.Namespace) {
				ns.Labels = map[string]string{"debug": "denied"}
			},
			want: "no longer allowed",
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "node-namespace-session", Namespace: "default", UID: "node-namespace-session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:     breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt: &expiresAt,
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:            breakglassv1alpha1.DebugSessionModeKubectlDebug,
						TargetNamespace: "breakglass-debug",
						NamespaceConstraints: &breakglassv1alpha1.NamespaceConstraints{
							AllowedNamespaces: &breakglassv1alpha1.NamespaceFilter{SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"debug": "allowed"}}}},
						},
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{NodeDebug: &breakglassv1alpha1.NodeDebugConfig{Enabled: true}},
					},
				},
			}
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			namespaceReads := 0
			creates := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "namespace-uid", Labels: map[string]string{"debug": "allowed"}}},
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if ns, ok := obj.(*corev1.Namespace); ok && key.Name == "breakglass-debug" {
						namespaceReads++
						if namespaceReads > 1 {
							scenario.mutate(ns)
						}
					}
					return nil
				},
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					return cl.Create(ctx, obj, opts...)
				},
			}).Build()
			handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

			pod, err := handler.CreateNodeDebugPod(context.Background(), session, "worker-1", "operator@example.com")
			require.Error(t, err)
			assert.Nil(t, pod)
			assert.Contains(t, err.Error(), scenario.want)
			assert.Zero(t, creates, "namespace change must prevent privileged Pod creation")
		})
	}
}

func TestKubectlDebugHandler_CreateNodeDebugPodPreservesLiveStatusFromStaleSession(t *testing.T) {
	scheme := newKubectlTestScheme()
	ctx := context.Background()
	oldExpiry := metav1.NewTime(time.Now().UTC().Add(15 * time.Minute))
	renewedExpiry := metav1.NewTime(time.Now().UTC().Add(45 * time.Minute))

	targetClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "breakglass-debug-uid"}},
			&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-live-uid"}},
		).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
				obj.SetUID(types.UID("created-node-uid"))
				return cl.Create(ctx, obj, opts...)
			},
		}).
		Build()

	liveSession := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-session-12345678",
			Namespace:       "default",
			UID:             "session-live-uid",
			ResourceVersion: "2",
		},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "test-user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:        breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt:    &renewedExpiry,
			RenewalCount: 1,
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{
				User:     "active@example.com",
				Role:     breakglassv1alpha1.ParticipantRoleParticipant,
				JoinedAt: metav1.Now(),
			}},
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode:            breakglassv1alpha1.DebugSessionModeKubectlDebug,
				TargetNamespace: "breakglass-debug",
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					NodeDebug: &breakglassv1alpha1.NodeDebugConfig{
						Enabled:       true,
						AllowedImages: []string{"busybox:stable"},
					},
				},
			},
		},
	}
	staleSession := liveSession.DeepCopy()
	staleSession.ResourceVersion = "1"
	staleSession.Status.ExpiresAt = &oldExpiry
	staleSession.Status.RenewalCount = 0
	staleSession.Status.Participants = nil

	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(liveSession).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		Build()
	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	pod, err := handler.CreateNodeDebugPod(ctx, staleSession, "worker-1", "test-user@example.com")
	require.NoError(t, err)
	require.NotEmpty(t, pod.UID)

	stored := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, hubClient.Get(ctx, ctrlclient.ObjectKey{Name: liveSession.Name, Namespace: liveSession.Namespace}, stored))
	require.NotNil(t, stored.Status.ExpiresAt)
	assert.WithinDuration(t, renewedExpiry.Time, stored.Status.ExpiresAt.Time, time.Second)
	assert.Equal(t, int32(1), stored.Status.RenewalCount)
	require.Len(t, stored.Status.Participants, 1)
	assert.Equal(t, "active@example.com", stored.Status.Participants[0].User)
	assert.Contains(t, stored.Status.AllowedPods, breakglassv1alpha1.AllowedPodRef{
		Namespace: "breakglass-debug",
		Name:      pod.Name,
		UID:       string(pod.UID),
		NodeName:  "worker-1",
		Ready:     false,
	})
	assert.Contains(t, stored.Status.DeployedResources, breakglassv1alpha1.DeployedResourceRef{
		APIVersion: "v1",
		Kind:       "Pod",
		Name:       pod.Name,
		Namespace:  "breakglass-debug",
		UID:        string(pod.UID),
	})
}

func TestKubectlDebugHandler_FinalMutationFencePreventsPrivilegedCreates(t *testing.T) {
	scenarios := []struct {
		name   string
		mutate func(*breakglassv1alpha1.DebugSession)
	}{
		{
			name: "expiry equality",
			mutate: func(ds *breakglassv1alpha1.DebugSession) {
				expired := metav1.Now()
				ds.Status.ExpiresAt = &expired
			},
		},
		{
			name: "revocation",
			mutate: func(ds *breakglassv1alpha1.DebugSession) {
				ds.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
			},
		},
		{
			name: "participant removal",
			mutate: func(ds *breakglassv1alpha1.DebugSession) {
				ds.Status.Participants = nil
			},
		},
	}

	for _, scenario := range scenarios {
		t.Run("pod copy/"+scenario.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "copy-fence-session", Namespace: "default", UID: "copy-fence-session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "owner@example.com"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:        breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt:    &expiresAt,
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "debugger@example.com", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:         breakglassv1alpha1.DebugSessionModeKubectlDebug,
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{PodCopy: &breakglassv1alpha1.PodCopyConfig{Enabled: true, TargetNamespace: "production"}},
					},
				},
			}
			hubObject := session.DeepCopy()
			mutateHub := false
			mutationApplied := false
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(hubObject).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
						if err := cl.Get(ctx, key, obj, opts...); err != nil {
							return err
						}
						if mutateHub && !mutationApplied {
							scenario.mutate(obj.(*breakglassv1alpha1.DebugSession))
							mutationApplied = true
						}
						return nil
					},
				}).Build()
			creates := 0
			podReads := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "production", UID: "production-uid"}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "debug-copies", UID: "debug-copies-uid"}},
				&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "source-pod-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if _, ok := obj.(*corev1.Pod); ok && key.Name == "app" {
						podReads++
						if podReads == 2 {
							mutateHub = true
						}
					}
					return nil
				},
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					return cl.Create(ctx, obj, opts...)
				},
			}).Build()
			handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

			copyPod, err := handler.CreatePodCopy(context.Background(), session.DeepCopy(), "production", "app", "busybox:stable", "debugger@example.com")
			assert.Error(t, err)
			assert.Nil(t, copyPod)
			assert.True(t, mutationApplied, "the final session fence must be reached")
			assert.Zero(t, creates, "a revoked or expired session must not create a Pod copy")
		})

		t.Run("node debug/"+scenario.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "node-fence-session", Namespace: "default", UID: "node-fence-session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "owner@example.com"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:        breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt:    &expiresAt,
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "debugger@example.com", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:            breakglassv1alpha1.DebugSessionModeKubectlDebug,
						TargetNamespace: "breakglass-debug",
						KubectlDebug:    &breakglassv1alpha1.KubectlDebugConfig{NodeDebug: &breakglassv1alpha1.NodeDebugConfig{Enabled: true, AllowedImages: []string{"busybox:stable"}}},
					},
				},
			}
			hubObject := session.DeepCopy()
			mutateHub := false
			mutationApplied := false
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(hubObject).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
						if err := cl.Get(ctx, key, obj, opts...); err != nil {
							return err
						}
						if mutateHub && !mutationApplied {
							scenario.mutate(obj.(*breakglassv1alpha1.DebugSession))
							mutationApplied = true
						}
						return nil
					},
				}).Build()
			creates := 0
			nodeReads := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "breakglass-debug-uid"}},
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-fence-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
					if err := cl.Get(ctx, key, obj, opts...); err != nil {
						return err
					}
					if _, ok := obj.(*corev1.Node); ok && key.Name == "worker-1" {
						nodeReads++
						if nodeReads == 2 {
							mutateHub = true
						}
					}
					return nil
				},
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					return cl.Create(ctx, obj, opts...)
				},
			}).Build()
			handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

			debugPod, err := handler.CreateNodeDebugPod(context.Background(), session.DeepCopy(), "worker-1", "debugger@example.com")
			assert.Error(t, err)
			assert.Nil(t, debugPod)
			assert.Zero(t, creates, "a revoked or expired session must not create a privileged Node debug Pod")
		})
	}
}

func TestKubectlDebugHandler_FinalMutationFencePreventsEphemeralUpdate(t *testing.T) {
	scenarios := []struct {
		name   string
		mutate func(*breakglassv1alpha1.DebugSession)
	}{
		{
			name: "expiry equality",
			mutate: func(ds *breakglassv1alpha1.DebugSession) {
				expired := metav1.Now()
				ds.Status.ExpiresAt = &expired
			},
		},
		{
			name: "revocation",
			mutate: func(ds *breakglassv1alpha1.DebugSession) {
				ds.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
			},
		},
		{
			name: "participant removal",
			mutate: func(ds *breakglassv1alpha1.DebugSession) {
				ds.Status.Participants = nil
			},
		},
	}

	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			scheme := newKubectlTestScheme()
			expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "ephemeral-fence-session", Namespace: "default", UID: "ephemeral-fence-session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "owner@example.com"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:        breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt:    &expiresAt,
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "debugger@example.com", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:         breakglassv1alpha1.DebugSessionModeKubectlDebug,
						KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{EphemeralContainers: &breakglassv1alpha1.EphemeralContainersConfig{Enabled: true, AllowedImages: []string{"busybox:*"}}},
					},
				},
			}
			hubObject := session.DeepCopy()
			mutateHub := false
			mutationApplied := false
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(hubObject).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
						if err := cl.Get(ctx, key, obj, opts...); err != nil {
							return err
						}
						if mutateHub && !mutationApplied {
							scenario.mutate(obj.(*breakglassv1alpha1.DebugSession))
							mutationApplied = true
						}
						return nil
					},
				}).Build()
			podReads := 0
			updates := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "production", UID: "target-pod-uid"}}).
				WithInterceptorFuncs(interceptor.Funcs{
					Get: func(ctx context.Context, cl ctrlclient.WithWatch, key ctrlclient.ObjectKey, obj ctrlclient.Object, opts ...ctrlclient.GetOption) error {
						if err := cl.Get(ctx, key, obj, opts...); err != nil {
							return err
						}
						if _, ok := obj.(*corev1.Pod); ok && key.Name == "app" {
							podReads++
							if podReads == 2 {
								mutateHub = true
							}
						}
						return nil
					},
					SubResourceUpdate: func(ctx context.Context, cl ctrlclient.Client, subResourceName string, obj ctrlclient.Object, opts ...ctrlclient.SubResourceUpdateOption) error {
						updates++
						return cl.Update(ctx, obj)
					},
				}).Build()
			handler := newTestKubectlDebugHandlerWithReader(hubClient, hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

			err := handler.InjectEphemeralContainer(context.Background(), session.DeepCopy(), "production", "app", "debugger", "busybox:stable", nil, nil, "debugger@example.com")
			assert.Error(t, err)
			assert.Zero(t, updates, "a revoked or expired session must not update the target Pod")
		})
	}
}

func TestKubectlDebugHandler_CleanupKubectlDebugResources(t *testing.T) {
	scheme := newKubectlTestScheme()

	t.Run("no-op when KubectlDebugStatus is nil", func(t *testing.T) {
		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			Build()

		mockProvider := &mockClientProvider{}
		handler := newTestKubectlDebugHandler(hubClient, mockProvider)

		session := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-session",
				Namespace: "breakglass",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "test-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				KubectlDebugStatus: nil, // No kubectl debug status
			},
		}

		err := handler.CleanupKubectlDebugResources(context.Background(), session)
		require.NoError(t, err)
	})

	t.Run("retains terminal operation evidence without spoke client", func(t *testing.T) {
		requested := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
		terminalOperation := breakglassv1alpha1.KubectlDebugOperation{
			ID:    "terminal-op",
			Kind:  kubectlDebugOperationKindEphemeralContainer,
			State: breakglassv1alpha1.KubectlDebugOperationUnknown,
			TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
				Namespace: "default",
				Name:      "app-pod",
				UID:       "app-pod-uid",
			},
			EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
				Name:                  "debugger",
				Image:                 "busybox:latest",
				Command:               []string{"sh"},
				ContainerDigest:       ephemeralContainerDigest(&requested),
				SecurityContextDigest: securityContextDigest(nil),
				TTY:                   true,
				Stdin:                 true,
			},
			PreparedAt: stalePreparedAt(),
			Message:    "target Pod disappeared before the prepared operation outcome could be confirmed",
		}
		session := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ephemeral-only-session",
				Namespace: "breakglass",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "test-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				State: breakglassv1alpha1.DebugSessionStateTerminated,
				KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{
					Operations: []breakglassv1alpha1.KubectlDebugOperation{terminalOperation},
					EphemeralContainersInjected: []breakglassv1alpha1.EphemeralContainerRef{
						{
							PodName:       "app-pod",
							Namespace:     "default",
							ContainerName: "debugger",
						},
					},
				},
			},
		}
		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(session).
			WithStatusSubresource(session).
			Build()
		handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{err: assert.AnError})

		err := handler.CleanupKubectlDebugResources(context.Background(), session)
		require.NoError(t, err)

		var stored breakglassv1alpha1.DebugSession
		require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "breakglass", Name: "ephemeral-only-session"}, &stored))
		require.NotNil(t, stored.Status.KubectlDebugStatus)
		require.Len(t, stored.Status.KubectlDebugStatus.Operations, 1)
		assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, stored.Status.KubectlDebugStatus.Operations[0].State)
		require.Len(t, stored.Status.KubectlDebugStatus.EphemeralContainersInjected, 1)
	})

	t.Run("returns error when GetClient fails", func(t *testing.T) {
		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			Build()

		mockProvider := &mockClientProvider{
			err: assert.AnError,
		}
		handler := newTestKubectlDebugHandler(hubClient, mockProvider)

		session := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-session",
				Namespace: "breakglass",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "test-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{
					CopiedPods: []breakglassv1alpha1.CopiedPodRef{
						{CopyName: "pod-copy", CopyNamespace: "default"},
					},
				},
			},
		}

		err := handler.CleanupKubectlDebugResources(context.Background(), session)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to get client")
	})

	t.Run("cleans up copied pods and retains terminal operation evidence", func(t *testing.T) {
		requested := desiredEphemeralContainerForIntent("debugger", "busybox:latest", []string{"sh"}, nil)
		// Create target cluster client with a pod to delete
		targetClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod-copy",
					Namespace: "default",
					UID:       "copy-uid",
				},
			}).
			Build()

		session := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-session",
				Namespace: "breakglass",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "test-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				State: breakglassv1alpha1.DebugSessionStateTerminated,
				KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{
					Operations: []breakglassv1alpha1.KubectlDebugOperation{
						{
							ID:    "terminal-op",
							Kind:  kubectlDebugOperationKindEphemeralContainer,
							State: breakglassv1alpha1.KubectlDebugOperationUnknown,
							TargetPod: breakglassv1alpha1.KubectlDebugOperationTargetPod{
								Namespace: "default",
								Name:      "app-pod",
								UID:       "app-pod-uid",
							},
							EphemeralContainer: breakglassv1alpha1.KubectlDebugEphemeralContainerIntent{
								Name:                  "debugger",
								Image:                 "busybox:latest",
								Command:               []string{"sh"},
								ContainerDigest:       ephemeralContainerDigest(&requested),
								SecurityContextDigest: securityContextDigest(nil),
								TTY:                   true,
								Stdin:                 true,
							},
							PreparedAt: stalePreparedAt(),
							Message:    "target Pod changed during recovery",
						},
					},
					CopiedPods: []breakglassv1alpha1.CopiedPodRef{
						{CopyName: "pod-copy", CopyNamespace: "default", UID: "copy-uid"},
					},
				},
			},
		}

		// Create hub client with the session
		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(session).
			WithStatusSubresource(session).
			Build()

		mockProvider := &mockClientProvider{
			clients: map[string]ctrlclient.Client{
				"test-cluster": targetClient,
			},
		}
		handler := newTestKubectlDebugHandler(hubClient, mockProvider)

		err := handler.CleanupKubectlDebugResources(context.Background(), session)
		require.NoError(t, err)

		require.NotNil(t, session.Status.KubectlDebugStatus)
		require.Len(t, session.Status.KubectlDebugStatus.Operations, 1)
		assert.Equal(t, breakglassv1alpha1.KubectlDebugOperationUnknown, session.Status.KubectlDebugStatus.Operations[0].State)
		assert.Empty(t, session.Status.KubectlDebugStatus.CopiedPods)
	})

	t.Run("cleanup preserves live status from stale session", func(t *testing.T) {
		oldExpiry := metav1.NewTime(time.Now().UTC().Add(15 * time.Minute))
		renewedExpiry := metav1.NewTime(time.Now().UTC().Add(45 * time.Minute))
		ctx := context.Background()

		targetClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod-copy",
					Namespace: "default",
					UID:       "copy-uid",
				},
			}).
			Build()

		liveSession := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "test-session",
				Namespace:       "breakglass",
				ResourceVersion: "2",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "test-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				State:        breakglassv1alpha1.DebugSessionStateTerminated,
				ExpiresAt:    &renewedExpiry,
				RenewalCount: 1,
				Participants: []breakglassv1alpha1.DebugSessionParticipant{{
					User:     "active@example.com",
					Role:     breakglassv1alpha1.ParticipantRoleParticipant,
					JoinedAt: metav1.Now(),
				}},
				KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{
					CopiedPods: []breakglassv1alpha1.CopiedPodRef{
						{CopyName: "pod-copy", CopyNamespace: "default", UID: "copy-uid"},
					},
				},
			},
		}
		staleSession := liveSession.DeepCopy()
		staleSession.ResourceVersion = "1"
		staleSession.Status.ExpiresAt = &oldExpiry
		staleSession.Status.RenewalCount = 0
		staleSession.Status.Participants = nil

		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(liveSession).
			WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
			Build()
		handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
			clients: map[string]ctrlclient.Client{
				"test-cluster": targetClient,
			},
		})

		err := handler.CleanupKubectlDebugResources(ctx, staleSession)
		require.NoError(t, err)

		stored := &breakglassv1alpha1.DebugSession{}
		require.NoError(t, hubClient.Get(ctx, ctrlclient.ObjectKey{Name: liveSession.Name, Namespace: liveSession.Namespace}, stored))
		require.NotNil(t, stored.Status.ExpiresAt)
		assert.WithinDuration(t, renewedExpiry.Time, stored.Status.ExpiresAt.Time, time.Second)
		assert.Equal(t, int32(1), stored.Status.RenewalCount)
		require.Len(t, stored.Status.Participants, 1)
		assert.Equal(t, "active@example.com", stored.Status.Participants[0].User)
		assert.Nil(t, stored.Status.KubectlDebugStatus)
	})

	t.Run("preserves copied pods when deletion fails", func(t *testing.T) {
		targetClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "pod-copy",
					Namespace: "default",
				},
			}).
			WithInterceptorFuncs(interceptor.Funcs{
				Delete: func(_ context.Context, _ ctrlclient.WithWatch, _ ctrlclient.Object, _ ...ctrlclient.DeleteOption) error {
					return errors.New("delete denied")
				},
			}).
			Build()

		session := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-session",
				Namespace: "breakglass",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "test-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				State: breakglassv1alpha1.DebugSessionStateTerminated,
				KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{
					CopiedPods: []breakglassv1alpha1.CopiedPodRef{
						{CopyName: "pod-copy", CopyNamespace: "default"},
					},
				},
			},
		}

		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(session).
			WithStatusSubresource(session).
			Build()

		mockProvider := &mockClientProvider{
			clients: map[string]ctrlclient.Client{
				"test-cluster": targetClient,
			},
		}
		handler := newTestKubectlDebugHandler(hubClient, mockProvider)

		err := handler.CleanupKubectlDebugResources(context.Background(), session)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "delete copied pod")

		var updated breakglassv1alpha1.DebugSession
		require.NoError(t, hubClient.Get(context.Background(), ctrlclient.ObjectKey{Namespace: "breakglass", Name: "test-session"}, &updated))
		require.NotNil(t, updated.Status.KubectlDebugStatus)
		require.Len(t, updated.Status.KubectlDebugStatus.CopiedPods, 1)
		assert.Equal(t, "pod-copy", updated.Status.KubectlDebugStatus.CopiedPods[0].CopyName)
	})

	t.Run("wraps ErrClusterConfigNotFound for reconciler handling", func(t *testing.T) {
		hubClient := fake.NewClientBuilder().
			WithScheme(scheme).
			Build()

		// Simulate the error that would come from clusterClientAdapter when ClusterConfig is missing
		wrappedErr := fmt.Errorf("failed to get REST config: %w", cluster.ErrClusterConfigNotFound)
		mockProvider := &mockClientProvider{
			err: wrappedErr,
		}
		handler := newTestKubectlDebugHandler(hubClient, mockProvider)

		session := &breakglassv1alpha1.DebugSession{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "orphaned-session",
				Namespace: "breakglass",
			},
			Spec: breakglassv1alpha1.DebugSessionSpec{
				Cluster: "deleted-cluster",
			},
			Status: breakglassv1alpha1.DebugSessionStatus{
				KubectlDebugStatus: &breakglassv1alpha1.KubectlDebugStatus{
					CopiedPods: []breakglassv1alpha1.CopiedPodRef{
						{CopyName: "pod-copy", CopyNamespace: "default"},
					},
				},
			},
		}

		err := handler.CleanupKubectlDebugResources(context.Background(), session)
		require.Error(t, err)

		// Verify that the error wraps ErrClusterConfigNotFound so the reconciler can detect it
		assert.True(t, errors.Is(err, cluster.ErrClusterConfigNotFound),
			"error should wrap ErrClusterConfigNotFound for reconciler to handle gracefully")
	})
}

// TestCreateNodeDebugPod_StatusFailureDeletesOrphan is the regression test for
// #096. CreateNodeDebugPod creates a PRIVILEGED pod with hostPath "/" mounted
// read-write on the spoke cluster and then records it in the DebugSession status.
// If the status patch fails, the pod is absent from the very status lists that
// CleanupKubectlDebugResources / cleanupResources iterate, so nothing ever deletes
// it and it outlives its session indefinitely.
func TestCreateNodeDebugPod_StatusFailureDeletesOrphan(t *testing.T) {
	scheme := testScheme()

	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "orphan-node-session", Namespace: "default", UID: "orphan-node-session-uid"},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:         "test-cluster",
			RequestedBy:     "user@example.com",
			TargetNamespace: "breakglass-debug",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: func() *metav1.Time {
				at := metav1.NewTime(time.Now().UTC().Add(time.Hour))
				return &at
			}(),
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					NodeDebug: &breakglassv1alpha1.NodeDebugConfig{
						Enabled:       true,
						AllowedImages: []string{"busybox:stable"},
					},
				},
			},
		},
	}

	targetClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1", UID: "node-orphan-uid"}}).
		Build()

	// Hub client whose status patch always fails, simulating a lost lease, a
	// conflict storm, or a transient apiserver error at exactly the wrong moment.
	statusErr := errors.New("simulated status patch failure")
	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(_ context.Context, _ ctrlclient.Client, _ string, _ ctrlclient.Object, _ ctrlclient.Patch, _ ...ctrlclient.SubResourcePatchOption) error {
				return statusErr
			},
		}).
		Build()

	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	pod, err := handler.CreateNodeDebugPod(context.Background(), session, "node-1", "user@example.com")
	require.Error(t, err, "the status failure must be reported to the caller")
	assert.Nil(t, pod)

	// No privileged hostPath pod may be left behind on the spoke cluster.
	var pods corev1.PodList
	require.NoError(t, targetClient.List(context.Background(), &pods))
	assert.Empty(t, pods.Items,
		"a privileged hostPath:/ pod was orphaned on the spoke cluster: it is untracked "+
			"in the session status, so no cleanup path will ever delete it")
}

// TestCreatePodCopy_StatusFailureDeletesOrphan is the regression test for #095:
// the same create-then-status-patch ordering in the pod-copy path.
func TestCreatePodCopy_StatusFailureDeletesOrphan(t *testing.T) {
	scheme := testScheme()

	originalPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app-pod", Namespace: "default", UID: "orphan-copy-source-uid"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "nginx:latest"}},
		},
	}

	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "orphan-copy-session", Namespace: "default", UID: "orphan-copy-session-uid"},
		Spec: breakglassv1alpha1.DebugSessionSpec{
			Cluster:     "test-cluster",
			RequestedBy: "user@example.com",
		},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt: func() *metav1.Time {
				at := metav1.NewTime(time.Now().UTC().Add(time.Hour))
				return &at
			}(),
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Mode: breakglassv1alpha1.DebugSessionModeKubectlDebug,
				KubectlDebug: &breakglassv1alpha1.KubectlDebugConfig{
					PodCopy: &breakglassv1alpha1.PodCopyConfig{
						Enabled:         true,
						TargetNamespace: "default",
						TTL:             "1h",
					},
				},
			},
		},
	}

	sourceNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "default-uid"}}
	creates := 0
	targetClient := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(originalPod, sourceNS).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
				creates++
				obj.SetUID("copy-uid")
				return cl.Create(ctx, obj, opts...)
			},
		}).
		Build()

	statusErr := errors.New("simulated status patch failure")
	hubClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourcePatch: func(_ context.Context, _ ctrlclient.Client, _ string, _ ctrlclient.Object, _ ctrlclient.Patch, _ ...ctrlclient.SubResourcePatchOption) error {
				return statusErr
			},
		}).
		Build()

	handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{
		clients: map[string]ctrlclient.Client{"test-cluster": targetClient},
	})

	copyPod, err := handler.CreatePodCopy(context.Background(), session, "default", "app-pod", "busybox:latest", "user@example.com")
	require.ErrorIs(t, err, statusErr)
	assert.Nil(t, copyPod)
	assert.Equal(t, 1, creates)

	var pods corev1.PodList
	require.NoError(t, targetClient.List(context.Background(), &pods))
	// Only the original pod may remain.
	require.Len(t, pods.Items, 1, "the pod copy must not be orphaned on the spoke cluster")
	assert.Equal(t, "app-pod", pods.Items[0].Name)
}

func TestAllowedPodUnknownUIDDoesNotReplaceKnownIdentity(t *testing.T) {
	original := breakglassv1alpha1.AllowedPodRef{Namespace: "default", Name: "target", UID: "known-uid", NodeName: "node-a", Ready: true}
	status := &breakglassv1alpha1.DebugSessionStatus{AllowedPods: []breakglassv1alpha1.AllowedPodRef{original}}
	addAllowedPodIfMissing(status, breakglassv1alpha1.AllowedPodRef{Namespace: "default", Name: "target"})
	require.Equal(t, []breakglassv1alpha1.AllowedPodRef{original}, status.AllowedPods)
}

func TestKubectlDebugHandler_CreateNodeDebugPodRetriesFreshPolicyExceptionDenial(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		createdAt time.Duration
		creates   int
		wantErr   bool
	}{
		{name: "fresh exception is retried", createdAt: -time.Second, creates: 3},
		{name: "settled exception denial is final", createdAt: -time.Hour, creates: 1, wantErr: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			shortPolicyExceptionWindow(t, 30*time.Second)
			scheme := newKubectlTestScheme()
			expiresAt := metav1.NewTime(time.Now().UTC().Add(time.Hour))
			createdAt := time.Now().UTC().Add(scenario.createdAt).Format(time.RFC3339)
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "node-exception-session", Namespace: "default", UID: "node-exception-session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster", RequestedBy: "operator@example.com"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State:     breakglassv1alpha1.DebugSessionStateActive,
					ExpiresAt: &expiresAt,
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Mode:            breakglassv1alpha1.DebugSessionModeKubectlDebug,
						TargetNamespace: "breakglass-debug",
						KubectlDebug:    &breakglassv1alpha1.KubectlDebugConfig{NodeDebug: &breakglassv1alpha1.NodeDebugConfig{Enabled: true}},
					},
					AuxiliaryResourceStatuses: []breakglassv1alpha1.AuxiliaryResourceStatus{{
						Name: "node-debug-policy-exception", Kind: "PolicyException", APIVersion: "policies.kyverno.io/v1", Created: true, CreatedAt: &createdAt,
					}},
				},
			}
			hubClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(session).
				WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			creates := 0
			targetClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "breakglass-debug", UID: "namespace-uid"}},
				&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "node-uid"}},
			).WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, cl ctrlclient.WithWatch, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
					creates++
					if creates < 3 {
						return webhookDenial()
					}
					return cl.Create(ctx, obj, opts...)
				},
			}).Build()
			handler := newTestKubectlDebugHandler(hubClient, &mockClientProvider{clients: map[string]ctrlclient.Client{"test-cluster": targetClient}})

			pod, err := handler.CreateNodeDebugPod(context.Background(), session, "worker-1", "operator@example.com")
			assert.Equal(t, scenario.creates, creates)
			if scenario.wantErr {
				require.Error(t, err)
				assert.True(t, isAdmissionWebhookDenial(err))
				return
			}
			require.NoError(t, err)
			require.NotNil(t, pod)
		})
	}
}
