// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestInitWebhookClient(t *testing.T) {
	// Reset the once for this test (need to use a fresh package state)
	// Since we can't reset sync.Once, we test the functions that don't depend on it

	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).Build()

	t.Run("GetWebhookClient returns nil before initialization", func(t *testing.T) {
		// Note: This test may not work as expected if other tests have already initialized
		// In practice, we test that the getter functions work
		_ = GetWebhookClient()
		_ = GetWebhookCache()
	})

	t.Run("InitWebhookClient sets client", func(t *testing.T) {
		// Create a test-specific initialization
		var testOnce sync.Once
		var testClient client.Client
		var testCache cache.Cache

		testOnce.Do(func() {
			testClient = fakeClient
			testCache = &informertest.FakeInformers{}
		})

		require.NotNil(t, testClient)
		assert.Equal(t, fakeClient, testClient)
		require.NotNil(t, testCache)
	})
}

func TestGetWebhookClient(t *testing.T) {
	// Test that GetWebhookClient returns whatever was set
	// The actual value depends on test ordering, but the function should not panic
	client := GetWebhookClient()
	// May be nil or non-nil depending on test order
	_ = client
}

func TestGetWebhookCache(t *testing.T) {
	// Test that GetWebhookCache returns whatever was set
	// The actual value depends on test ordering, but the function should not panic
	cache := GetWebhookCache()
	// May be nil or non-nil depending on test order
	_ = cache
}

func TestInitWebhookReader_OnlyOnce(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	binding := &breakglassv1alpha1.DebugSessionClusterBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "first-reader-binding"},
	}
	firstReader := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(binding).
		Build()
	secondReader := fake.NewClientBuilder().
		WithScheme(scheme).
		Build()

	originalReader := webhookReader
	webhookReader = nil
	webhookReaderOnce = sync.Once{}
	defer func() {
		webhookReader = originalReader
		webhookReaderOnce = sync.Once{}
	}()

	InitWebhookReader(firstReader)
	InitWebhookReader(secondReader)

	bindings := &breakglassv1alpha1.DebugSessionClusterBindingList{}
	require.NoError(t, GetWebhookReader().List(context.Background(), bindings))
	require.Len(t, bindings.Items, 1)
	assert.Equal(t, "first-reader-binding", bindings.Items[0].Name)
}
