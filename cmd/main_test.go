// SPDX-FileCopyrightText: 2025 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/cli"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/impersonation"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	crcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type cacheManager struct {
	ctrl.Manager
	informers *informertest.FakeInformers
}

func (m cacheManager) GetCache() crcache.Cache { return m.informers }

func TestAPIOnlyInvalidatesWarmClusterAlias(t *testing.T) {
	ctx := t.Context()
	log := zap.NewNop().Sugar()
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	scheme.AddKnownTypeWithName(corev1.SchemeGroupVersion.WithKind("Secret"), &metav1.PartialObjectMetadata{})
	mgr := cacheManager{informers: &informertest.FakeInformers{Scheme: scheme}}
	first := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Name: "spoke", Namespace: "one"}}
	first.Spec.ConstrainedImpersonation = &breakglassv1alpha1.ConstrainedImpersonationConfig{
		Support: breakglassv1alpha1.ConstrainedImpersonationDisabled,
	}
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(first).Build()
	provider := cluster.NewClientProvider(hub, log)
	cfg := &cli.Config{EnableAPI: true, EnableControllers: false}
	require.NoError(t, registerClusterCacheHandlers(ctx, cfg, mgr, provider, log))
	_, err := provider.GetAcrossAllNamespaces(ctx, first.Name)
	require.NoError(t, err)

	capabilities := breakglass.ProbeCapabilityCache()
	for _, key := range []string{first.Name, "one/spoke", "two/spoke"} {
		t.Cleanup(func() { breakglass.ForgetProbeCapability(key) })
		capabilities.RecordConfigured(key, impersonation.SupportNo, impersonation.ModeLegacy)
	}
	second := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Name: first.Name, Namespace: "two"}}
	require.NoError(t, hub.Create(ctx, second))
	informer, err := mgr.informers.FakeInformerFor(ctx, second)
	require.NoError(t, err)
	informer.Add(second)
	require.Equal(t, impersonation.SupportUnknown, capabilities.Get(first.Name).Support)
	require.Equal(t, impersonation.SupportUnknown, capabilities.Get("two/spoke").Support)
	require.Equal(t, impersonation.SupportNo, capabilities.Get("one/spoke").Support)
	_, err = provider.GetAcrossAllNamespaces(ctx, first.Name)
	require.ErrorContains(t, err, "multiple ClusterConfigs")
	capabilities.RecordProbe("two/spoke", impersonation.ModeUserInfo, true, "v1.36.0")
	require.NoError(t, hub.Delete(ctx, second))
	informer.Delete(second)
	require.Equal(t, impersonation.SupportUnknown, capabilities.Get("two/spoke").Support)
	require.Equal(t, impersonation.SupportNo, capabilities.Get("one/spoke").Support)
	found, err := provider.GetAcrossAllNamespaces(ctx, first.Name)
	require.NoError(t, err)
	require.Equal(t, first.Namespace, found.Namespace)

	capabilities.RecordConfigured(first.Name, impersonation.SupportNo, impersonation.ModeLegacy)
	statusOnly := first.DeepCopy()
	statusOnly.ResourceVersion = "status-update"
	informer.Update(first, statusOnly)
	require.Equal(t, impersonation.SupportNo, capabilities.Get(first.Name).Support)
	require.Equal(t, impersonation.SupportNo, capabilities.Get("one/spoke").Support)
	next := statusOnly.DeepCopy()
	next.Generation++
	next.ResourceVersion = "spec-update"
	next.Spec.ConstrainedImpersonation.Support = breakglassv1alpha1.ConstrainedImpersonationAuto
	informer.Update(statusOnly, next)
	require.Equal(t, impersonation.SupportUnknown, capabilities.Get(first.Name).Support)
	require.Equal(t, impersonation.SupportUnknown, capabilities.Get("one/spoke").Support)

	mgr.informers.Error = errors.New("watch unavailable")
	require.ErrorIs(t, registerClusterCacheHandlers(ctx, cfg, mgr, provider, log), mgr.informers.Error)
	require.ErrorIs(t, registerClusterCacheHandlers(ctx, &cli.Config{EnableControllers: true}, mgr, provider, log), mgr.informers.Error)

	core, logs := observer.New(zap.InfoLevel)
	require.NoError(t, registerClusterCacheHandlers(ctx, &cli.Config{EnableFrontend: true}, mgr, provider, zap.New(core).Sugar()))
	entries := logs.All()
	require.Len(t, entries, 1)
	require.Subset(t, entries[0].ContextMap(), map[string]any{"enable_api": false, "enable_controllers": false})
}

func TestResolveStringConfig(t *testing.T) {
	tests := []struct {
		name         string
		cliValue     string
		configValue  string
		defaultValue string
		want         string
	}{
		{"cli wins over config and default", "cli", "cfg", "def", "cli"},
		{"config wins over default when cli empty", "", "cfg", "def", "cfg"},
		{"default used when cli and config empty", "", "", "def", "def"},
		{"all empty returns empty", "", "", "", ""},
		{"cli empty string ignored", "", "cfg", "", "cfg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveStringConfig(tt.cliValue, tt.configValue, tt.defaultValue)
			if got != tt.want {
				t.Errorf("resolveStringConfig(%q, %q, %q) = %q, want %q",
					tt.cliValue, tt.configValue, tt.defaultValue, got, tt.want)
			}
		})
	}
}

func float64Ptr(v float64) *float64 { return &v }

func TestResolveOTelSamplingRate(t *testing.T) {
	tests := []struct {
		name         string
		cliValue     float64
		configValue  *float64
		defaultValue float64
		want         float64
	}{
		{"cli explicit 0.5 wins", 0.5, float64Ptr(0.8), 1.0, 0.5},
		{"cli explicit 0 (disable sampling) is preserved", 0.0, float64Ptr(0.8), 1.0, 0.0},
		{"cli sentinel -1 falls through to config", -1, float64Ptr(0.8), 1.0, 0.8},
		{"cli sentinel -1 and config 0 disables sampling", -1, float64Ptr(0), 1.0, 0.0},
		{"cli sentinel -1 and no config uses default", -1, nil, 0.5, 0.5},
		{"cli explicit 1.0 wins over config", 1.0, float64Ptr(0.5), 0.5, 1.0},
		{"all defaults (no config set)", -1, nil, 1.0, 1.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveOTelSamplingRate(tt.cliValue, tt.configValue, tt.defaultValue)
			if got != tt.want {
				t.Errorf("resolveOTelSamplingRate(%v, %v, %v) = %v, want %v",
					tt.cliValue, tt.configValue, tt.defaultValue, got, tt.want)
			}
		})
	}
}

func TestAwaitShutdownSignal_Signal(t *testing.T) {
	log := zap.NewNop().Sugar()
	sigChan := make(chan os.Signal, 1)
	errCh := make(chan error, 1)

	// Send signal immediately
	sigChan <- os.Interrupt

	err := awaitShutdownSignal(sigChan, errCh, log)
	if err != nil {
		t.Errorf("expected nil error on signal, got %v", err)
	}
}

func TestAwaitShutdownSignal_Error(t *testing.T) {
	log := zap.NewNop().Sugar()
	sigChan := make(chan os.Signal, 1)
	errCh := make(chan error, 1)

	expectedErr := errors.New("background component crashed")
	errCh <- expectedErr

	err := awaitShutdownSignal(sigChan, errCh, log)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, expectedErr) {
		t.Errorf("expected error %v, got %v", expectedErr, err)
	}
}

func TestAwaitShutdownSignal_SignalWithUnbufferedErrorChannel(t *testing.T) {
	log := zap.NewNop().Sugar()
	sigChan := make(chan os.Signal, 1)
	errCh := make(chan error)

	// errCh is unbuffered and empty, so only the signal path is selectable.
	// Verifies that the function returns nil when only a signal is received,
	// even when the error channel is present but not ready.
	sigChan <- os.Interrupt

	// Try multiple times to ensure consistent behavior
	for i := 0; i < 10; i++ {
		// Drain and refill the channel for each iteration
		select {
		case <-sigChan:
		default:
		}
		sigChan <- os.Interrupt

		done := make(chan error, 1)
		go func() {
			done <- awaitShutdownSignal(sigChan, errCh, log)
		}()

		select {
		case err := <-done:
			if err != nil {
				t.Errorf("iteration %d: expected nil, got %v", i, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("iteration %d: timed out waiting for shutdown signal", i)
		}
	}
}

func TestAwaitShutdownSignal_BothChannelsReady(t *testing.T) {
	log := zap.NewNop().Sugar()
	sigChan := make(chan os.Signal, 1)
	errCh := make(chan error, 1)

	// Both channels are ready simultaneously — returns promptly without panic.
	expectedErr := errors.New("component failed")
	sigChan <- os.Interrupt
	errCh <- expectedErr

	err := awaitShutdownSignal(sigChan, errCh, log)
	// When both are selectable, Go's select is non-deterministic.
	// We accept either outcome: nil (signal won) or the error (error won).
	if err != nil && !errors.Is(err, expectedErr) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestArtifactDeploymentRequiresControllersOnlyWhenEnabled(t *testing.T) {
	for _, artifacts := range []bool{false, true} {
		for _, controllers := range []bool{false, true} {
			err := validateArtifactDeployment(artifacts, controllers)
			if (err != nil) != (artifacts && !controllers) {
				t.Fatalf("artifacts=%v controllers=%v: %v", artifacts, controllers, err)
			}
		}
	}
}

func TestServerTLSValidatedOnlyWithHTTPListener(t *testing.T) {
	// require mode with an unmounted client CA is invalid for the listener.
	server := config.Server{TLSCertFile: "tls.crt", TLSKeyFile: "tls.key", ClientAuth: config.ClientAuthRequire, ClientCAFile: "/nonexistent/ca.crt"}
	if err := validateServerTLS(server, false); err != nil {
		t.Fatalf("HTTP listener disabled: %v", err)
	}
	if err := validateServerTLS(server, true); err == nil {
		t.Fatal("HTTP listener enabled: want error for unreadable client CA")
	}
}

func TestServerWebhookTLSValidatedWithHTTPListener(t *testing.T) {
	server := config.Server{ListenAddress: ":8080", TLSCertFile: "tls.crt", TLSKeyFile: "tls.key",
		Webhook: config.ServerWebhook{ListenAddress: ":8443", ClientAuth: config.ClientAuthRequire}}
	if err := validateServerTLS(server, false); err != nil {
		t.Fatalf("HTTP listener disabled: %v", err)
	}
	err := validateServerTLS(server, true)
	if err == nil || !strings.Contains(err.Error(), "server.webhook.clientAuth") {
		t.Fatalf("HTTP listener enabled: want server.webhook error, got %v", err)
	}
}

func TestServerPlainHTTPValidatedWithHTTPListener(t *testing.T) {
	server := config.Server{ListenAddress: ":8080", TLSAcceptPlainHTTP: true}
	if err := validateServerTLS(server, false); err != nil {
		t.Fatalf("HTTP listener disabled: %v", err)
	}
	err := validateServerTLS(server, true)
	if err == nil || !strings.Contains(err.Error(), "server.tlsAcceptPlainHTTP") {
		t.Fatalf("HTTP listener enabled: want server.tlsAcceptPlainHTTP error, got %v", err)
	}
}
