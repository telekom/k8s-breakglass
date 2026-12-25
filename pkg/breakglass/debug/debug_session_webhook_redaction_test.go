// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
)

type auditWebhookRoundTripper func(*http.Request) (*http.Response, error)

func (f auditWebhookRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAuditWebhookFailureDiagnosticsAreSafe(t *testing.T) {
	const destination = "https://collector.example/events?view=summary"
	for _, tc := range []struct {
		name             string
		url              string
		statusCode       int
		payload          map[string]interface{}
		expectedError    string
		expectedRequests int
	}{
		{name: "transport error", url: destination, expectedError: "failed to send audit webhook request", expectedRequests: 2},
		{name: "invalid URL", url: "https://[::1", expectedError: "failed to create audit webhook request"},
		{name: "HTTP failure", url: destination, statusCode: http.StatusServiceUnavailable, expectedError: "503", expectedRequests: 2},
		{name: "payload error", url: destination, payload: map[string]interface{}{"unsupported": make(chan int)}, expectedError: "failed to marshal audit payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			originalTransport := http.DefaultTransport
			requests := make(chan string, 2)
			http.DefaultTransport = auditWebhookRoundTripper(func(req *http.Request) (*http.Response, error) {
				requests <- req.URL.String()
				if tc.statusCode != 0 {
					return &http.Response{StatusCode: tc.statusCode, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				return nil, errors.New("connection failed")
			})
			t.Cleanup(func() { http.DefaultTransport = originalTransport })

			core, logs := observer.New(zap.WarnLevel)
			controller := &DebugSessionController{log: zap.New(core).Sugar()}
			dest := breakglassv1alpha1.AuditDestination{Type: "webhook", URL: tc.url}
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "test-session", Namespace: "test-namespace"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
						Audit: &breakglassv1alpha1.DebugSessionAuditConfig{Destinations: []breakglassv1alpha1.AuditDestination{dest}},
					},
				},
			}

			err := controller.sendWebhookEvent(context.Background(), dest, "DebugSessionFailed", session, tc.payload)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expectedError)
			assert.NotContains(t, err.Error(), tc.url)
			assert.NotContains(t, err.Error(), "/events")
			assert.NotContains(t, err.Error(), "view=summary")
			assert.NotContains(t, err.Error(), "connection failed")

			controller.sendToWebhookDestinations(context.Background(), session, "DebugSessionFailed", tc.payload)
			require.Eventually(t, func() bool {
				return logs.FilterMessage("Failed to send audit event to webhook destination").Len() == 1
			}, 2*time.Second, 10*time.Millisecond)
			entry := logs.FilterMessage("Failed to send audit event to webhook destination").All()[0]
			output := fmt.Sprintf("%s %#v", entry.Message, entry.ContextMap())
			for _, field := range entry.Context {
				output += fmt.Sprintf(" %s %s %v", field.Key, field.String, field.Interface)
			}
			assert.NotContains(t, output, tc.url)
			assert.NotContains(t, output, "/events")
			assert.NotContains(t, output, "view=summary")
			assert.NotContains(t, output, "connection failed")
			assert.Contains(t, output, "DebugSessionFailed")
			assert.Contains(t, output, "test-session")
			assert.Contains(t, output, tc.expectedError)
			assert.EqualValues(t, 0, entry.ContextMap()["destinationIndex"])
			require.Len(t, requests, tc.expectedRequests)
			for range tc.expectedRequests {
				assert.Equal(t, destination, <-requests)
			}
		})
	}
}
