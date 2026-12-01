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

package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/telekom/t-caas-go-library/pkg/redact"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
)

// ErrSerialization marks an event that cannot be delivered regardless of sink health.
var ErrSerialization = errors.New("audit event serialization failed")

// ErrRejected marks a payload that a healthy sink refused (for example HTTP
// 413 or a Kafka record that is too large). Resending the same payload
// cannot succeed, so it is not retried and does not trip circuit breakers.
var ErrRejected = errors.New("audit sink rejected the payload")

// permanentDeliveryError reports whether err cannot be fixed by retrying.
func permanentDeliveryError(err error) bool {
	return errors.Is(err, ErrSerialization) || errors.Is(err, ErrRejected)
}

// lossReason names the drop reason for a permanent delivery error.
func lossReason(err error) string {
	switch {
	case errors.Is(err, ErrRejected):
		return "rejected"
	case errors.Is(err, errSinkPanic):
		return "panic"
	}
	return "serialization"
}

// webhookStatusError wraps payload rejections (413, 422) with ErrRejected; a
// queued sink splits a rejected batch before it drops a single event. Other
// statuses, including 400 (gateways also return it for configuration errors),
// 401/403/404 and 5xx, are transient.
func webhookStatusError(url string, status int) error {
	switch status {
	case http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return fmt.Errorf("webhook %s returned error status: %d: %w", url, status, ErrRejected)
	}
	return fmt.Errorf("webhook %s returned error status: %d", url, status)
}

// Sink defines the interface for audit event destinations.
type Sink interface {
	// Write sends an audit event to the sink.
	Write(ctx context.Context, event *Event) error

	// Close releases any resources held by the sink.
	Close() error

	// Name returns the sink's identifier.
	Name() string
}

// LogSink writes audit events to a structured logger.
type LogSink struct {
	logger *zap.Logger
}

type redactedError struct {
	message string
	cause   error
}

func (e redactedError) Error() string { return e.message }
func (e redactedError) Unwrap() error { return e.cause }

func redactHTTPError(err error) error {
	if err == nil {
		return nil
	}
	return redactedError{message: "HTTP request failed", cause: err}
}

func redactURL(raw string) string {
	safe := redact.URL(raw)
	if safe == "[redacted invalid URL]" {
		return "<invalid-url>"
	}
	u, err := url.Parse(safe)
	if err != nil {
		return "<invalid-url>"
	}
	u.Path, u.RawPath = "", ""
	return u.String()
}

// NewLogSink creates a new LogSink.
func NewLogSink(logger *zap.Logger) *LogSink {
	return &LogSink{logger: logger.Named("audit")}
}

// Write logs the audit event.
func (s *LogSink) Write(_ context.Context, event *Event) error {
	fields := []zap.Field{
		zap.String("event_id", event.ID),
		zap.String("event_type", string(event.Type)),
		zap.String("severity", string(event.Severity)),
		zap.Time("timestamp", event.Timestamp),
		zap.String("actor_user", event.Actor.User),
		zap.String("target_kind", event.Target.Kind),
		zap.String("target_name", event.Target.Name),
	}

	if event.Actor.IdentityProvider != "" {
		fields = append(fields, zap.String("actor_idp", event.Actor.IdentityProvider))
	}
	if len(event.Actor.Groups) > 0 {
		fields = append(fields, zap.Strings("actor_groups", event.Actor.Groups))
	}
	if event.Actor.SourceIP != "" {
		fields = append(fields, zap.String("actor_ip", event.Actor.SourceIP))
	}
	if event.Target.Namespace != "" {
		fields = append(fields, zap.String("target_namespace", event.Target.Namespace))
	}
	if event.Target.Cluster != "" {
		fields = append(fields, zap.String("target_cluster", event.Target.Cluster))
	}
	if event.RequestContext != nil {
		if event.RequestContext.SessionName != "" {
			fields = append(fields, zap.String("session_name", event.RequestContext.SessionName))
		}
		if event.RequestContext.EscalationName != "" {
			fields = append(fields, zap.String("escalation_name", event.RequestContext.EscalationName))
		}
		if event.RequestContext.CorrelationID != "" {
			fields = append(fields, zap.String("correlation_id", event.RequestContext.CorrelationID))
		}
	}

	// Add details as a JSON field
	if len(event.Details) > 0 {
		if detailsJSON, err := json.Marshal(event.Details); err == nil {
			fields = append(fields, zap.String("details", string(detailsJSON)))
		}
	}

	s.logger.Info("audit_event", fields...)
	return nil
}

// Close is a no-op for LogSink.
func (s *LogSink) Close() error {
	return nil
}

// Name returns the sink identifier.
func (s *LogSink) Name() string {
	return "log"
}

// WebhookSink sends audit events to an external HTTP endpoint.
// It supports both single-event and batch writes for efficiency.
type WebhookSink struct {
	name       string
	url        string
	batchURL   string // Optional: separate URL for batch requests
	httpClient *http.Client
	headers    map[string]string
	logger     *zap.Logger
	// Counters are atomic: queued delivery calls one sink from several workers.
	eventsWritten  atomic.Int64
	eventsFailed   atomic.Int64
	batchesWritten atomic.Int64
}

// WebhookSinkConfig configures a WebhookSink.
type WebhookSinkConfig struct {
	Name     string
	URL      string
	BatchURL string // Optional: separate endpoint for batch writes (e.g., /events/batch)
	Headers  map[string]string
	Timeout  time.Duration
	TLS      *tls.Config
}

// NewWebhookSink creates a new WebhookSink.
func NewWebhookSink(cfg WebhookSinkConfig, logger *zap.Logger) *WebhookSink {
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}

	batchURL := cfg.BatchURL
	if batchURL == "" {
		batchURL = cfg.URL // Use same URL for batch if not specified
	}

	httpClient := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if cfg.TLS != nil {
		defaultTransport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			defaultTransport = &http.Transport{}
		}
		transport := defaultTransport.Clone()
		transport.TLSClientConfig = cfg.TLS.Clone()
		httpClient.Transport = transport
	}

	sink := &WebhookSink{
		name:       cfg.Name,
		url:        cfg.URL,
		batchURL:   batchURL,
		httpClient: httpClient,
		headers:    cfg.Headers,
		logger:     logger.Named("webhook-sink"),
	}

	sink.logger.Info("Webhook audit sink created",
		zap.String("name", cfg.Name),
		zap.String("url", redactURL(cfg.URL)),
		zap.String("batchURL", redactURL(batchURL)),
		zap.Duration("timeout", timeout))

	return sink
}

// Write sends the audit event to the webhook.
func (s *WebhookSink) Write(ctx context.Context, event *Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		s.eventsFailed.Add(1)
		return fmt.Errorf("failed to marshal audit event: %w: %w", ErrSerialization, err)
	}
	return s.post(ctx, body, event)
}

// post sends one JSON body for event to the webhook URL.
func (s *WebhookSink) post(ctx context.Context, body []byte, event *Event) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		err = redactHTTPError(err)
		s.eventsFailed.Add(1)
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		err = redactHTTPError(err)
		s.eventsFailed.Add(1)
		s.logger.Debug("webhook request failed",
			zap.String("url", redactURL(s.url)),
			zap.String("event_id", event.ID),
			zap.String("event_type", string(event.Type)),
			zap.String("error", err.Error()))
		return fmt.Errorf("failed to send audit event to %s: %w", redactURL(s.url), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		s.eventsFailed.Add(1)
		s.logger.Debug("webhook returned error",
			zap.String("url", redactURL(s.url)),
			zap.String("event_id", event.ID),
			zap.String("event_type", string(event.Type)),
			zap.Int("status_code", resp.StatusCode))
		return webhookStatusError(redactURL(s.url), resp.StatusCode)
	}

	s.eventsWritten.Add(1)
	s.logger.Debug("webhook event sent successfully",
		zap.String("event_id", event.ID),
		zap.String("event_type", string(event.Type)))

	return nil
}

// WriteBatch sends multiple audit events to the webhook in a single request.
// This implements the BatchSink interface for efficient bulk operations.
func (s *WebhookSink) WriteBatch(ctx context.Context, events []*Event) error {
	if len(events) == 0 {
		return nil
	}

	// Wrap events in a batch payload
	batchPayload := struct {
		Events []*Event `json:"events"`
		Count  int      `json:"count"`
	}{
		Events: events,
		Count:  len(events),
	}

	body, err := json.Marshal(batchPayload)
	if err != nil {
		s.eventsFailed.Add(int64(len(events)))
		return fmt.Errorf("failed to marshal batch payload: %w: %w", ErrSerialization, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.batchURL, bytes.NewReader(body))
	if err != nil {
		err = redactHTTPError(err)
		s.eventsFailed.Add(int64(len(events)))
		return fmt.Errorf("failed to create batch request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Batch-Size", fmt.Sprintf("%d", len(events)))
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		err = redactHTTPError(err)
		s.eventsFailed.Add(int64(len(events)))
		s.logger.Debug("webhook batch request failed",
			zap.String("url", redactURL(s.batchURL)),
			zap.Int("batch_size", len(events)),
			zap.String("error", err.Error()))
		return fmt.Errorf("failed to send audit batch to %s: %w", redactURL(s.batchURL), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		s.eventsFailed.Add(int64(len(events)))
		s.logger.Debug("webhook batch returned error",
			zap.String("url", redactURL(s.batchURL)),
			zap.Int("batch_size", len(events)),
			zap.Int("status_code", resp.StatusCode))
		return webhookStatusError(redactURL(s.batchURL), resp.StatusCode)
	}

	s.eventsWritten.Add(int64(len(events)))
	s.batchesWritten.Add(1)
	s.logger.Debug("webhook batch sent successfully",
		zap.Int("batch_size", len(events)),
		zap.Int64("total_events", s.eventsWritten.Load()))

	return nil
}

// Stats returns the webhook sink statistics.
func (s *WebhookSink) Stats() (written, failed, batches int64) {
	return s.eventsWritten.Load(), s.eventsFailed.Load(), s.batchesWritten.Load()
}

// Close is a no-op for WebhookSink.
func (s *WebhookSink) Close() error {
	s.logger.Info("closing webhook audit sink",
		zap.String("name", s.name),
		zap.Int64("events_written", s.eventsWritten.Load()),
		zap.Int64("events_failed", s.eventsFailed.Load()),
		zap.Int64("batches_written", s.batchesWritten.Load()))
	return nil
}

// Name returns the sink identifier.
func (s *WebhookSink) Name() string {
	if s.name != "" {
		return s.name
	}
	return "webhook"
}

// KubernetesEventSink creates Kubernetes Events for audit entries.
type KubernetesEventSink struct {
	recorder events.EventRecorder
	// Only emit events for these types (empty means all)
	includeTypes map[EventType]bool
}

// NewKubernetesEventSink creates a new KubernetesEventSink.
func NewKubernetesEventSink(recorder events.EventRecorder, includeTypes []EventType) *KubernetesEventSink {
	typeMap := make(map[EventType]bool)
	for _, t := range includeTypes {
		typeMap[t] = true
	}
	return &KubernetesEventSink{
		recorder:     recorder,
		includeTypes: typeMap,
	}
}

// Write creates a Kubernetes Event for the audit entry.
func (s *KubernetesEventSink) Write(_ context.Context, event *Event) error {
	// Filter by event type if configured
	if len(s.includeTypes) > 0 && !s.includeTypes[event.Type] {
		return nil
	}

	// Map severity to Kubernetes event type
	eventType := corev1.EventTypeNormal
	if event.Severity == SeverityWarning || event.Severity == SeverityCritical {
		eventType = corev1.EventTypeWarning
	}

	message := fmt.Sprintf("[%s] %s by %s on %s/%s",
		event.Type,
		event.Severity,
		event.Actor.User,
		event.Target.Kind,
		event.Target.Name,
	)

	if len(event.Details) > 0 {
		if reason, ok := event.Details["reason"].(string); ok {
			message += fmt.Sprintf(" - %s", reason)
		}
	}

	if s.recorder != nil {
		reason := kubernetesEventReason(event.Type)
		target := event.Target
		if target.APIGroup == "" {
			if apiGroup, ok := event.Details["apiGroup"].(string); ok {
				target.APIGroup = apiGroup
			}
		}
		s.recorder.Eventf(kubernetesEventTarget(target), nil, eventType, reason, reason, "%s", message)
	}
	return nil
}

func kubernetesEventTarget(target Target) *metav1.PartialObjectMetadata {
	kind := target.Kind
	if kind == "" {
		kind = "AuditEvent"
	}

	return &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{
			APIVersion: kubernetesEventTargetAPIVersion(target),
			Kind:       kind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      target.Name,
			Namespace: target.Namespace,
		},
	}
}

func kubernetesEventTargetAPIVersion(target Target) string {
	if strings.Contains(target.APIGroup, "/") {
		return target.APIGroup
	}
	if target.APIGroup == "breakglass.t-caas.telekom.com" || isBreakglassEventTargetKind(target.Kind) {
		return "breakglass.t-caas.telekom.com/v1alpha1"
	}
	if target.APIGroup != "" {
		return target.APIGroup + "/v1"
	}
	return "v1"
}

func isBreakglassEventTargetKind(kind string) bool {
	switch kind {
	case "AuditConfig",
		"BreakglassEscalation",
		"BreakglassSession",
		"ClusterConfig",
		"DebugPodTemplate",
		"DebugSession",
		"DebugSessionClusterBinding",
		"DebugSessionTemplate",
		"DenyPolicy",
		"IdentityProvider",
		"MailProvider":
		return true
	default:
		return false
	}
}

func kubernetesEventReason(eventType EventType) string {
	parts := strings.FieldsFunc(string(eventType), func(r rune) bool {
		return r == '.' || r == '_' || r == '-'
	})
	var builder strings.Builder
	for _, part := range parts {
		if part == "" {
			continue
		}
		builder.WriteString(strings.ToUpper(part[:1]))
		builder.WriteString(part[1:])
	}
	if builder.Len() == 0 {
		return "AuditEvent"
	}
	return builder.String()
}

// Close is a no-op for KubernetesEventSink.
func (s *KubernetesEventSink) Close() error {
	return nil
}

// Name returns the sink identifier.
func (s *KubernetesEventSink) Name() string {
	return "kubernetes"
}

// MultiSink writes to multiple sinks concurrently.
type MultiSink struct {
	sinks  []Sink
	logger *zap.Logger
}

// NewMultiSink creates a sink that writes to multiple destinations.
func NewMultiSink(sinks []Sink, logger *zap.Logger) *MultiSink {
	return &MultiSink{
		sinks:  sinks,
		logger: logger,
	}
}

// Write sends the event to all sinks.
func (s *MultiSink) Write(ctx context.Context, event *Event) error {
	var lastErr error
	for _, sink := range s.sinks {
		if err := sink.Write(ctx, event); err != nil {
			// Use string representation to avoid noisy stacktraces for transient errors
			s.logger.Warn("audit sink write failed",
				zap.String("sink", sink.Name()),
				zap.String("error", err.Error()))
			lastErr = err
		}
	}
	return lastErr
}

// Close closes all sinks.
func (s *MultiSink) Close() error {
	var lastErr error
	for _, sink := range s.sinks {
		if err := sink.Close(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// Name returns the sink identifier.
func (s *MultiSink) Name() string {
	return "multi"
}
