# Audit Configuration

The breakglass controller includes an extremely granular, non-blocking audit system that captures all actions on a cluster. Audit events are sent to configurable sinks including Kafka with TLS/mTLS support.

## Overview

The audit system is designed for:
- **Extreme Granularity**: Captures 120+ event types covering every Kubernetes operation including non-resource URLs
- **Async by default**: Events are queued; optional backpressure has bounded waits; paths that need a delivery receipt write synchronously and fail closed
- **High Throughput**: Handles thousands of events per second with batching and backpressure
- **Multiple Sinks**: Send events to Kafka, webhooks, structured logs, or Kubernetes Events
- **Flexible Filtering**: Include/exclude by event type, user, namespace, or resource
- **Sampling**: Reduce volume for high-frequency events while always capturing critical ones

## AuditConfig CRD

The `AuditConfig` is a **cluster-scoped** resource that configures auditing globally:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: AuditConfig
metadata:
  name: audit-config
  # Note: No namespace - cluster-scoped resource
spec:
  enabled: true
  
  queue:
    size: 100000      # Buffer 100k events
    workers: 5        # 5 concurrent sink writers
    dropOnFull: true  # Never block - drop if full
  
  sinks:
    - name: kafka-primary
      type: kafka
      kafka:
        brokers:
          - kafka-0:9093
          - kafka-1:9093
        topic: breakglass-audit
        tls:
          enabled: true
          caSecretRef:
            name: kafka-ca
            namespace: breakglass-system  # REQUIRED - must be controller namespace
        sasl:
          mechanism: SCRAM-SHA-512
          credentialsSecretRef:
            name: kafka-credentials
            namespace: breakglass-system  # REQUIRED - must be controller namespace
```

## Security: Secret Namespace Enforcement

**All secrets MUST be in the same namespace as the breakglass controller** (typically `breakglass-system`). This is enforced for security - the controller cannot read secrets from arbitrary namespaces. If the controller namespace is not configured, secret references are rejected before any Secret lookup.

```yaml
# ✅ CORRECT - secrets in controller namespace
caSecretRef:
  name: kafka-ca
  namespace: breakglass-system

# ❌ WRONG - secrets in other namespaces are rejected
caSecretRef:
  name: kafka-ca
  namespace: some-other-namespace  # Will fail validation
```

## Sink Types

### Kafka Sink

The Kafka sink supports:
- **TLS encryption** with CA certificates
- **mTLS** with client certificates
- **SASL authentication**: PLAIN, SCRAM-SHA-256, SCRAM-SHA-512
- **Batching** for high throughput
- **Compression**: none, gzip, snappy, lz4, zstd

```yaml
sinks:
  - name: kafka-prod
    type: kafka
    kafka:
      brokers:
        - kafka-0.kafka.svc:9093
        - kafka-1.kafka.svc:9093
        - kafka-2.kafka.svc:9093
      topic: breakglass-audit-events
      
      # TLS configuration
      tls:
        enabled: true
        caSecretRef:
          name: kafka-ca-cert       # Secret with ca.crt key
        clientCertSecretRef:
          name: kafka-client-cert   # Secret with tls.crt and tls.key
      
      # SASL authentication
      sasl:
        mechanism: SCRAM-SHA-512    # PLAIN, SCRAM-SHA-256, or SCRAM-SHA-512
        credentialsSecretRef:
          name: kafka-credentials   # Secret with username and password keys
      
      # Performance tuning
      batchSize: 100                # Events per batch
      batchTimeoutSeconds: 1        # Max wait before flush
      requiredAcks: -1              # -1=all, 0=none, 1=leader
      compression: snappy           # none, gzip, snappy, lz4, zstd
      async: false                  # true for fire-and-forget
```

### Webhook Sink

Send events to external HTTP endpoints (SIEM, log aggregators):

```yaml
sinks:
  - name: splunk
    type: webhook
    minSeverity: warning  # Only warnings and critical
    webhook:
      url: https://splunk.example.com/services/collector/event
      headers:
        Content-Type: application/json
      authSecretRef:
        name: splunk-hec-token      # Secret with 'token' key for Bearer auth
        namespace: breakglass-system
      timeoutSeconds: 10
      tls:
        caSecretRef:
          name: splunk-ca
          namespace: breakglass-system
      batchSize: 50                 # Send events in batches
```

`authSecretRef` is optional and supports either a `token` key for `Bearer`
authentication or `username` and `password` keys for Basic authentication. If
`headers` already contains an `Authorization` header, that explicit header is
kept. `tls.caSecretRef` loads a `ca.crt` key into the webhook HTTP client's
trust store, while `tls.insecureSkipVerify` disables certificate verification
for private test endpoints and should not be used in production.

Webhook delivery always uses `POST`, does not follow redirects, and succeeds
only for a `2xx` response. Redirect and other response codes keep required
audit delivery pending.

Webhook sink diagnostics show only the URL origin, not its path or query.
Debug-session webhook failure logs identify the destination by its index in
the resolved template and report the failure stage or HTTP status, rather
than transport error details.

### Chat Notifications (Slack and Mattermost)

Set `webhook.payloadFormat: slack` to post approval notifications to a Slack or
Mattermost incoming webhook. The default, `json`, keeps the audit event body
described above.

```yaml
sinks:
  - name: chat
    type: webhook
    eventTypes:
      - session.requested
      - debug_session.created
    webhook:
      url: https://hooks.slack.com/services/T000/B000/XXXX
      payloadFormat: slack
```

A `slack` sink posts one `{"text": "..."}` request per event, with no
`X-Batch-Size` header. It rejects `batchUrl` and `batchSize` greater than 1.
Mattermost accepts the same body.

Messages exist for `session.requested`, `session.approved`, `session.denied`,
`session.expired`, `session.withdrawn`, `debug_session.created`,
`debug_session.approved`, `debug_session.rejected`,
`debug_session.approval_timeout` and `debug_session.expired`. They name the
session, the requester, the group (sessions) or template (debug sessions), the
cluster, and a link built from `frontend.baseURL`:

- `session.requested`: `<baseURL>/session/<name>/approve`
- other session events: `<baseURL>/session/<name>`
- debug session events: `<baseURL>/debug-sessions/<name>`

Without `frontend.baseURL`, messages have no link. Every other event type gets
one generic line with the event type, target and cluster. Set `eventTypes` to
the notifications you want; the AuditConfig webhook warns about a `slack` sink
without `eventTypes`.

A channel message reaches everyone in the channel and bypasses the
per-recipient email controls (`disableNotifications`, `notificationExclusions`,
`hiddenFromUI`). For this reason, messages never contain the request reason,
approver names or approver groups. In every string taken from an event, `&`,
`<` and `>` are escaped as `&amp;`, `&lt;` and `&gt;`, so a value such as
`<!channel>` cannot mention a Slack channel. `@` is replaced with the fullwidth
`＠` (U+FF20), so a value such as `@channel` or `@here` cannot mention a
Mattermost channel. Control characters such as newlines become spaces.

Messages come from audit events. Debug sessions whose template sets
`spec.audit.enabled: false` emit no audit events and therefore no chat
messages. The webhook URL is a credential: restrict read access to
AuditConfig objects.

A `slack` sink is **advisory**. The required synchronous audit path (see
[Filtering](#filtering)) skips it: it is not written, its `eventTypes` filter
is not checked, and it cannot provide a durable delivery receipt.

### Log Sink

Write events to structured logs (always available, useful for debugging):

```yaml
sinks:
  - name: logs
    type: log
    log:
      level: info
      format: json
```

### Kubernetes Event Sink

Create Kubernetes Events for session lifecycle:

```yaml
sinks:
  - name: k8s-events
    type: kubernetes
    eventTypes:
      - session.termination_intent
      - session.requested
      - session.approved
      - session.revoked
```

## Event Types

The versioned consumer contract (JSON Schema, Kafka key and headers, delivery
semantics, per-type details) is in [Audit event schema](audit-event-schema.md).

The audit system captures 120+ event types organized by category:

### Session Events
- `session.requested` - Session requested by user
- `session.approved` - Session approved by approver
- `session.denied` - Session denied by approver
- `session.rejected` - Session auto-rejected by policy
- `session.withdrawn` / `session.dropped` - Session withdrawn or dropped by its requester
- `session.activated` - Session now active
- `session.expired` - Session ended by the controller, with the actor `system`.
  `details.expirationReason` is `timeExpired`, `approvalTimeout` (the request was
  not approved in time), `idleTimeout`, `clusterDeleted` (its `ClusterConfig` was
  deleted),
  `scheduledSessionExpiredBeforeActivation` or `missingScheduledStartTime`.
  Duplicate cleanup sends `session.termination_intent` instead. Only its records
  left from an older release still send this type, with
  `details.reason: duplicateCleanup`
- `session.termination_intent` - Duplicate-cleanup decision stored with the terminal state before delivery
- `session.revoked` - Session manually revoked
- `session.extended` - Session duration extended
- `session.validated` / `session.invalidated` - Session validation
- `session.approval_unverified_groups` - Approval used unverified JWT groups after a cluster-side lookup failure

### Access Events (per-request granularity)
- `access.allowed` / `access.granted` - Access permitted
- `access.denied` - Access denied
- `access.denied.policy` - Denied by DenyPolicy
- `access.checked` - Authorization check performed

### Kubernetes Resource Operations
- `resource.get` / `resource.list` / `resource.watch`
- `resource.create` / `resource.update` / `resource.patch`
- `resource.delete` / `resource.deletecollection`
- `resource.exec` / `resource.attach` / `resource.logs`
- `resource.portforward` / `resource.proxy`
- `resource.impersonate` / `resource.scale`
- `resource.approve` / `resource.sign` / `resource.bind`

### Non-Resource URL Events (metrics server, health endpoints)
These capture access to non-API endpoints:
- `nonresource.access` - Generic non-resource URL access
- `nonresource.metrics` - Access to /metrics (Prometheus, metrics-server)
- `nonresource.healthz` - Access to /healthz endpoints
- `nonresource.readyz` - Access to /readyz endpoints
- `nonresource.livez` - Access to /livez endpoints
- `nonresource.version` - Access to /version
- `nonresource.api` - Access to /api, /apis discovery
- `nonresource.openapi` - Access to /openapi/v2, /openapi/v3
- `nonresource.logs` - Access to /logs
- `nonresource.swagger` - Access to Swagger UI

### Secret Access (high security)
- `secret.accessed` / `secret.created`
- `secret.updated` / `secret.deleted`
- `configmap.accessed` / `serviceaccount.used`
- `token.generated` / `token.validated` / `token.revoked`

### RBAC Events
- `role.created` / `role.updated` / `role.deleted`
- `rolebinding.created` / `rolebinding.updated` / `rolebinding.deleted`
- `clusterrole.created` / `clusterrole.updated` / `clusterrole.deleted`
- `clusterrolebinding.created` / `clusterrolebinding.updated` / `clusterrolebinding.deleted`

### Debug Session Events
- `debug_session.created` / `debug_session.started`
- `debug_session.approved` / `debug_session.rejected`
- `debug_session.renewed` / `debug_session.validation_failed`
- `debug_session.cleanup_failed` / `debug_session.cleanup_recovered` / `debug_session.cleanup_acknowledged` (from a DebugSessionCleanupAcknowledgement) (`cleanup_failed` is emitted once per distinct residual set, not per retry; see [DebugSession cleanup recovery](debug-session-cleanup.md))
- `debug_session.attached` / `debug_session.terminated`
- `debug_session.failed` / `debug_session.expired` / `debug_session.approval_timeout`
- `debug_session.binding_unresolved` (each controller replica repeats it at most once per hour for a session and reason, not per retry; see [Explicit `bindingRef` failures](debug-session-cluster-binding.md#explicit-bindingref-failures-are-indeterminate-not-no-binding))
- `debug_session.command` / `debug_session.file_access`
- `debug_session.terminal_recording_started` / `debug_session.terminal_recording_finalized` / `debug_session.terminal_recording_failed` / `debug_session.terminal_recording_accessed` (see [terminal recording](terminal-recording.md#audit-events))

New lifecycle and API audit producers include the session namespace. Legacy
`DebugSessionCreated` and `DebugSessionTerminated` manager helpers omit it;
consumers of those helpers cannot disambiguate equal names across namespaces.

### Authentication Events
- `auth.attempt` / `auth.success` / `auth.failure`
- `auth.mfa` / `auth.token_issued` / `auth.token_refresh`

## Filtering

Control which events are captured. Configured filters are enforced before
events reach sinks: global event-type filters run before manager queueing and
synchronous writes, and global user, namespace, resource, and event-type filters
are applied at every sink. Sink-local `eventTypes` and `minSeverity` filters
then further narrow each sink's output. Exclude filters take precedence over
include filters.

Required duplicate-cleanup delivery uses `session.termination_intent`. Every
configured sink and global filter must accept that event; filtering it out keeps
the terminal session's intent pending without restoring access. Cleanup stores
the terminal state and intent in one status update, then delivers the event and
records acknowledgement. At least one
sink must return a durable receipt. Kafka can
acknowledge required delivery only with
`async: false` and nonzero `requiredAcks`. Kubernetes Events and controller logs
remain useful operational outputs, but they do not provide a durable delivery
receipt and cannot satisfy required delivery by themselves. If any configured
sink cannot be constructed, required auditing remains unavailable and duplicate
cleanup fails closed until configuration is repaired, unless the previous
pipeline stays active (see [Reload failures](#reload-failures)).
The same rule applies to the node-maintenance
`debug_session.node_maintenance.execution_intent` event and to the admission
recipe events `debug_session.admission_recipe.applied`, `.drift` and
`.reverted`: the target write waits for their delivery. Advisory chat sinks
(`webhook.payloadFormat: slack`) are the exception: required delivery skips
them, so a narrow chat sink next to an unfiltered durable sink does not block
these events. A chat sink alone cannot satisfy required delivery.

```yaml
spec:
  filtering:
    # Include only specific events
    includeEventTypes:
      - session.*
      - access.denied*
      - secret.*
    
    # Exclude noisy events
    excludeEventTypes:
      - resource.list
      - resource.watch
    
    # Filter by user (supports globs)
    excludeUsers:
      - "system:serviceaccount:kube-system:*"
      - "system:node:*"
    
    # Filter by namespace
    excludeNamespaces:
      patterns:
        - kube-system
        - kube-public
    
    # Filter by resource type
    includeResources:
      - secrets
      - configmaps
      - pods
```

### Namespace Filtering with Labels

Use `includeNamespaces.patterns` and `excludeNamespaces.patterns` for the general
AuditConfig event stream. For example:

```yaml
spec:
  filtering:
    includeNamespaces:
      patterns: ["prod-*", "staging-*"]
    excludeNamespaces:
      patterns: ["kube-*"]
```

Label selectors require `target.namespaceLabels`, which general controller event
emitters do not populate from target clusters. Inclusion selector terms match
only events carrying labels; they are not a general namespace label lookup.

**Upgrade compatibility:** enabled AuditConfigs containing
`excludeNamespaces.selectorTerms` are rejected during reload with
`Ready=False` / `ReloadFailed`. An invalid addition leaves the working
pipeline active only if **every** running AuditConfig is still present,
enabled and unchanged. An invalid edit to a running config, or removing or
disabling one while another is rejected, stops new delivery and makes
API-only replicas unready. At startup or after disablement there is no
pipeline to retain. See [Reload failures](#reload-failures). Convert selector
exclusions to namespace patterns before upgrading or applying the configuration.

Direct users of the filtered-sink library can supply namespace labels and use
selector exclusions; absent labels fail closed in that lower-level API.

## Sampling

For high-volume environments, sample frequent events:

```yaml
spec:
  sampling:
    rate: "0.1"  # Sample 10% of high-volume events
    
    # These events are sampled
    highVolumeEventTypes:
      - resource.get
      - resource.list
      - resource.watch
      - api.request
    
    # These are ALWAYS captured (never sampled)
    alwaysCaptureEventTypes:
      - session.requested
      - session.approved
      - access.denied
      - secret.accessed
      - policy.violation
```

> **Sensitive event guarantee:** The following event types are **never sampled**
> regardless of the `rate` setting: session request/approve/deny/reject/expire/
> revoke/withdraw/drop/invalidation/termination intent/unverified-group approval,
> access denial, secret CRUD, auth failure, debug session create/start/reject/
> terminate/fail/expire/approval-timeout/binding-unresolved, cluster role binding
> create/delete, resource impersonation, policy bypass/violation, and pod
> security deny/warning/override. When the manager's main async queue is full,
> asynchronous emission drops the event, sensitive or not, and counts it in
> `breakglass_audit_events_dropped_total{reason="queue_full"}`. It never writes
> to a sink synchronously, because asynchronous emitters include the
> authorization webhook: a synchronous write to a stalled sink (for example a
> Kafka broker that is down) would hold the SubjectAccessReview answer. A
> sustained non-zero `queue_full` count indicates that the sinks cannot keep
> up. Code paths that need a delivery receipt (cleanup termination intents,
> node maintenance intents) emit synchronously and fail closed;
> `breakglass_audit_sensitive_events_sync_written_total` counts those writes.
> With `queue.dropOnFull: false`, asynchronous emission still waits for queue
> capacity up to five seconds or the caller's deadline, for every caller.

## Queue Configuration

Tune the async queue for your throughput:

```yaml
spec:
  queue:
    size: 100000      # Buffer up to 100k events
    workers: 5        # 5 parallel sink writers
    dropOnFull: true  # Drop with metrics when full (non-blocking)
    retryAttempts: 8
    retryInitialBackoffMillis: 1000
    retryMaxBackoffMillis: 10000
    retryTimeoutSeconds: 60
    dropAfterRetryWindow: false  # transitional opt-out, see below
```

Failed writes retain the same batch and event IDs while retrying. After the
retry window the worker keeps the batch and retries it every
`retryMaxBackoffMillis` until the sink recovers, so an outage longer than the
window only loses events that no longer fit in the queue (counted as
`queue_full`/`enqueue_timeout`). `dropAfterRetryWindow: true` is a transitional
opt-out that restores dropping the batch with reason `retry_exhausted`. `dropOnFull: false` blocks enqueue up
to the caller deadline or five seconds. Each config's settings apply to its own
sinks; the manager's shared ingress settings still come from the first
enabled config by name.
These are bounded in-memory retries, not a durable outbox. See
[audit delivery and immutable identity](audit-delivery.md) for limits, duplicate
delivery semantics and the additive session/resource UID fields.

**Recommendations:**
- Production: `size: 100000`, `workers: 5-10`
- High-volume: `size: 500000`, `workers: 20`
- Low-latency: `size: 10000`, `workers: 3`, smaller batches

## Per-Sink Filtering

Each sink can have its own event type and severity filters:

```yaml
sinks:
  # All events to Kafka
  - name: kafka-all
    type: kafka
    kafka: {...}
  
  # Only security events to SIEM
  - name: siem
    type: webhook
    minSeverity: warning
    eventTypes:
      - access.denied*
      - secret.*
      - policy.violation
      - pod_security.*
      - auth.failure
    webhook: {...}
  
  # Session events as K8s Events
  - name: k8s
    type: kubernetes
    eventTypes:
      - session.*
```

## Reload failures

Each API replica loads and refreshes its own pipeline, even with
`--enable-controllers=false`. These API-only pods only **read** AuditConfigs;
the controller pool owns status and reconciliation Events. Allow cluster-wide
`get`, `list` and `watch` on AuditConfigs, credential reads in the controller
namespace and access to each destination, including Event permissions for a
Kubernetes sink. The API-only manager's `/readyz` fails while the pipeline
is unavailable, including before initial sync. An intentionally disabled
configuration or a retained working pipeline passes this check. It does not
probe sink delivery; monitor each pod's queues and errors separately.

A reload builds the new sinks (Secret reads, TLS and SASL setup) without
blocking audit emitters or the authorization webhook, and within 30 seconds.
If the reload fails (an invalid or unavailable AuditConfig, a missing or slow
Secret, a TLS setup error), the last working audit pipeline stays active only
while every AuditConfig it was built from is still enabled with an unchanged
spec: for example a new AuditConfig whose Secret cannot be read, or a resync
while a broker is down. A removed, disabled or changed AuditConfig (for
example a removed or changed sink) is never kept: the pipeline stops taking
new events, and auditing is configured but unavailable, so operations that require a durable
audit event fail closed until a reload succeeds. Each AuditConfig of the
failed reload reports `Ready=False` / `ReloadFailed` with a Warning event, the
reconciler retries, and
`breakglass_audit_config_reloads_total{status="kept_previous"}` counts each
kept pipeline. Without a previous pipeline (for example on startup), auditing
is also configured but unavailable. Disabling or deleting all AuditConfigs
stops auditing.

The reconciler also reloads every 10 minutes. A reload whose enabled
AuditConfigs (names and specs) and sink Secrets (resource versions)
are unchanged does nothing and counts as
`breakglass_audit_config_reloads_total{status="unchanged"}`, so it no longer
resets sink clients, circuit breakers or queues. A rotated Secret is picked
up by the next resync. When a reload replaces the pipeline with a new one, new
events go to the new pipeline at once, and the old pipeline first finishes
the events it still holds, including events in retry, for up to its longest
`queue.retryTimeoutSeconds`, and then closes. Events it still holds then
(for example retained during a broker outage) are handed to the sink with the
same AuditConfig, sink type, sink name and destination in the new pipeline (or a later one, if several
reloads follow each other); only a sink removed by the change drops them
with reason `shutdown`. A sink that was removed by that change can therefore
still receive events that were emitted before it. When
auditing stops (all AuditConfigs disabled or deleted, or a changed
AuditConfig that cannot be built), the old pipeline closes at once with the
regular five-second shutdown drain. Controller shutdown ends the wait.

## Sink status

Each AuditConfig reports its sinks in `status.sinkStatuses` and in the
`SinksHealthy` condition. A sink is ready when its circuit breaker is not
open, its queue is less than 80% full, and its latest delivery succeeded (or
it has not failed yet). An idle sink keeps the result of its latest delivery.
`lastError` is shown only while the sink is not ready. While a sink is not
ready, the reconciler refreshes the status every 30 seconds instead of every
10 minutes (each refresh also counts as an `unchanged` reload), so a sink
shows `ready: true` within 30 seconds of its first successful delivery after
an outage.

## Metrics

The audit system exposes Prometheus metrics:

- `breakglass_audit_config_reloads_total{status="..."}` - Reloads by result (`success`, `unchanged`, `disabled`, `error`, `kept_previous`, `reconciler_error`); an unchanged resync counts as `unchanged`, not `success`
- `breakglass_audit_events_processed_total` - Events successfully written
- `breakglass_audit_events_dropped_total{sink="...",reason="..."}` - Events lost to overflow, enqueue timeout, circuit rejection or retry exhaustion
- `breakglass_audit_sink_errors_total{sink="..."}` - Errors by sink
- `breakglass_audit_sink_latency_seconds{sink="..."}` - Write latency histogram
- `breakglass_audit_circuit_breaker_state{sink="..."}` - Per-sink circuit state (`0` closed, `1` open, `2` half-open)
- `breakglass_audit_circuit_breaker_rejections_total{sink="..."}` - Writes rejected while a sink circuit is open
- `breakglass_audit_circuit_breaker_state_transitions_total{sink="...",from="...",to="..."}` - Circuit state transitions

Kafka and webhook sinks use the maintained `github.com/sony/gobreaker/v2` library behind these metrics while keeping the public audit sink health/state contract unchanged.

## Examples

See [config/samples/audit_config_kafka.yaml](../config/samples/audit_config_kafka.yaml) for complete examples including:
- Full Kafka with TLS and SCRAM authentication
- Development Kafka (no auth)
- Webhook to SIEM
- Multi-sink configuration

## Secrets Format

### Kafka CA Certificate
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: kafka-ca-cert
type: Opaque
data:
  ca.crt: <base64-encoded-ca-certificate>
```

### Kafka Client Certificate (mTLS)
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: kafka-client-cert
type: kubernetes.io/tls
data:
  tls.crt: <base64-encoded-client-cert>
  tls.key: <base64-encoded-client-key>
```

### Kafka SASL Credentials
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: kafka-credentials
type: Opaque
stringData:
  username: kafka-user
  password: secret-password
```

### Webhook Bearer Token
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: webhook-auth
  namespace: breakglass-system
type: Opaque
stringData:
  token: your-bearer-token
```

For Basic authentication, use `username` and `password` instead of `token`:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: webhook-basic-auth
  namespace: breakglass-system
type: Opaque
stringData:
  username: audit-user
  password: audit-password
```
## Secret reference namespace

Kafka TLS CA, client certificate, and SASL credential Secret references must set
an explicit namespace equal to the controller namespace. Empty namespaces are
validation errors and are never defaulted or read.

Before a DebugSession template snapshot exists, API, controller and cleanup-routine lifecycle audit events use the
live template audit policy through the authorization reader. Once captured, the
snapshot policy is authoritative. If the pre-snapshot policy cannot be read, the
event is suppressed with a warning; the committed lifecycle action is not rolled back.
Legacy sessions without a template reference retain the default enabled audit policy.
Expiry and approval-timeout events apply the same policy regardless of whether
the controller or periodic cleanup routine wins the status update.

Policy lookup failures, including transient failures, do not default auditing to enabled: that could expose events from an explicitly opted-out template. Suppression can lose a lifecycle event and does not enqueue a durable retry; the warning records that limitation. Captured policy avoids this lookup and remains authoritative.

An intentionally disabled AuditConfig reports `Ready=True` with reason
`AuditingDisabled` after reconciliation. It contributes no active sinks and does
not enable auditing. Enabled configurations with validation, reload, or sink
health failures still report failure independently of intentional disablement.
