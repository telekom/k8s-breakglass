# CLI Flags Reference

Complete reference for all command-line flags available in the breakglass controller.

**Implementation:** `cmd/main.go`

## Overview

The breakglass controller supports 40+ configuration flags that can be set via:
1. **Command-line arguments**: `breakglass-controller --flag-name=value`
2. **Environment variables**: `FLAG_NAME=value breakglass-controller`

API, controller, and cleanup roles require `--breakglass-namespace` or `BREAKGLASS_NAMESPACE`. Other flags have defaults. The individual flag examples below assume `BREAKGLASS_NAMESPACE` is already set for these roles.

## Quick Start

### Single Instance Deployment

```bash
breakglass-controller \
  --enable-leader-election=false \
  --enable-frontend=true \
  --enable-api=true \
  --enable-cleanup=true \
  --enable-webhooks=true \
  --breakglass-namespace=breakglass-system
```

### Multi-Replica Deployment

```bash
breakglass-controller \
  --enable-leader-election=true \
  --enable-frontend=true \
  --enable-api=true \
  --enable-cleanup=true \
  --enable-webhooks=true \
  --breakglass-namespace=breakglass-system
```

### Webhook-Only Instance

This serves **CRD admission only**. For SubjectAccessReview (SAR) authorization,
use the [authorization replica pattern](./scaling-and-leader-election.md#pattern-2-dedicated-authorization-replicas).

```bash
breakglass-controller \
  --enable-frontend=false \
  --enable-api=false \
  --enable-controllers=false \
  --enable-cleanup=false \
  --leader-elect-id=breakglass-admission \
  --enable-webhooks=true
```

## Flag Categories

### Debug and Logging

#### `--log-level`

Minimum level of the log lines the controller writes

| Property | Value |
|----------|-------|
| **Type** | `string` (`debug`, `info`, `warn`, `error`) |
| **Default** | `info` (`debug` with `--debug`) |
| **Environment** | `LOG_LEVEL` |
| **Example** | `--log-level=debug` |

#### `--log-format`

Log output format

| Property | Value |
|----------|-------|
| **Type** | `string` (`json`, `console`) |
| **Default** | `json` (`console` with `--debug`) |
| **Environment** | `LOG_FORMAT` |
| **Example** | `--log-format=json` |

`json` writes one JSON object per line with the fields documented in
[Logging and Debugging](logging-and-debugging.md#json-fields). `console` writes
human-readable development output and is not meant for log collection.

```bash
breakglass-controller --log-level=debug --log-format=json
```

#### `--debug` (deprecated)

Alias for `--log-level=debug`. Without `--log-format` or `LOG_FORMAT` it also
selects `--log-format=console`, so it produces the same output as before.
It cannot be combined with a `--log-level` other than `debug`.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | none |
| **Example** | `--debug` (use `--log-level=debug --log-format=console`) |

### Webhook Server Configuration

#### `--webhook-bind-address`

The address the webhook server binds to (host:port)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `0.0.0.0:9443` |
| **Environment** | `WEBHOOK_BIND_ADDRESS` |
| **Example** | `--webhook-bind-address=:9443` |

```bash
# Listen on all interfaces
breakglass-controller --webhook-bind-address=0.0.0.0:9443

# Listen on localhost only
breakglass-controller --webhook-bind-address=127.0.0.1:9443
```

#### `--webhook-cert-path`

Directory containing the webhook server certificate

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `/tmp/k8s-webhook-server/serving-certs` |
| **Environment** | `WEBHOOK_CERT_PATH` |
| **Example** | `--webhook-cert-path=/etc/webhook/certs` |

```bash
breakglass-controller --webhook-cert-path=/etc/webhook/certs
```

#### `--webhook-cert-name`

Name of the webhook certificate file in the cert directory

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `tls.crt` |
| **Environment** | `WEBHOOK_CERT_NAME` |
| **Example** | `--webhook-cert-name=cert.pem` |

#### `--webhook-cert-key`

Name of the webhook key file in the cert directory

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `tls.key` |
| **Environment** | `WEBHOOK_CERT_KEY` |
| **Example** | `--webhook-cert-key=key.pem` |

#### `--webhook-service-name`

Name of the deployed breakglass service

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `breakglass-webhook-service` |
| **Environment** | `WEBHOOK_SERVICE_NAME` |
| **Example** | `--webhook-service-name=breakglass-system-webhook-service` |

#### `--webhook-validating-config-name`

Name of the ValidatingWebhookConfiguration object for the webhook

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (empty) |
| **Environment** | `WEBHOOK_VALIDATING_CONFIG_NAME` |
| **Example** | `--webhook-validating-config-name=breakglass-validating-webhook-configuration` |

#### `--webhook-cert-generation`

Enable certificate generation for the webhook

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `WEBHOOK_CERT_GENERATION` |
| **Example** | `--webhook-cert-generation=true` |

---

### Metrics Server Configuration

#### `--metrics-bind-address`

The address the metrics endpoint binds to (host:port)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `0.0.0.0:8081` |
| **Environment** | `METRICS_BIND_ADDRESS` |
| **Example** | `--metrics-bind-address=:8081` |

```bash
# Enable metrics
breakglass-controller --metrics-bind-address=:8081

# Disable metrics
breakglass-controller --metrics-bind-address=0
```

#### `--metrics-secure`

If set, metrics endpoint is served securely via HTTPS

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `METRICS_SECURE` |
| **Example** | `--metrics-secure` |

```bash
breakglass-controller --metrics-secure --metrics-cert-path=/etc/metrics/certs
```

#### `--metrics-cert-path`

Directory containing metrics server certificate (when `--metrics-secure` is enabled)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (empty) |
| **Environment** | `METRICS_CERT_PATH` |
| **Example** | `--metrics-cert-path=/etc/metrics/certs` |

#### `--metrics-cert-name`

Name of metrics certificate file

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `tls.crt` |
| **Environment** | `METRICS_CERT_NAME` |

#### `--metrics-cert-key`

Name of metrics key file

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `tls.key` |
| **Environment** | `METRICS_CERT_KEY` |

---

### Webhook Metrics Server Configuration

#### `--webhooks-metrics-bind-address`

The address the webhook metrics endpoint binds to (separate from reconciler metrics)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (empty - uses reconciler metrics) |
| **Environment** | `WEBHOOKS_METRICS_BIND_ADDRESS` |
| **Example** | `--webhooks-metrics-bind-address=:8083` |

```bash
# Separate metrics server for webhooks
breakglass-controller \
  --metrics-bind-address=:8081 \
  --webhooks-metrics-bind-address=:8083
```

If empty, webhook metrics will use the reconciler metrics address.

#### `--webhooks-metrics-secure`

If set, webhook metrics endpoint is served securely via HTTPS

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `WEBHOOKS_METRICS_SECURE` |

#### `--webhooks-metrics-cert-path`

Directory containing webhook metrics certificate

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (empty) |
| **Environment** | `WEBHOOKS_METRICS_CERT_PATH` |

#### `--webhooks-metrics-cert-name`

Name of webhook metrics certificate file

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `tls.crt` |
| **Environment** | `WEBHOOKS_METRICS_CERT_NAME` |

#### `--webhooks-metrics-cert-key`

Name of webhook metrics key file

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `tls.key` |
| **Environment** | `WEBHOOKS_METRICS_CERT_KEY` |

---

### Health Probe Configuration

#### `--health-probe-bind-address`

The address the health probe endpoint binds to (for liveness and readiness checks)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `:8082` |
| **Environment** | `PROBE_BIND_ADDRESS` |
| **Example** | `--health-probe-bind-address=:8082` |

```bash
breakglass-controller --health-probe-bind-address=:8082
```

Used by Kubernetes probes:
```yaml
livenessProbe:
  httpGet:
    path: /healthz
    port: 8082

readinessProbe:
  httpGet:
    path: /readyz
    port: 8082
```

---

### Leader Election Configuration

#### `--enable-leader-election`

Enable leader election for running multiple instances

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_LEADER_ELECTION` |
| **Example** | `--enable-leader-election=false` |

```bash
# Enable (default - recommended for HA)
breakglass-controller --enable-leader-election=true

# Disable (for single instance or testing)
breakglass-controller --enable-leader-election=false
```

When **enabled** (multi-replica):
- Only one replica becomes leader
- Background loops (cleanup, status updater) run only on leader
- Automatic failover when leader crashes

When **disabled** (single instance):
- All replicas act as leaders
- All background loops run on all replicas (causes duplicate work in multi-replica)
- Useful for testing or single-instance deployments

See [Scaling and Leader Election](./scaling-and-leader-election.md) for detailed information.

#### `--leader-elect-namespace`

The namespace where the leader election lease will be created

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (pod's namespace) |
| **Environment** | `LEADER_ELECT_NAMESPACE` |
| **Example** | `--leader-elect-namespace=breakglass-system` |

```bash
# Use specific namespace
breakglass-controller --leader-elect-namespace=breakglass-system

# Use pod's namespace (default)
breakglass-controller --leader-elect-namespace=
```

#### `--leader-elect-id`

The ID used for leader election

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `breakglass.telekom.io` |
| **Environment** | `LEADER_ELECT_ID` |
| **Example** | `--leader-elect-id=breakglass.example.com` |

```bash
breakglass-controller --leader-elect-id=breakglass.example.com
```

This ID is used as the Lease name in Kubernetes and must be unique across deployments.

---

### HTTP/2 Configuration

#### `--enable-http2`

Enable HTTP/2 for metrics and webhook servers

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `ENABLE_HTTP2` |
| **Example** | `--enable-http2` |

```bash
breakglass-controller --enable-http2
```

⚠️ **Security Note**: HTTP/2 has known vulnerabilities (CVE-2023-44487, CVE-2024-3156). Leave disabled unless required.

When disabled (default):
- HTTP/1.1 only
- More secure configuration

When enabled:
- HTTP/2 support added
- Requires careful security review

---

### Webhook Component Configuration

#### `--enable-webhooks`

Enable the CRD admission webhook manager. This flag does not control SAR
authorization on either listener.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_WEBHOOKS` |
| **Example** | `--enable-webhooks=false` |

```bash
# Enable webhooks (default)
breakglass-controller --enable-webhooks=true

# Disable webhooks (for API-only deployments)
breakglass-controller --enable-webhooks=false
```

With both `--enable-webhooks` and `--enable-validating-webhooks` enabled,
this process serves CRD validation on `--webhook-bind-address`. Disabling
the manager on an API replica does not remove the cluster's
`ValidatingWebhookConfiguration`. Route admission traffic to the replicas
that still serve it.

#### `--enable-validating-webhooks`

Enable specific validating webhooks for breakglass CRDs

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_VALIDATING_WEBHOOKS` |
| **Example** | `--enable-validating-webhooks=false` |

With the admission manager enabled, this flag registers the following validators together:
- BreakglassSession validation
- BreakglassEscalation validation
- ClusterConfig validation
- IdentityProvider validation
- MailProvider validation
- DenyPolicy validation
- DebugSession validation
- DebugSessionTemplate validation
- DebugPodTemplate validation
- AuditConfig validation
- DebugSessionClusterBinding validation
- DebugSessionCleanupAcknowledgement validation

---

### Pod and Network Configuration

#### `--pod-namespace`

The namespace where the pod is running (used for event recording)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `default` |
| **Environment** | `POD_NAMESPACE` |
| **Example** | `--pod-namespace=breakglass-system` |

```bash
breakglass-controller --pod-namespace=breakglass-system
```

Used for:
- Event source namespace
- Default lease namespace (if `--leader-elect-namespace` not specified)

---

### Component Enable Flags

These flags control which components are enabled. Use them to split the controller into multiple instances.

#### `--enable-frontend`

Run the shared HTTP server even when the API is disabled.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_FRONTEND` |
| **Example** | `--enable-frontend=false` |

```bash
# Enable frontend (default)
breakglass-controller --enable-frontend=true

# Disable the shared HTTP server (for admission-only instances)
breakglass-controller --enable-frontend=false --enable-api=false
```

When **enabled**:
- Web UI available at `http://localhost:8080`
- Static assets served
- Frontend API endpoints available

When **disabled**:
- With `--enable-api=true`, the shared server still serves frontend assets
  and public routes. Use the dedicated SAR listener to expose authorization alone.
- With `--enable-api=false` as well, the shared server does not run.

#### `--enable-api`

Enable the REST API and SAR authorization webhook. Both the main SAR routes
and the optional `server.webhook.listenAddress` listener require this flag.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_API` |
| **Example** | `--enable-api=false` |

```bash
# Enable API (default)
breakglass-controller --enable-api=true

# Disable REST and SAR (for CRD admission-only instances)
breakglass-controller --enable-api=false
```

When **enabled**:
- REST API endpoints available
- SAR (SubjectAccessReview) webhook available
- BreakglassSession/Escalation endpoints available

When **disabled**:
- Session and escalation endpoints are not registered
- Neither listener serves SARs, even with `--enable-webhooks=true`

#### `--enable-cleanup`

Enable the background cleanup routine

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_CLEANUP` |
| **Example** | `--enable-cleanup=false` |

```bash
# Enable (default)
breakglass-controller --enable-cleanup=true

# Disable (for API/webhook-only instances)
breakglass-controller --enable-cleanup=false
```

When **enabled**:
- Cleanup routine runs periodically (5 minute interval)
- Expired sessions marked for deletion
- Only runs on leader (if leader election enabled)

When **disabled**:
- No automatic session cleanup
- Manual cleanup required
- Useful for API/webhook-only instances

---

#### `--enable-controllers`

Enable Kubernetes reconcilers and controller-specific background handlers.
Shared cache field indexes remain enabled when this flag is `false` because the
API and authorization webhook continue to use the shared cache.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Environment** | `ENABLE_CONTROLLERS` |
| **Example** | `--enable-controllers=false` |

When **disabled**:
- Controllers that write resource status do not run
- The ClusterConfig checker and escalation status updater do not run
- With `--enable-api=true`, ClusterConfig and Secret metadata watches still invalidate cached clients for the API and authorization webhook. Registration failure stops startup. With both API and controllers disabled, these handlers do not run.
- API replicas also watch [AuditConfigs](./audit-config.md#reload-failures) read-only. The manager's `/readyz` fails if local audit configuration is unavailable, not when auditing is intentionally disabled.
- Shared session-selection field indexes remain registered
- Multi-provider discovery, secondary OIDC proxy authorities and MailProvider reload are unavailable. Route only SAR traffic to [these replicas](./scaling-and-leader-election.md#pattern-2-dedicated-authorization-replicas); keep browser and REST requests on controller-enabled pods.

---

### Interval Configuration

#### `--cluster-config-check-interval`

Interval for checking cluster configuration validity

| Property | Value |
|----------|-------|
| **Type** | `duration` |
| **Default** | `10m` |
| **Environment** | `CLUSTER_CONFIG_CHECK_INTERVAL` |
| **Example** | `--cluster-config-check-interval=5m` |

```bash
# Check every 10 minutes (default)
breakglass-controller --cluster-config-check-interval=10m

# Check every 5 minutes
breakglass-controller --cluster-config-check-interval=5m

# Check every 30 seconds
breakglass-controller --cluster-config-check-interval=30s
```

Valid duration formats: `30s`, `5m`, `1h`

The ClusterConfigChecker:
- Validates ClusterConfig resources periodically
- Verifies kubeconfig secrets are accessible
- Runs only on leader (if leader election enabled)

#### `--escalation-status-update-interval`

Interval for updating escalation status from identity provider

| Property | Value |
|----------|-------|
| **Type** | `duration` |
| **Default** | `10m` |
| **Environment** | `ESCALATION_STATUS_UPDATE_INTERVAL` |
| **Example** | `--escalation-status-update-interval=5m` |

```bash
# Update every 10 minutes (default)
breakglass-controller --escalation-status-update-interval=10m

# Update every 5 minutes
breakglass-controller --escalation-status-update-interval=5m
```

Valid duration formats: `30s`, `5m`, `1h`

The EscalationStatusUpdater:
- Syncs group membership from Keycloak
- Updates BreakglassEscalation.Status periodically
- Runs only on leader (if leader election enabled)

---

### Configuration File Paths

#### `--config-path`

Path to the breakglass configuration file

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `./config.yaml` |
| **Environment** | `BREAKGLASS_CONFIG_PATH` |
| **Example** | `--config-path=/etc/breakglass/config.yaml` |

```bash
# Custom config location
breakglass-controller --config-path=/etc/breakglass/config.yaml
```

This file contains:
- Server settings
- OIDC/authentication config
- Frontend configuration
- Email settings
- Kubernetes settings

See [Installation Guide](./installation.md) for config file format.

#### `--breakglass-namespace`

The Kubernetes namespace containing breakglass resources (IdentityProvider secrets)

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (manual runs); the packaged Deployment derives it from `POD_NAMESPACE` |
| **Environment** | `BREAKGLASS_NAMESPACE` |
| **Example** | `--breakglass-namespace=breakglass-system` |

```bash
breakglass-controller --breakglass-namespace=breakglass-system
```

Used for:
- Finding IdentityProvider resources
- Locating secret references
- Storing and enforcing durable session quota reservations in the controller namespace

The packaged Kubernetes Deployment passes its pod namespace through this flag so quota admission and Secret references use the same namespace. Set the flag explicitly for a standalone controller process. Any process with API, controller, or cleanup roles enabled fails during startup when this value is empty or whitespace; the error names both this flag and `BREAKGLASS_NAMESPACE`. Read-only frontend or webhook-only processes may omit it.

#### `--disable-email`

Disable email notifications for breakglass session requests

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_DISABLE_EMAIL` |
| **Example** | `--disable-email` |

```bash
# Disable email (useful for testing)
breakglass-controller --disable-email

# Enable email (default, requires config)
# (no flag needed, email enabled by default)
```

When **disabled**:
- No email notifications sent
- Useful for development/testing
- Approvers won't be notified of requests

When **enabled** (default):
- Email notifications sent based on config.yaml
- Requires SMTP configuration
- Approvers notified of requests

---

#### `--disable-session-rate-limit`

Disable per-user rate limiting on session creation (`POST /api/breakglassSessions`).
This does not change the [authorization webhook limit](./rate-limiting.md#sar-webhook-limiter)
of 1,000 requests/s per source IP (burst 5,000) or any outbound Kubernetes client rate.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_DISABLE_SESSION_RATE_LIMIT` |
| **Example** | `--disable-session-rate-limit` |

```bash
# Disable session rate limiting (for testing only)
breakglass-controller --disable-session-rate-limit

# Use env variable instead
BREAKGLASS_DISABLE_SESSION_RATE_LIMIT=true breakglass-controller
```

> **⚠️ Warning:** Do not enable this flag in production. The per-user session creation rate limiter (10 requests/minute, burst 1) protects against session flooding. Disabling it effectively disables that strict protection by swapping in a highly permissive limiter.

| Flag value | Session creation per user |
| --- | --- |
| `false` (default) | 10 requests/minute, burst 1 |
| `true` (testing only) | 1,000 requests/second, burst 10,000 |

Both settings retain the ordinary API limits. Exceeding a limit returns `429 Too Many Requests`.

---

#### `--disable-debug-session-unserved-kind-handling`

Transitional escape hatch. Skips the DebugSession activation preflight that fails a session before any target write when a required auxiliary resource kind is not served by the target cluster; the session then fails at the first create instead. See [DebugSession cleanup recovery](debug-session-cleanup.md#kinds-the-target-cluster-does-not-serve).

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_DISABLE_DEBUG_SESSION_UNSERVED_KIND_HANDLING` |

---

#### `--disable-debug-session-cleanup-backoff`

Transitional escape hatch. Restores fixed 5-second retries of failed DebugSession cleanup and one `debug_session.cleanup_failed` audit event per failed attempt. By default, retries back off exponentially up to 5 minutes and the event is emitted once per distinct residual set.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_DISABLE_DEBUG_SESSION_CLEANUP_BACKOFF` |

---

#### `--disable-debug-session-pod-grace-enforcement`

Opt-out. By default, DebugSession cleanup tracks the session's Pods (by recorded Pod UID and by owner-reference lineage from the tracked workloads, including CronJob to Job to Pod; not by label, and not the application Pods of ephemeral-container injection; recording them before deleting their owners), shortens any pending deletion (for example from an eviction or a delete with a long grace period) to the Pod's own `terminationGracePeriodSeconds` with a UID precondition, and completes only once those Pods are gone. Waiting within the grace period is progress, not `CleanupFailed`; a Pod still terminating two minutes past its shortened deadline is force-deleted only if its Node is Ready, and is reported on `CleanupFailed` (`node-unreachable: <node>` otherwise). With this flag set, none of this happens and a debug Pod evicted with a long grace period can outlive the session. See [Reserved debug-session labels](security-best-practices.md#reserved-debug-session-labels).

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_DISABLE_DEBUG_SESSION_POD_GRACE_ENFORCEMENT` |

---

#### `--allow-legacy-identity-cleanup-acknowledgement`

Transitional escape hatch. A DebugSessionCleanupAcknowledgement is rejected by default when an identity of the session's requester, participants or approver is not recorded: the requester's or a participant's identities (`spec.requestedByIdentities`, `status.participants[].identities`, empty without a verified token subject), approver identities from before `status.approval.approvedByIdentities` existed, or `status.approval.approvedByIdentitiesIncomplete`. Four-eyes then cannot compare the acknowledging user with every identity. Sessions created, joined or approved before an upgrade to this version are affected. This flag compares only the identities that were recorded. See [DebugSession cleanup recovery](debug-session-cleanup.md).

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_ALLOW_LEGACY_IDENTITY_CLEANUP_ACKNOWLEDGEMENT` |

---

#### `--disable-traffic-mirror`

Refuse new [traffic mirror](traffic-mirroring.md) sessions.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_DISABLE_TRAFFIC_MIRROR` |
| **Example** | `--disable-traffic-mirror` |

When set, the API rejects requests for `trafficMirror` templates and the
controller does not start mirrors for already approved sessions. Cleanup and
the verified teardown of existing mirrors still run.

---

#### `--require-synced-approver-groups`

Deny approval through an approver group until the escalation status updater has
synced that group's members, instead of falling back to the approver's cluster
or token groups.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `BREAKGLASS_REQUIRE_SYNCED_APPROVER_GROUPS` |
| **Example** | `--require-synced-approver-groups` |

```bash
breakglass-controller --require-synced-approver-groups

# Use env variable instead
BREAKGLASS_REQUIRE_SYNCED_APPROVER_GROUPS=true breakglass-controller
```

When **enabled**:
- An approver group without a `status.approverGroupMembers` entry (before the
  escalation's first successful sync, or a newly added group until the next
  sync) cannot approve; the API answers HTTP `403` (`FORBIDDEN`) with a message
  that the approver group members have not been synced yet, and the controller
  logs the warning `Approval by an unsynced approver group denied (--require-synced-approver-groups)`
- Closes the pre-sync window described in
  [Approval before the first group sync](breakglass-escalation.md#approval-before-the-first-group-sync)
- Group-based approval is unavailable until the first sync succeeds; enable it
  only when group sync is configured for every approver identity provider.
  Direct user approvers (`approvers.users`) are not affected

When **disabled** (default):
- Approval falls back to the approver's cluster or token groups for groups
  without a synced entry (unchanged behaviour)

---

#### `--otel-required`

Treat OpenTelemetry initialization failure as fatal. When enabled, the controller exits with an error if the OTel exporter cannot be initialized. When disabled (default), tracing is disabled with a warning on failure.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Environment** | `OTEL_REQUIRED` |
| **Example** | `--otel-required` |

```bash
# OTel failure is fatal (production with mandatory tracing)
breakglass-controller --otel-required

# OTel failure is non-fatal (default, graceful degradation)
breakglass-controller
```

When **enabled**:
- Controller exits if OTel exporter fails to connect
- Use in production when tracing pipeline is critical
- Note: the controller exits before the metrics endpoint starts, so the `breakglass_telemetry_init_failed` gauge may not be scrapeable in this mode

When **disabled** (default):
- Tracing disabled on OTel init failure (warning logged)
- `breakglass_telemetry_init_failed` gauge set to `1` for observability
- Warning logged: `"OpenTelemetry initialization failed, tracing disabled"`

---

## Environment Variables

All flags can be set via environment variables. The naming convention is:

- Replace hyphens (`-`) with underscores (`_`)
- Convert to uppercase
- Add prefix if needed

**Examples:**

```bash
# Flag: --enable-leader-election
export ENABLE_LEADER_ELECTION=true

# Flag: --webhook-bind-address
export WEBHOOK_BIND_ADDRESS=0.0.0.0:9443

# Flag: --cluster-config-check-interval
export CLUSTER_CONFIG_CHECK_INTERVAL=5m

# Start controller with all env vars
breakglass-controller
```

Priority order (highest to lowest):
1. Command-line flag
2. Environment variable
3. Default value

### Runtime Environment Variables

The following environment variables control runtime behavior that are not exposed as CLI flags:

| Variable | Description | Default |
|----------|-------------|---------|
| `CLEANUP_INTERVAL` | How often the cleanup routine runs to check for expired sessions. Use shorter values (e.g., `10s`) for testing. | `5m` |
| `DEBUG_SESSION_RETENTION_PERIOD` | How long terminated/expired debug sessions are kept for audit purposes before being deleted. | `168h` (7 days) |

**Example:**

```bash
# Set faster cleanup for testing
export CLEANUP_INTERVAL=10s

# Keep debug sessions for 30 days
export DEBUG_SESSION_RETENTION_PERIOD=720h
```

---

## Deployment Examples

### Docker Container

```bash
docker run \
  -e ENABLE_LEADER_ELECTION=true \
  -e WEBHOOK_BIND_ADDRESS=0.0.0.0:9443 \
  -e METRICS_BIND_ADDRESS=0.0.0.0:8081 \
  -e POD_NAMESPACE=breakglass-system \
  -v /etc/breakglass:/etc/breakglass:ro \
  breakglass:latest
```

### Kubernetes Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: breakglass-manager
  namespace: breakglass-system
spec:
  replicas: 3
  selector:
    matchLabels:
      app: breakglass
  template:
    metadata:
      labels:
        app: breakglass
    spec:
      containers:
      - name: breakglass
        image: breakglass:latest
        args:
          - --enable-leader-election=true
          - --enable-frontend=true
          - --enable-api=true
          - --enable-cleanup=true
          - --enable-webhooks=true
          - --webhook-bind-address=0.0.0.0:9443
          - --metrics-bind-address=0.0.0.0:8081
          - --health-probe-bind-address=:8082
          - --config-path=/etc/breakglass/config.yaml
          - --pod-namespace=breakglass-system
          - --cluster-config-check-interval=10m
          - --escalation-status-update-interval=10m
        
        env:
        - name: POD_NAMESPACE
          valueFrom:
            fieldRef:
              fieldPath: metadata.namespace
        
        ports:
        - name: webhook
          containerPort: 9443
          protocol: TCP
        - name: metrics
          containerPort: 8081
          protocol: TCP
        - name: healthz
          containerPort: 8082
          protocol: TCP
        
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8082
          initialDelaySeconds: 15
          periodSeconds: 20
        
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8082
          initialDelaySeconds: 5
          periodSeconds: 5
        
        resources:
          requests:
            memory: "256Mi"
            cpu: "200m"
          limits:
            memory: "512Mi"
            cpu: "1000m"
        
        volumeMounts:
        - name: config
          mountPath: /etc/breakglass
          readOnly: true
        - name: webhook-certs
          mountPath: /tmp/k8s-webhook-server/serving-certs
          readOnly: true
      
      volumes:
      - name: config
        configMap:
          name: breakglass-config
      - name: webhook-certs
        secret:
          secretName: webhook-server-cert
      
      serviceAccountName: breakglass-manager
```

### Helm Values

```yaml
controller:
  args:
    - --enable-leader-election=true
    - --enable-frontend=true
    - --enable-api=true
    - --enable-cleanup=true
    - --enable-webhooks=true
    - --pod-namespace=breakglass-system

  env:
    - name: POD_NAMESPACE
      valueFrom:
        fieldRef:
          fieldPath: metadata.namespace

replicaCount: 3

resources:
  requests:
    memory: "256Mi"
    cpu: "200m"
  limits:
    memory: "512Mi"
    cpu: "1000m"
```

---

## Troubleshooting

### "Unknown flag" error

**Problem**: `flag provided but not defined: -unknown-flag`

**Solution**:
- Check flag name spelling (use hyphens, not underscores)
- See [Flag Categories](#flag-categories) for valid flags
- Use `breakglass-controller -help` to list all flags

### Environment variable not taking effect

**Problem**: Environment variable set but flag uses default

**Solution**:
- Check environment variable name (uppercase, underscores)
- Command-line flags override environment variables
- Remove command-line flag to use environment variable

```bash
# Wrong: using lowercase
export enable-leader-election=true  # ❌ Won't work

# Right: using uppercase with underscores
export ENABLE_LEADER_ELECTION=true  # ✅ Works
```

### Invalid duration format

**Problem**: `invalid value "5mins" for flag -cluster-config-check-interval`

**Solution**:
- Use valid Go duration format: `30s`, `5m`, `1h`
- Not `5mins`, `5minutes`, etc.

```bash
# Wrong duration formats
--cluster-config-check-interval=5mins      # ❌
--cluster-config-check-interval=5 minutes  # ❌

# Correct duration formats
--cluster-config-check-interval=5m         # ✅
--cluster-config-check-interval=300s       # ✅
```

---

## Related Documentation

- [Installation Guide](./installation.md) - Step-by-step setup
- [Scaling and Leader Election](./scaling-and-leader-election.md) - Horizontal scaling
- [Webhook Setup](./webhook-setup.md) - Webhook configuration
- [Troubleshooting](./troubleshooting.md) - Common issues
