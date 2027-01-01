<!-- SPDX-FileCopyrightText: 2026 Deutsche Telekom AG -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Audit event schema (v1)

This is the consumer contract for Breakglass audit events, for example for a
SOC that reads the Kafka audit topic. The machine-readable contract is the JSON
Schema (draft 2020-12)
[`api/audit/v1/audit-event.schema.json`](../api/audit/v1/audit-event.schema.json).
Go consumers can validate with `auditv1.Validate` from
`github.com/telekom/k8s-breakglass/api/audit/v1`.

The schema describes one event as JSON. Sinks carry it as follows:

| Sink | Representation |
|---|---|
| Kafka | Each record value is one event. |
| Webhook, single write | The request body is one event. A webhook with `payloadFormat: slack` posts chat messages instead and is not covered. |
| Webhook, batch write (`batchUrl`) | The body is `{"events": [<event>, ...], "count": <n>}`; validate each element of `events`. |
| Log | The `audit_event` log line flattens selected fields (`event_id`, `event_type`, `actor_user`, ...) and encodes `details` as a JSON string. It is not covered by the schema; consume Kafka or the webhook for a schema-conformant feed. |
| Kubernetes | Kubernetes Events with a summary; not covered by the schema. |

Sink configuration is described in
[AuditConfig](audit-config.md); retries and loss accounting are described in
[Audit delivery](audit-delivery.md).

## Kafka transport

| Property | Value |
|---|---|
| Topic | `spec.sinks[].kafka.topic` of the AuditConfig. Every Kafka sink writes to exactly one topic. Several sinks, or several AuditConfigs, can deliver the same event to several topics, each with its own filters (`eventTypes`, `minSeverity`, `filtering`). The writer may create a missing topic when the broker allows auto-creation; production topics should be created and ACL-scoped in advance. |
| Record key | The event `id` (UTF-8). |
| Record value | One UTF-8 JSON event that conforms to the schema. There is no envelope around it, no batching inside a record, and no `content-type` header. |
| Headers | `event-type` (the `type`), `severity`, `timestamp` (RFC 3339, second precision; the body carries nanoseconds), `schema-version` (`v1`), and, when set, `actor` (`actor.user`, which is personal data) and `correlation-id` (`requestContext.correlationId`). Single and batched writes carry the same headers. |
| Compression | `kafka.compression`: `snappy` (default), `gzip`, `lz4`, `zstd` or `none`. Standard Kafka clients decompress this transparently. |
| Acknowledgement | `kafka.requiredAcks`: `-1` (all in-sync replicas, the default), `1` (leader) or `0` (none). |
| Batching | `kafka.batchSize` (default 100) and `kafka.batchTimeoutSeconds` (default 1 s). Synchronous writes are flushed at once. |
| Maximum record size | The broker's `message.max.bytes` applies. A record that the broker rejects as too large is a permanent failure. Its batch is halved until the single event is dropped and counted with reason `rejected`; the other events are still delivered. |

### Partitioning and ordering

Records are distributed with the kafka-go `LeastBytes` balancer. The record key
does **not** select the partition. There is therefore **no ordering
guarantee** across events, including the events of one session. Order events
by `timestamp`, and correlate them by the identifiers in `requestContext` and
`target.uid`, not by offset. Within one partition records keep their write
order. Retries and a reload handover can still write an older event after a
newer one.

### Delivery semantics

Delivery is **at least once** for synchronous Kafka sinks with broker
acknowledgements (`kafka.async: false` and `kafka.requiredAcks` `-1` or `1`,
the defaults). A failed batch is retried with the **same event IDs**, retained
past its retry window, and handed over on a configuration reload; see
[Audit delivery](audit-delivery.md). A retry after a broker timeout can write a
record twice. `kafka.requiredAcks: 0` and `kafka.async: true` are best effort:
a write can succeed without the broker having accepted the record.

Detected losses are counted in `breakglass_audit_events_dropped_total`: a full
queue, shutdown, and permanent rejection. A controller crash or kill loses the
events that are still queued or retained in memory **without** counting them.
Detect that gap on the consumer side, for example by reconciling the session
lifecycle (a `session.requested` without a terminal event) and alerting on
controller restarts.

**Deduplicate on `id`.** It is unique per event and stable across retries.
Most IDs are random UUIDs. Synchronously delivered receipts use deterministic
IDs, so a re-emission after a controller restart is also detectable:

| Events | `id` |
|---|---|
| `debug_session.hotfix.*` | `<operationID>-intent`, `<operationID>-result`, or the node operation name with `-intent` or `-result` |
| `debug_session.admission_recipe.*` | `<operationID>-intent`, `<operationID>-drift-<digest>`, `<operationID>-reverted` |
| `debug_session.node_maintenance.*` | `<operationID>-intent`, `<operationID>-result` |
| `debug_session.traffic_mirror.*` | `<operationID>-start`, `<operationID>-failed`, `<operationID>-stopped` |
| Duplicate-session cleanup (`session.termination_intent` and its legacy `session.expired` or `session.withdrawn`) | `duplicate-cleanup/<session UID>` |

## Envelope

| Field | Type | Required | PII | Description |
|---|---|---|---|---|
| `id` | string | yes | | Unique event ID; the deduplication key. |
| `schemaVersion` | string `v1` | no | | Envelope schema version. Releases before this schema did not set it; treat its absence as `v1`. |
| `type` | string | yes | | Event type; selects the `details` schema. |
| `severity` | `info`, `warning`, `critical` | yes | | Default severity per type, see `SeverityForEventType`. |
| `timestamp` | RFC 3339 date-time | yes | | When the event occurred. |
| `actor.user` | string | yes | **yes** | Email, username or service account, or `system` for controller actions. |
| `actor.identityProvider` | string | no | | Identity provider of the user. |
| `actor.groups` | string[] | no | **yes** | Verified group claims. |
| `actor.sourceIP` | string | no | **yes** | Request origin. |
| `actor.userAgent` | string | no | | Request user agent. |
| `target.kind` | string | yes | | Affected resource kind or resource. |
| `target.name` | string | yes | **yes** (identity targets) | Affected resource name. It is a user, group or service account identity for `resource.impersonate` (the impersonated identity) and for `access.*`, `access.denied.policy` and `pod_security.*` decisions on `users`, `groups`, `serviceaccounts`, `uids` or `userextras`. |
| `target.uid` | string | no | | Immutable UID of the affected object, when known. |
| `target.namespace`, `target.cluster`, `target.apiGroup` | string | no | | Location of the resource. |
| `target.clusterUID` | string | no | | UID of the ClusterConfig, only when the emitter observed it. |
| `target.namespaceLabels` | map | no | | Labels of the target namespace. |
| `requestContext.correlationId` | string | no | | Groups the events of one API request or terminal stream. |
| `requestContext.sessionName`, `sessionUID` | string | no | | BreakglassSession (or DebugSession) identity. |
| `requestContext.escalationName`, `escalationUID` | string | no | | Controlling BreakglassEscalation. |
| `requestContext.debugSessionName`, `debugSessionUID` | string | no | | DebugSession identity. |
| `details` | object | no | see below | Event-type-specific payload. |

Free-text fields (`details.message`, `details.reason`) can contain whatever a
requester or approver typed, so treat them as potentially personal data.
Terminal bytes, tokens, Secret contents and credential locations are never part
of an event.

## Details per event type

The schema maps every declared event type to exactly one `details` definition
(`$defs`). A contract test fails when a new event type has no mapping.

**Not every declared type is emitted.** `pkg/audit` declares more event types
than this release produces. The table below is generated from the code: an
event type counts as emitted when non-test production code references it
(directly or through a Manager helper that production code calls). Reserved
types are not sent today. Exec, attach and port-forward into debug pods are
audited by the authorization webhook as `access.granted` or `access.denied`
(with `subresource` `exec`, `attach` or `portforward`) and, when a
DebugSession authorized them, as `debug_session.attached`; the recorded
terminal transport adds the `debug_session.terminal_recording_*` events.
`pod.exec` and `pod.attach` are not emitted. Every emitted type has a
structured details definition.

<!-- BEGIN GENERATED: emitted event types (UPDATE_AUDIT_SCHEMA_DOCS=1 go test ./pkg/audit -run TestAuditSchemaEmittedTypesDocumented) -->

| Details definition | Emitted by this release | Declared, not emitted (reserved) |
|---|---|---|
| `sessionLifecycle` | `session.requested`, `session.approved`, `session.denied`, `session.activated`, `session.expired`, `session.revoked`, `session.withdrawn`, `session.dropped`, `session.termination_intent` | `session.rejected`, `session.extended`, `session.validated`, `session.invalidated` |
| `sessionApprovalUnverifiedGroups` | `session.approval_unverified_groups` | none |
| `debugSessionLifecycle` | `debug_session.created`, `debug_session.started`, `debug_session.approved`, `debug_session.rejected`, `debug_session.renewed`, `debug_session.validation_failed`, `debug_session.terminated`, `debug_session.failed`, `debug_session.expired`, `debug_session.approval_timeout`, `debug_session.cleanup_failed`, `debug_session.cleanup_recovered`, `debug_session.binding_unresolved` | `debug_session.validated` |
| `debugSessionCleanupAcknowledgement` | `debug_session.cleanup_acknowledged` | none |
| `debugSessionWorkload` | `debug_session.pod_failed`, `debug_session.pod_restarted`, `debug_session.resource_deployed`, `debug_session.resource_cleanup` | none |
| `debugSessionNodeMaintenance` | `debug_session.node_maintenance.execution_intent`, `debug_session.node_maintenance.result` | none |
| `debugSessionAdmissionRecipe` | `debug_session.admission_recipe.applied`, `debug_session.admission_recipe.drift`, `debug_session.admission_recipe.reverted` | none |
| `debugSessionHotfix` | `debug_session.hotfix.intent`, `debug_session.hotfix.node_intent`, `debug_session.hotfix.node_result`, `debug_session.hotfix.result` | none |
| `debugSessionTrafficMirror` | `debug_session.traffic_mirror.started`, `debug_session.traffic_mirror.stopped`, `debug_session.traffic_mirror.failed` | none |
| `terminalRecording` | `debug_session.terminal_recording_started`, `debug_session.terminal_recording_finalized`, `debug_session.terminal_recording_failed` | none |
| `terminalRecordingAccess` | `debug_session.terminal_recording_accessed` | none |
| `accessDecision` | `access.granted`, `access.denied` | `access.allowed`, `access.checked` |
| `accessPolicyDenial` | `access.denied.policy` | none |
| `policyViolation` | none | `policy.violation` |
| `podSecurity` | `pod_security.evaluated`, `pod_security.denied`, `pod_security.warning`, `pod_security.override` | `pod_security.allowed` |
| `impersonation` | `resource.impersonate` | none |
| `escalationChange` | `escalation.created`, `escalation.updated`, `escalation.deleted` | none |
| `debugSessionAttach` | `debug_session.attached` | none |
| `generic` | none | `escalation.approved`, `escalation.rejected`, `escalation.expired`, `escalation.revoked`, `escalation.validated`, `resource.get`, `resource.list`, `resource.watch`, `resource.create`, `resource.update`, `resource.patch`, `resource.delete`, `resource.deletecollection`, `resource.exec`, `resource.portforward`, `resource.logs`, `resource.attach`, `resource.proxy`, `resource.scale`, `resource.approve`, `resource.sign`, `resource.bind`, `secret.accessed`, `secret.created`, `secret.updated`, `secret.deleted`, `configmap.accessed`, `serviceaccount.used`, `token.generated`, `token.validated`, `token.revoked`, `role.created`, `role.updated`, `role.deleted`, `rolebinding.created`, `rolebinding.updated`, `rolebinding.deleted`, `clusterrole.created`, `clusterrole.updated`, `clusterrole.deleted`, `clusterrolebinding.created`, `clusterrolebinding.updated`, `clusterrolebinding.deleted`, `policy.created`, `policy.updated`, `policy.deleted`, `policy.evaluated`, `policy.bypassed`, `debug_session.detached`, `debug_session.command`, `debug_session.output`, `debug_session.file_access`, `debug_session.net_access`, `debug_session.proc_access`, `pod.created`, `pod.deleted`, `pod.exec`, `pod.attach`, `pod.portforward`, `pod.logs`, `container.start`, `container.stop`, `container.kill`, `namespace.created`, `namespace.deleted`, `namespace.accessed`, `node.cordon`, `node.uncordon`, `node.drain`, `node.taint`, `node.label`, `networkpolicy.created`, `networkpolicy.updated`, `networkpolicy.deleted`, `deployment.scaled`, `deployment.rolled`, `deployment.paused`, `deployment.resumed`, `statefulset.scaled`, `daemonset.updated`, `job.created`, `cronjob.triggered`, `crd.created`, `crd.updated`, `crd.deleted`, `customresource.created`, `customresource.updated`, `customresource.deleted`, `admission.allowed`, `admission.denied`, `admission.mutated`, `webhook.called`, `webhook.timeout`, `webhook.error`, `api.request`, `api.response`, `auth.attempt`, `auth.success`, `auth.failure`, `auth.mfa`, `auth.token_issued`, `auth.token_refresh`, `config.changed`, `cluster.added`, `cluster.removed`, `cluster.updated`, `provider.added`, `provider.removed`, `provider.updated`, `system.startup`, `system.shutdown`, `system.reload`, `system.health_check`, `system.leader_elected`, `system.leader_lost`, `system.cache_refresh`, `system.gc_completed`, `audit.started`, `audit.stopped`, `audit.dropped`, `audit.backpressure`, `nonresource.access`, `nonresource.metrics`, `nonresource.healthz`, `nonresource.readyz`, `nonresource.livez`, `nonresource.version`, `nonresource.api`, `nonresource.openapi`, `nonresource.logs`, `nonresource.swagger` |

<!-- END GENERATED: emitted event types -->

The field tables below describe each definition; fields listed there apply
only to the emitted types.

### Breakglass sessions (`sessionLifecycle`)

`session.requested`, `session.approved`, `session.denied`, `session.rejected`,
`session.activated`, `session.expired`, `session.revoked`, `session.withdrawn`,
`session.dropped`, `session.extended`, `session.validated`,
`session.invalidated`, `session.termination_intent`

| Field | Type | PII | Description |
|---|---|---|---|
| `message` | string | | Summary of the transition. |
| `cluster` | string | | Target cluster. |
| `grantedGroup` | string | | Granted group. |
| `state` | string | | Session state after the transition. |
| `ticketSystemID` | string | | Ticket or incident reference (unverified). |
| `user`, `requestedBy` | string | **yes** | Requesting user. |
| `escalationName` | string | | Escalation. |
| `reason`, `expirationReason` | string | | Reason (code or free text). |
| `terminalState`, `terminalDecision`, `transitionCommitted` | string, string, boolean | | Duplicate-session cleanup outcome. |
| `scheduledStartTime`, `actualStartTime` | date-time or null | | Scheduled sessions. |

```json
{"id":"8d3c1c1e-6f1a-4a43-9f53-0c4f0c2a9b11","schemaVersion":"v1","type":"session.requested","severity":"info","timestamp":"2026-11-13T09:15:02.123456789Z","actor":{"user":"alice@example.com","identityProvider":"corp-oidc","groups":["/ops/platform"]},"target":{"uid":"6b8f6a1e-2f4b-4b8e-9d0e-1f2a3b4c5d6e","kind":"BreakglassSession","name":"prod-eu-1-admin-x7k2","namespace":"breakglass","cluster":"prod-eu-1"},"details":{"message":"Session requested","cluster":"prod-eu-1","grantedGroup":"cluster-admin","state":"Pending","ticketSystemID":"INC-4711","user":"alice@example.com"},"requestContext":{"correlationId":"c0ffee00-1111-2222-3333-444455556666","sessionName":"prod-eu-1-admin-x7k2","sessionUID":"6b8f6a1e-2f4b-4b8e-9d0e-1f2a3b4c5d6e","escalationName":"prod-admin","escalationUID":"0a1b2c3d-0000-4000-8000-000000000001"}}
```

`session.approval_unverified_groups` (`sessionApprovalUnverifiedGroups`): an
approval was authorized on JWT-claim groups because the cluster group lookup
failed. Fields: `message`, `cluster`, `grantedGroup`, `matchedGroup`,
`groupBasis` (`unverified_request_context`), `loadBearing`, `authorization`
(`allowed`), `ticketSystemID`.

### Debug sessions (`debugSessionLifecycle`)

`debug_session.created`, `started`, `approved`, `rejected`, `renewed`,
`validated`, `validation_failed`, `terminated`, `failed`, `expired`,
`approval_timeout`, `cleanup_failed`, `cleanup_recovered`, `binding_unresolved`

| Field | Type | PII | Description |
|---|---|---|---|
| `message` | string | | Summary of the transition. |
| `cluster` | string | | Target cluster. |
| `templateRef`, `templateName`, `template` | string | | DebugSessionTemplate. |
| `requestedBy`, `requested_by` | string | **yes** | Requesting user. |
| `state`, `previous_state` | string | | Session state after and before the transition. |
| `reason` | string | | Reason. |
| `residuals` | string[] | | Resources left behind by a failed cleanup. |
| `bindingName`, `bindingNamespace` | string | | Unresolvable DebugSessionClusterBinding. |

`debug_session.binding_unresolved` repeats while the binding cannot be resolved.
Each controller replica sends it at most once per hour for a session and
`reason` (`binding_not_found` or `binding_lookup_failed`), and again after a
restart. Two replicas therefore send two events with different `id` values. To
count outages, group by `target.name`, `target.namespace` and `reason`.

```json
{"id":"1f0e2d3c-4b5a-4968-8776-655443322110","schemaVersion":"v1","type":"debug_session.started","severity":"info","timestamp":"2026-11-13T09:20:00Z","actor":{"user":"alice@example.com"},"target":{"uid":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","kind":"DebugSession","name":"dbg-node-a","namespace":"breakglass","cluster":"prod-eu-1"},"details":{"cluster":"prod-eu-1","templateName":"node-shell"},"requestContext":{"sessionName":"dbg-node-a","sessionUID":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","debugSessionName":"dbg-node-a","debugSessionUID":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"}}
```

### Debug session cleanup acknowledgements (`debugSessionCleanupAcknowledgement`)

`debug_session.cleanup_acknowledged`: the outcome of a
DebugSessionCleanupAcknowledgement (see
[DebugSession cleanup recovery](debug-session-cleanup.md)). The actor is the
acknowledging operator when the admission webhook verified it
(`actorVerified`); otherwise it is the controller (`system`) and the
unverified name is in `claimedAcknowledgedBy`. The target is the DebugSession.

| Field | Type | PII | Description |
|---|---|---|---|
| `cluster` | string | | Target cluster. |
| `source` | string | | Always `DebugSessionCleanupAcknowledgement`. |
| `acknowledgement` | string | | Acknowledgement name, in the target namespace. |
| `applied` | boolean | | `true` if residuals were retired, `false` if the acknowledgement was rejected. |
| `actorVerified` | boolean | | `true` if the admission webhook verified `acknowledgedBy`. |
| `claimedAcknowledgedBy` | string | **yes** | Unverified `acknowledgedBy` of an acknowledgement rejected because its actor could not be verified. |
| `retired` | string[] | | Retired residual identities; absent for rejections. |
| `reason` | string | | Operator-supplied reason. |
| `message` | string | | Rejection reason. |

```json
{"id":"7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7","schemaVersion":"v1","type":"debug_session.cleanup_acknowledged","severity":"warning","timestamp":"2026-11-13T09:40:00Z","actor":{"user":"operator@example.com"},"target":{"kind":"DebugSession","name":"dbg-node-a","namespace":"breakglass"},"details":{"cluster":"prod-eu-1","source":"DebugSessionCleanupAcknowledgement","acknowledgement":"dbg-node-a-ack-1","applied":true,"actorVerified":true,"retired":["policies.kyverno.io/v1/PolicyException/breakglass-debug/dbg-node-a (uid=0f1e2d3c-4b5a-4968-8776-655443322110)"],"reason":"CHG-1234: Kyverno CRDs removed"},"requestContext":{"debugSessionName":"dbg-node-a"}}
```

### Debug session workloads (`debugSessionWorkload`)

`debug_session.pod_failed`, `pod_restarted`, `resource_deployed`,
`resource_cleanup`. The envelope target is the Pod or deployed resource.
Fields: `debug_session`, `session_ns`, `cluster`, `failure_reason`, `message`,
`restart_count` (integer), `last_termination_reason`.

### Node maintenance, admission recipes, hotfixes and traffic mirrors

These receipts are delivered synchronously: the operation fails closed when the
event cannot be delivered. `approvedBy` is personal data.

| Definition | Event types | Fields |
|---|---|---|
| `debugSessionNodeMaintenance` | `debug_session.node_maintenance.execution_intent`, `.result` | `sessionUID`*, `operationID`*, `approvalID`, `approvedBy`, `approvedAt`, `nodeUID`, `tuple`, `image`, `dryRun`, `podUID`, `jobUID`, `leaseUID`, `result`, `bootID`, `restartPods` (`namespace`, `matchLabels`), `restartedPodUIDs`, `hostUnchanged` |
| `debugSessionAdmissionRecipe` | `debug_session.admission_recipe.applied`, `.drift`, `.reverted` | `sessionUID`*, `operationID`*, `action`*, `approvedBy`, `approvedAt`, `targets[]` (`target`, `state`, `original`, `applied`, `message`) |
| `debugSessionHotfix` | `debug_session.hotfix.intent`, `.node_intent`, `.node_result`, `.result` | `sessionUID`*, `stage`*, `approvedBy`, `operationID`, `recordName`, `planHash`, `payloadSHA256`, `executorImage`, `payload` (intent only: the approved `spec.hotfix.payload` with `type`, `file`, `debs`, `rollbackDebs`, `image`, `restart`; a `node-file` replacement includes its `content`), `nodes` (count, or counts per result), `nodeUID`, `beforeSHA256`, `afterSHA256`, `podUID`, `result`, `message`, `phase`, `reason`, `state` |
| `debugSessionTrafficMirror` | `debug_session.traffic_mirror.started`, `.stopped`, `.failed` | `sessionUID`*, `operationID`*, `approvedBy`, `approvedAt`, `node`, `nodeUID`, `podUID`, `interface`, `direction`, `filter`, `image`, `message` |

\* always present.

### Terminal recordings (`terminalRecording`, `terminalRecordingAccess`)

Recordings are **not** sent over Kafka. The audit events are the index of the
retained evidence: they identify the recording, its integrity digest, size,
completeness and retention. The bytes stay in the configured
[diagnostic artifact backend](diagnostic-artifacts.md) (local volume or S3) and
are read through the Breakglass API, which audits every read:
`GET /debugSessions/:name/terminal` lists and
`GET /debugSessions/:name/terminal/:id` replays one recording for an authorized
session reader; `bgctl debug recordings export` converts it to asciicast. See
[Terminal recording](terminal-recording.md). These events ignore the template's
`audit.enabled` switch and are never sampled. All events of one stream share
`requestContext.correlationId`.

| Field | Type | Events | Description |
|---|---|---|---|
| `recordingId` | string | all | Artifact ID; the replay `:id`. |
| `podNamespace`, `podName`, `podUID`, `container` | string | started, finalized, failed | Target container. |
| `operation` | `exec`, `attach` | started, finalized, failed | Terminal operation. |
| `formatVersion` | integer | started, finalized, failed | Recording framing version (2). |
| `leaseUID`, `generation` | string, string | started, finalized, failed | Connection lease. |
| `retentionExpiresAt` | date-time | started, finalized, failed | Retention deadline of the recording. |
| `frames`, `bytes`, `complete` | integer, integer, boolean | finalized, failed (finalize) | Recording size and completeness. |
| `inputEndFrame`, `controllerInputFrames` | integer, integer | finalized, failed (finalize) | Exec only, if the client ended its input before the stream ended: the number of frames recorded until then, and the number of input frames after them. The controller sent all of these (`0x04`, see [End of the input](terminal-recording.md#end-of-the-input)). Absent if a failed incremental flush shortened the published recording. |
| `sha256` | 64 hex digits | finalized, accessed (replay) | SHA-256 of the stored recording; compare it with a replayed copy. |
| `streamError`, `abortReason` | string, enum | finalized, failed | Aborted stream: `credential_changed`, `cluster_config_changed`, `target_changed`, `session_authority_changed`, `lease_changed`, `expired`, `client_disconnected`, `recording_limit`, `authority_check_failed` (a live authority check could not complete, for example a timed-out read of the session, stream claim or target, so nothing is known to have changed), `transport_failed` (a terminal read or write to the client failed, including a client that disconnected mid-write), `output_truncated` (the target connection ended without its final status, so output may be lost), `input_ended` (the client ended its input and the command then printed nothing for 10 minutes, so the controller ended the stream), `stream_failed`. |
| `stage` | `reserve`, `flush`, `finalize`, `recover` | failed | Failed stage (`flush`: opt-in incremental flush; `recover`: the artifact controller could not publish the committed prefix, reported once per recording and controller process). |
| `recovered` | boolean | finalized, failed (recover) | The artifact controller published (or failed to publish) the committed incremental-flush prefix after the stream's controller died (actor `system`, `complete: false`). |
| `access` | `list`, `replay` | accessed | Access kind; the actor is the reader. |
| `recordingIds` | string[] | accessed (list) | Listed recordings. |

```json
{"id":"5d6e7f80-91a2-4b3c-8d4e-5f60718293a4","schemaVersion":"v1","type":"debug_session.terminal_recording_finalized","severity":"info","timestamp":"2026-11-13T09:41:17.5Z","actor":{"user":"alice@example.com","identityProvider":"corp-oidc","groups":["/ops/platform"],"sourceIP":"10.0.0.7"},"target":{"uid":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","kind":"DebugSession","name":"dbg-node-a","namespace":"breakglass","cluster":"prod-eu-1"},"details":{"recordingId":"rec-01JC7Z8K2M","podNamespace":"breakglass-debug","podName":"dbg-node-a-shell","podUID":"3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f","container":"shell","operation":"exec","formatVersion":2,"leaseUID":"7e8f9a0b-1c2d-4e3f-8a4b-5c6d7e8f9a0b","generation":"3","retentionExpiresAt":"2027-02-11T09:41:17Z","frames":412,"bytes":18234,"complete":true,"sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},"requestContext":{"correlationId":"2b7e1516-28ae-4d2a-a6d2-abf7158809cf","sessionName":"dbg-node-a","sessionUID":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","debugSessionName":"dbg-node-a","debugSessionUID":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"}}
```

```json
{"id":"6e7f8091-a2b3-4c4d-9e5f-60718293a4b5","schemaVersion":"v1","type":"debug_session.terminal_recording_accessed","severity":"info","timestamp":"2026-11-14T08:00:00Z","actor":{"user":"auditor@example.com","groups":["/security/soc"]},"target":{"uid":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d","kind":"DebugSession","name":"dbg-node-a","namespace":"breakglass","cluster":"prod-eu-1"},"details":{"access":"replay","recordingId":"rec-01JC7Z8K2M","sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","bytes":18234},"requestContext":{"correlationId":"4c1d2e3f-5a6b-4c7d-8e9f-0a1b2c3d4e5f","debugSessionName":"dbg-node-a","debugSessionUID":"9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"}}
```

### Escalation changes (`escalationChange`)

`escalation.created`, `escalation.updated`, `escalation.deleted`. Every
controller replica that runs the reconcilers (`--enable-controllers`, the
default) records them; the reconciler manager does not use leader election.
Each replica records every generation that its watch delivers
(`escalation.created` for generation 1, `escalation.updated` for a later one)
and every delete that its watch delivers (`escalation.deleted`),
independently of how its work queue coalesces reconciles. Changes that a watch
never delivers (for example several edits within one re-list after a watch
interruption) appear only as their final generation. The event ID is
`escalation/<uid>/<generation>` or `escalation/<uid>/deleted`, the same on
every replica, so with several replicas each change arrives once per replica:
deduplicate on `id`.

When a replica process starts, it reconciles every existing escalation and
emits its current generation again with the same ID (without
`previousGeneration`). It cannot reconstruct what happened before it started:
intermediate generations, and escalations deleted while it was not running.
Other replicas that were running at the time still emit those.

Delivery guarantee: every recorded generation and delete is its own event
snapshot, kept in the replica's memory until the audit manager's ingress queue
accepts it. Acceptance is not delivery to a sink: after it, the event follows
the sink delivery rules in [Audit delivery](audit-delivery.md), including their
counted losses. Until then (no AuditConfig loaded yet, or the ingress queue
full or timing out) the replica retries the snapshot with exponential backoff
(5 s up to 5 min), oldest first, keeping the time it first observed the
change; a later edit or the delete does not replace an earlier pending
snapshot. Retention is bounded: at most 2000 pending events, each for at most
one hour. Beyond that the oldest event is dropped, logged and counted in
`breakglass_audit_events_dropped_total{sink="escalation-audit"}` with reason
`cap` (too many pending events) or `ttl` (not accepted within one hour). A
retry that finds the ingress queue full is not counted as a `queue_full` or
`enqueue_timeout` drop, because the event is kept; only its final loss is
counted. With no
AuditConfig at all, auditing is disabled and nothing is recorded.

So hand-off to the audit pipeline is at least once per running replica. On a
graceful shutdown of a replica (SIGTERM, or a fatal error that ends the
process through the normal shutdown path) it delivers all retained events,
for up to 10 s, before its audit pipeline closes; events it cannot deliver in
time, and changes its watch delivers after that drain (unless auditing was
disabled at that point), are counted in
`breakglass_audit_events_dropped_total{sink="escalation-audit",reason="shutdown"}`.
A replica that ends without a graceful shutdown (crash or OOM kill) loses its
retained events without counting them; another running replica may still
deliver the same events.

The actor is `system`; the event does not identify who changed the spec.
`resourceVersion` is the version that the controller observed, which can
belong to a later status or metadata write. To attribute a change, search the
Kubernetes API server audit log for create, update, patch and delete requests
on the object UID and take the request that produced this generation (compare
the request body with `specSHA256` or the spec it implies).

| Field | Type | Description |
|---|---|---|
| `generation`* | integer | Observed generation. |
| `previousGeneration` | integer | Previously audited generation (`escalation.updated`), when known. |
| `escalatedGroup` | string | Granted group. |
| `specSHA256`* | 64 hex digits | SHA-256 of the JSON-encoded spec; compare it across events to detect changes. |
| `resourceVersion` | string | Resource version that the controller observed; not necessarily the version written by the spec change. |
| `fieldManager` | string | Field manager of the latest change (the client tool, not the user). |

### Debug session attach (`debugSessionAttach`)

`debug_session.attached`: the authorization webhook authorized exec, attach or
port-forward into a debug-session pod. The actor is the requester, the target
is the Pod, and `requestContext.debugSessionUID` names the session. The API
server caches allow decisions of the authorization webhook, so repeated
connections within that cache TTL can produce one event. The webhook hands
the event to a bounded background queue so audit delivery never delays the
authorization answer. Events it cannot hand on are counted in
`breakglass_audit_events_dropped_total{sink="webhook-attached-handoff"}` with
reason `queue_full` (handoff buffer full), `unavailable` (audit configured
but its pipeline not running) or `shutdown`; with audit disabled nothing is
emitted or counted.

| Field | Type | Description |
|---|---|---|
| `operation`* | string | `exec`, `attach` or `portforward` (open). |
| `podName`*, `podNamespace` | string | Target Pod. |
| `verb` | string | Kubernetes verb. |
| `cluster` | string | Target cluster. |
| `sessionNamespace` | string | DebugSession namespace. |

\* always present.

These events are sensitive: they are never sampled. Exclude them per sink with
`eventTypes` or with `filtering.excludeEventTypes` if they are not wanted.

### Authorization webhook

| Definition | Event types | Fields |
|---|---|---|
| `accessDecision` | `access.granted`, `access.denied`, `access.allowed`, `access.checked` | `allowed`, `verb`, `source`, `apiGroup`, `subresource`, `reason` |
| `accessPolicyDenial` | `access.denied.policy` | `policyName`, `policyScope`, `verb`, `apiGroup`, `subresource` |
| `policyViolation` | `policy.violation` | `policyName`, `reason` |
| `podSecurity` | `pod_security.evaluated`, `.allowed`, `.denied`, `.warning`, `.override` | `policyName`, `action`, `riskScore`, `riskFactors`, `reason`, `verb`, `apiGroup`, `subresource`, `overrideApplied` |
| `impersonation` | `resource.impersonate` | `allowed`, `impersonationVerb`, `impersonationVerbKind`, `impersonationMode`, `impersonationConstraint`, `identityResource`, `identityName` (**PII**), `identityNamespace`, `source`, `requestorUID` (**PII**), `extraKey`, `underlyingVerb`, `reason`, `legacyFallbackWarned` |

### Reserved types (`generic`)

The types mapped to `generic` (see the generated table) are declared but not
emitted, and have no structured payload. If a later v1 release starts to emit
one, it first gets a structured definition, additively.

## Versioning and compatibility

- The schema directory, its `$id` (`urn:telekom:k8s-breakglass:audit-event:v1`)
  and `schemaVersion` carry the major version (`v1`). Take the schema file from
  the release tag that you consume.
- Within v1, changes are **additive only**: new optional envelope or details
  fields, new event types, and new values of reason-code fields. Fields are not
  removed, renamed, retyped or made required.
- Reason-code details fields (`abortReason`, `stage`, `access`, `operation`,
  `groupBasis`, `authorization`) are open strings: the schema lists the known
  values as `examples`, and consumers must accept others. Only the envelope
  `severity` and `schemaVersion` are closed.
- Consumers must ignore unknown properties. The published schema is open for
  properties, but it enumerates the event types of its revision: a new type is
  added to the schema before a release emits it, so a consumer that validates
  with an older revision rejects that type. Route such a record by its
  `event-type` header to a quarantine and update the schema; do not drop it. CI validates emitted
  events against a strict variant, so every field that the code emits is
  declared in the schema.
- A breaking change ships as `api/audit/v2` with `schemaVersion: v2`. During a
  migration a controller can write each version to its own topic.

CI enforces the contract:

- `pkg/audit/schema_contract_test.go` maps every `EventType` constant to a
  details definition, compares the envelope with the Go types, validates the
  Manager's emitters, rejects malformed events, and validates the examples on
  this page.
- `pkg/audit/audittest` validates, strictly, every event that the tests of
  each emitting package (`pkg/breakglass`, `pkg/breakglass/debug`,
  `pkg/webhook`) emit through an audit Manager or record in a test double.
- The Kafka delivery e2e (`hack/audit-delivery-kind.sh`) validates a
  structured `session.requested` record that a real broker returned, including
  its key and its `event-type`, `schema-version`, `actor` and `correlation-id`
  headers.

## Consuming from SOC/CDI

- **Transport security.** The sink supports TLS 1.2+ with a CA bundle
  (`kafka.tls.caSecretRef`), mutual TLS (`kafka.tls.clientCertSecretRef`), and
  SASL `PLAIN`, `SCRAM-SHA-256` or `SCRAM-SHA-512`
  (`kafka.sasl.credentialsSecretRef`). Secrets must live in the controller
  namespace. Do not use `insecureSkipVerify` in production. Consumers use their
  own principal with read-only topic ACLs.
- **Consumer group.** Use one dedicated consumer group per consuming system so
  that it receives every record independently of other readers. Scale within
  the group up to the partition count.
- **Deduplication.** Deduplicate on `id` (the record key), for example within a
  window that covers the producer retry and retention horizon
  (`queue.retryTimeoutSeconds` plus any outage that you want to bridge).
- **Ordering.** Order by `timestamp` and correlate by `requestContext.sessionUID`,
  `requestContext.debugSessionUID`, `target.uid` and
  `requestContext.correlationId`; do not rely on partition order.
- **Filtering.** Route by the `event-type` header without parsing the body.
  Validate the body with the schema at ingestion and alert on failures instead
  of dropping events.
- **Completeness.** A healthy producer connection does not prove receipt.
  Monitor `breakglass_audit_events_dropped_total`,
  `breakglass_audit_events_retained`, and sink health on the producer side, and
  reconcile by event ID on the consumer side.
