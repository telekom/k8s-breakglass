# Debug Session Cluster Bindings

`DebugSessionClusterBinding` resources delegate access to debug session templates for specific clusters and teams. They enable administrators to:

- **Scope template access** to specific clusters
- **Delegate to teams** with different permissions per cluster
- **Override constraints** such as durations, namespaces, and approval requirements
- **Configure impersonation** for least-privilege deployment

**Type Definition:** [`DebugSessionClusterBinding`](../api/v1alpha1/debug_session_cluster_binding_types.go)

## Overview

### Approval and group provenance

The API persists authenticated requester groups in the DebugSession status
before reconciliation evaluates group-restricted extra-deploy variables.
Direct CR creation cannot supply this provenance, so the controller fails closed
for restricted variables. Approved snapshots also retain catalogue template and
pod identity labels for recovery after live resource changes.

While `DebugSessionTemplate` defines what a debug session does, `DebugSessionClusterBinding` controls who can use it and where:

```
┌──────────────────────────┐       ┌──────────────────────────────┐
│  DebugSessionTemplate    │◄──────│  DebugSessionClusterBinding  │
│  (What to deploy)        │       │  (Who, Where, With overrides)│
└──────────────────────────┘       └──────────────────────────────┘
         │                                      │
         │                                      │
         ▼                                      ▼
┌──────────────────────────┐       ┌──────────────────────────────┐
│  Debug Pod deployed      │       │  Team-A on Cluster-X         │
│  with template config    │       │  with custom constraints     │
└──────────────────────────┘       └──────────────────────────────┘
```

## Basic Configuration

### Minimal Binding

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: sre-production-access
  namespace: breakglass-system
spec:
  templateRef:
    name: network-debug
  clusters:
    - production-eu
  allowed:
    groups:
      - sre-team
```

### Full Example

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: team-alpha-debug
  namespace: team-alpha
spec:
  # Reference to the template
  templateRef:
    name: standard-debug
  
  # Target clusters (exact names, no globs)
  clusters:
    - production-eu
    - production-us
  
  # Display name for UI
  displayName: "Team Alpha Production Debug"
  
  # Who can use this binding
  allowed:
    groups:
      - team-alpha-sre
      - team-alpha-oncall
  
  # Override session constraints
  constraints:
    maxDuration: "2h"
    defaultDuration: "30m"
    maxRenewals: 1
  
  # Override namespace constraints
  namespaceConstraints:
    allowedPatterns:
      - "team-alpha-*"
    deniedPatterns:
      - "kube-*"
    defaultNamespace: "team-alpha-debug"
    allowUserNamespace: true
  
  # Scheduling constraints
  schedulingConstraints:
    deniedNodeLabels:
      node-role.kubernetes.io/control-plane: ""
  
  # Custom approval workflow
  approvers:
    groups:
      - team-alpha-leads
  
  # Impersonation for least-privilege
  impersonation:
    serviceAccountRef:
      name: team-alpha-debugger
      namespace: team-alpha
  
  # Require specific auxiliary resources
  requiredAuxiliaryResourceCategories:
    - network-policy
```

## Specification Reference

### templateRef

Reference to the `DebugSessionTemplate` this binding applies to:

```yaml
templateRef:
  name: network-debug    # Required: template name
  namespace: ""          # Optional: defaults to cluster-scoped
```

### clusters

List of exact cluster names (no glob patterns):

```yaml
clusters:
  - production-eu
  - production-us
  - staging-eu
```

### allowed

Groups and users who can create sessions via this binding:

```yaml
allowed:
  groups:
    - sre-team
    - platform-oncall
  users:
    - admin@example.com
```

### constraints

Override template session constraints:

| Field | Type | Description |
|-------|------|-------------|
| `maxDuration` | string | Maximum session duration (e.g., "2h") |
| `defaultDuration` | string | Default duration if not specified |
| `allowRenewal` | bool | Whether renewals are allowed |
| `maxRenewals` | int | Maximum renewal count |

### namespaceConstraints

Override namespace restrictions:

| Field | Type | Description |
|-------|------|-------------|
| `allowedPatterns` | string[] | Allowed namespace patterns |
| `deniedPatterns` | string[] | Denied namespace patterns |
| `defaultNamespace` | string | Default namespace for sessions |
| `allowUserNamespace` | bool | Allow users to specify namespace |
| `denyUserNamespace` | bool | Narrowing switch: when `true`, reject user-specified namespaces even if the template allows them. Absent or `false` keeps existing behaviour |

### kubectlDebugTargetNamespaces

Restrict the source namespaces that kubectl-debug operations can target. This is
separate from `namespaceConstraints`, which controls where Breakglass creates
debug pods. Each configured binding filter is intersected with the template's
operation-specific filters and can only narrow access; an omitted filter
inherits the template behavior.

```yaml
kubectlDebugTargetNamespaces:
  ephemeralContainers:
    patterns:
      - tenant-a-*
  podCopy:
    selectorTerms:
      - matchLabels:
          tenant: team-a
```

`ephemeralContainers` applies to ephemeral-container source Pods and `podCopy`
to source Pods copied for debugging. Filters support namespace `patterns` and
label-based `selectorTerms`, evaluated using live target-cluster namespace
labels. These binding filters are captured in the approved session snapshot.
Empty selector terms and invalid expression value cardinalities are rejected:
`In`/`NotIn` require values, while `Exists`/`DoesNotExist` forbid them. Pod-copy
authorization rechecks binding selectors against fresh labels before creation.

### schedulingConstraints

Additional scheduling restrictions:

| Field | Type | Description |
|-------|------|-------------|
| `nodeSelector` | map | Required node labels |
| `deniedNodeLabels` | map | Labels that exclude nodes |
| `tolerations` | array | Additional tolerations |

### approvers

Override approval configuration:

```yaml
approvers:
  groups:
    - security-leads
  users:
    - security-admin@example.com
autoApprove: false  # Require manual approval
```

Entries in `approvers.users` are matched against the authenticated approver's
username and email claims. This allows templates and bindings to list email
addresses even when the OIDC `preferred_username` claim is an opaque subject.
Exact entries are trimmed and matched case-insensitively. Entries containing
glob metacharacters (`*`, `?`, or `[]`) are trimmed and matched with
case-sensitive glob semantics.

### blockSelfApproval

Overrides the template's `blockSelfApproval` for sessions created via this
binding. Unset inherits the template value; if both are unset, the requester
cannot approve or reject their own session. `ClusterConfig.spec.blockSelfApproval`
is not inherited. Set `false` to let a requester who is also an approver approve
their own session (for example on non-production clusters) and `true` to block
it regardless of the template. Node-maintenance templates reject `false`. The
field applies even when the binding does not set `approvers`. See
[Self-approval](debug-session.md#self-approval-blockselfapproval).

```yaml
blockSelfApproval: false
```

### impersonation

Configure ServiceAccount impersonation:

```yaml
impersonation:
  serviceAccountRef:
    name: debug-deployer
    namespace: breakglass-system
```

### requiredAuxiliaryResourceCategories

Force specific auxiliary resource categories to be enabled:

```yaml
requiredAuxiliaryResourceCategories:
  - network-policy    # Mandatory network isolation
  - rbac              # Mandatory RBAC setup
```

### auxiliaryResourceOverrides

Enable or disable specific auxiliary resource categories:

```yaml
auxiliaryResourceOverrides:
  network-policy: true    # Enable
  monitoring: false       # Disable
```

> **Note:** Categories in `requiredAuxiliaryResourceCategories` cannot be disabled.

### Time-Bounded Access

Control when the binding is active:

| Field | Type | Description |
|-------|------|-------------|
| `expiresAt` | metav1.Time | When the binding expires and becomes inactive |
| `effectiveFrom` | metav1.Time | When the binding becomes effective |

```yaml
# Temporary access during maintenance window
spec:
  effectiveFrom: "2026-02-01T00:00:00Z"
  expiresAt: "2026-02-07T23:59:59Z"
  # ... other fields
```

### Session Limits

Control the number of concurrent sessions:

| Field | Type | Description |
|-------|------|-------------|
| `maxActiveSessionsPerUser` | int32 | Maximum active, non-expired sessions per requester via this binding. The requester username is always used, and email is matched when present. |
| `maxActiveSessionsTotal` | int32 | Maximum total active, non-expired sessions via this binding |
| `maxActiveSessionsPerCluster` | int32 | Maximum active, non-expired sessions via this binding on each target cluster. Sessions on different clusters do not count against each other. |

```yaml
spec:
  maxActiveSessionsPerUser: 2  # Each user can have at most 2 active sessions
  maxActiveSessionsTotal: 10   # Total of 10 sessions across all users
  maxActiveSessionsPerCluster: 1  # At most 1 session per target cluster
```

### UI Display Options

Control how the binding appears in the UI:

| Field | Type | Description |
|-------|------|-------------|
| `displayName` | string | Human-readable name for the binding |
| `hidden` | bool | Hide this binding from UI discovery responses (still usable via explicit API/CLI `bindingRef`) |
| `priority` | int32 | UI display ordering (lower values appear first) |
| `disabled` | bool | Disable the binding entirely |

```yaml
spec:
  displayName: "Emergency Production Access"
  priority: 10
  hidden: false
  disabled: false
```

### Message of the day

`spec.motd` (`message`, optional `runbookURL`) replaces the template MOTD for
sessions created through this binding. Use it to link persona-specific
runbooks. See [Debug Sessions: Message of the day](debug-session.md#message-of-the-day).

```yaml
spec:
  motd:
    message: |
      Purpose: tenant read-only diagnostics.
      Terminate: Debug Sessions > session > Terminate.
    runbookURL: https://example.com/runbooks/tenant#debug-sessions
```

### Session Metadata

Labels and annotations to apply to created sessions:

```yaml
spec:
  labels:
    team: platform-sre
    access-type: emergency
  annotations:
    breakglass.example.com/ticket: "required"
```

These labels and annotations are propagated to:
- The DebugSession resource
- The deployed workloads (Deployment/Job)
- The pod templates

The controller-owned DebugSession identity labels
`breakglass.telekom.com/debug-session`,
`breakglass.telekom.com/debug-template`, and
`breakglass.telekom.com/debug-cluster` are reserved. Binding labels using
those keys are ignored so sessions remain discoverable and auditable.

### Request Reason Configuration

Configure reason requirements for session requests:

```yaml
spec:
  requestReason:
    mandatory: true
    description: "Please provide a ticket number and brief description"
    minLength: 20
    maxLength: 500
    suggestedReasons:
      - "Incident investigation - TICKET-"
      - "Performance debugging"
      - "Configuration verification"
```

| Field | Type | Description |
|-------|------|-------------|
| `mandatory` | bool | Whether a reason is required |
| `description` | string | Help text shown to users |
| `minLength` | int32 | Minimum character length |
| `maxLength` | int32 | Maximum character length |
| `suggestedReasons` | string[] | Pre-defined reason options |

### Approval Reason Configuration

Configure reason requirements for approvals/rejections:

```yaml
spec:
  approvalReason:
    mandatory: true
    mandatoryForRejection: true
    minLength: 20
    description: "Explain why this access is approved or rejected"
```

| Field | Type | Description |
|-------|------|-------------|
| `mandatory` | bool | Whether a reason is required for approvals and rejections |
| `mandatoryForRejection` | bool | Whether a reason is required specifically for rejections |
| `minLength` | int32 | Minimum character length |
| `description` | string | Help text shown to approvers |

### Notification Configuration

Override template notification settings:

```yaml
spec:
  notification:
    enabled: true
    notifyOnRequest: true
    notifyOnApproval: true
    additionalRecipients:
      - security@example.com
```

Notifications are sent by email. For Slack or Mattermost channel messages,
configure an AuditConfig webhook sink with `payloadFormat: slack`; see
[Chat Notifications](audit-config.md#chat-notifications-slack-and-mattermost).

## Status

The controller populates status fields:

```yaml
status:
  resolvedTemplates:
    - standard-debug
  resolvedClusters:
    - production-eu
    - production-us
  conditions:
    - type: Ready
      status: "True"
      reason: Reconciled
      message: "Binding ready"
```

The controller refreshes this status when the binding changes and when matching
`DebugSessionTemplate` or `ClusterConfig` resources change. Template readiness,
cluster readiness, and selector label changes are reflected in
`resolvedTemplates`, `resolvedClusters`, and the binding readiness conditions.

A valid selector that currently matches no clusters or templates is successfully
resolved: `Ready=True`, with `ClustersResolved=True` / `NoClustersMatched` or
`TemplateResolved=True` / `NoTemplatesMatched`. The corresponding resolved list
is cleared when its last match disappears. This allows stage-partitioned and
optional catalogues to install through Helm/Flux even on hubs without targets
for every binding. Such a binding grants no access until a target matches.
Missing explicit references, invalid selectors/configuration, and API resolution
errors still report `Ready=False`; transient errors retain the last known lists.
Cluster readiness and authenticated authorization continue to gate session use.

## Use Cases

### Multi-Tenant Cluster Access

Delegate different levels of access per tenant:

```yaml
# Platform team - full access
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: platform-full-access
spec:
  templateRef:
    name: node-debug
  clusters:
    - shared-cluster
  allowed:
    groups:
      - platform-sre
  constraints:
    maxDuration: "4h"
---
# Application team - limited access
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: app-team-limited
spec:
  templateRef:
    name: app-debug
  clusters:
    - shared-cluster
  allowed:
    groups:
      - app-developers
  constraints:
    maxDuration: "1h"
  namespaceConstraints:
    allowedPatterns:
      - "app-*"
```

### Environment-Specific Constraints

Different constraints per environment:

```yaml
# Production - strict
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: sre-production
spec:
  templateRef:
    name: network-debug
  clusters:
    - production-eu
  constraints:
    maxDuration: "1h"
  approvers:
    groups:
      - security-team
---
# Staging - relaxed
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: sre-staging
spec:
  templateRef:
    name: network-debug
  clusters:
    - staging-eu
  constraints:
    maxDuration: "4h"
  autoApprove: true  # No approval needed
```

### Least-Privilege with Impersonation

Deploy debug resources with minimal permissions:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: secure-debug
spec:
  templateRef:
    name: network-debug
  clusters:
    - production-eu
  impersonation:
    serviceAccountRef:
      name: debug-deployer-limited
      namespace: breakglass-system
  requiredAuxiliaryResourceCategories:
    - network-policy  # Always require network isolation
```

## API Integration

### Template Clusters Endpoint

When creating a session via the UI, the template clusters API returns per-cluster details:

```http
GET /api/debugSessions/templates/:name/clusters
```

The API filters results for the authenticated requester before returning
binding details. A binding appears only when it is active, matches the selected
template and cluster, and the requester matches `binding.spec.allowed`. If a
template is visible only through bindings, direct template allowlist metadata is
not exposed to callers who cannot use the template directly.

Response includes binding information:

```json
{
  "clusters": [
    {
      "name": "production-eu",
      "bindingRef": {
        "name": "sre-production",
        "namespace": "breakglass"
      },
      "constraints": { ... },
      "approval": { ... }
    }
  ]
}
```

See [API Reference](api-reference.md#get-template-clusters) for full details.

## Best Practices

1. **Least Privilege**: Use the most restrictive constraints possible per cluster
2. **Named Bindings**: Use descriptive names like `team-environment-purpose`
3. **Audit Trail**: Bindings provide clear ownership and access records
4. **Impersonation**: Use ServiceAccount impersonation for production clusters
5. **Required Resources**: Use `requiredAuxiliaryResourceCategories` for security controls

## Troubleshooting

### Binding Not Taking Effect

1. Check binding status:
   ```bash
   kubectl get debugsessionclusterbinding -n breakglass-system -o yaml
   ```

2. Verify template reference exists:
   ```bash
   kubectl get debugsessiontemplate <name>
   ```

3. Check conditions in status for errors

### Display Name Collision

Bindings with the same `displayName` for the same template+cluster are rejected by the webhook to prevent UI confusion.

### Approval Configuration

If sessions are being auto-approved unexpectedly, check:
- Binding's `autoApprove` field
- Template's `autoApprove` configuration
- User's group membership in approver groups

## Binding Resolution and Config Merging

This section explains how bindings are resolved and how configuration is merged when creating debug sessions.

### Resolution Flow Diagram

```mermaid
flowchart TD
    subgraph SessionCreation["Debug Session Creation"]
        A[User requests DebugSession] --> B{BindingRef<br/>explicitly set?}
        B -->|Yes| C[Fetch binding by<br/>BindingRef]
        B -->|No| D[Auto-discover binding]
        C --> E{Binding<br/>found?}
        D --> E
        E -->|No| F[Continue without<br/>binding config]
        E -->|Yes| G[Apply binding<br/>configuration]
    end

    subgraph AutoDiscovery["Auto-Discovery Logic"]
        D --> D1[List all<br/>DebugSessionClusterBindings]
        D1 --> D2[Filter: Disabled = false]
        D2 --> D3{Matches<br/>template?}
        D3 -->|No| D4[Skip binding]
        D3 -->|Yes| D5{Matches<br/>cluster?}
        D5 -->|No| D4
        D5 -->|Yes| D6[Return first<br/>matching binding]
    end

    subgraph TemplateMatching["Template Matching"]
        D3 --> TM1{templateRef<br/>set?}
        TM1 -->|Yes| TM2{Name matches<br/>session template?}
        TM2 -->|Yes| TM3[✓ Template matches]
        TM1 -->|No| TM4{templateSelector<br/>set?}
        TM2 -->|No| TM4
        TM4 -->|Yes| TM5{Template labels<br/>match selector?}
        TM5 -->|Yes| TM3
        TM4 -->|No| TM6[✗ No match]
        TM5 -->|No| TM6
    end

    subgraph ClusterMatching["Cluster Matching"]
        D5 --> CM1{clusters list<br/>contains name?}
        CM1 -->|Yes| CM2[✓ Cluster matches]
        CM1 -->|No| CM3{clusterSelector<br/>set?}
        CM3 -->|Yes| CM4[Get ClusterConfig<br/>for cluster]
        CM4 --> CM5{ClusterConfig<br/>labels match selector?}
        CM5 -->|Yes| CM2
        CM3 -->|No| CM6[✗ No match]
        CM5 -->|No| CM6
    end

    subgraph ConfigMerging["Configuration Merging"]
        G --> M1[Merge constraints]
        M1 --> M2[Merge scheduling constraints]
        M2 --> M3[Merge namespace constraints]
        M3 --> M4[Merge impersonation config]
        M4 --> M5[Merge approval requirements]
        M5 --> M6[Merge auxiliary resources]
        M6 --> M7[Set ResolvedBinding status]
    end

    style SessionCreation fill:#e1f5fe
    style AutoDiscovery fill:#fff3e0
    style TemplateMatching fill:#f3e5f5
    style ClusterMatching fill:#e8f5e9
    style ConfigMerging fill:#fce4ec
```

### Auto-Discovery Process

`POST /api/debugSessions` without `bindingRef` picks the binding before it
creates the session: of the bindings that grant the template and cluster, it
takes the first one whose requester rules (`spec.allowed`, or the template's
when the binding sets none) allow the requester, visible bindings before
hidden ones, each in namespace and then name order, and records it as
`spec.bindingRef`. If none allows the requester, the request fails with 403,
also when the template itself allows the cluster.

When a `DebugSession` object is created directly without an explicit `BindingRef`, the controller automatically searches for a matching binding:

1. **List all bindings** in the cluster
2. **Filter disabled bindings** (skip any with `spec.disabled: true`)
3. **Match template** using one of:
   - **templateRef**: Exact name match with the session's template
   - **templateSelector**: Label selector matching template's metadata labels
4. **Match cluster** using one of:
   - **clusters**: Exact match in the explicit cluster name list
   - **clusterSelector**: Label selector matching `ClusterConfig` labels
5. **Return first match** - the first binding satisfying both template and cluster criteria

```go
// Simplified auto-discovery logic
for _, binding := range allBindings {
    if binding.Spec.Disabled {
        continue
    }
    if !matchesTemplate(binding, template) {
        continue
    }
    if !matchesCluster(binding, clusterName, clusterConfig) {
        continue
    }
    return binding // First match wins
}
```

### Explicit `bindingRef` failures are indeterminate, not "no binding"

Auto-discovery above only runs when the `DebugSession` does **not** carry an explicit
`spec.bindingRef`. When a session *does* name a `bindingRef` and that object cannot be read, the
reconciler does **not** fall back to auto-discovery. The binding carries the approver
configuration, so treating an unreadable ref as "no binding" would let a session that was meant to
require approval activate with none.

Instead the reconciler:

1. logs at **Error** with the session, cluster, state and binding coordinates,
2. increments `breakglass_debug_session_binding_unresolved_total{cluster,reason}`,
3. sets the condition `BindingResolved=False` with the reason `BindingNotFound` or
   `BindingLookupFailed`, and emits the `debug_session.binding_unresolved` audit event if this
   write changed the condition, and
4. returns the error so the session is **requeued with exponential backoff**.

The log entry and the metric repeat with every reconcile. The audit event does not: each outage
gives at most one event per reason, also with several replicas and after a restart. When the binding
resolves, the condition changes to `BindingResolved=True` (reason `BindingResolved`), so a later
outage gives a new event. The condition is absent if the `bindingRef` never failed to resolve.

While audit is configured but not running (an enabled AuditConfig is invalid or cannot be loaded, or
the controller has just started), step 3 waits for the first retry with a running audit pipeline.
Until then the condition is missing, so an alert on the condition alone does not see the outage; the
metric does. After a long audit outage the event can come almost 17 minutes after audit is back,
because the retry backoff grows to that limit.
Without an enabled AuditConfig, the condition is set at once and no event is sent.

A session that ends during an outage keeps `BindingResolved=False`. An alert on this condition must
also check that `status.state` is empty, `Pending` or `PendingApproval`.

The session's state is left untouched — it stays `Pending` or `PendingApproval`, so no access is
granted and nothing is terminally failed. A transient apiserver error resolves itself on the next
reconcile; a mistyped or deleted `bindingRef` keeps requeueing and stays visible in the condition,
the log and the metric until the binding exists or the session ends. Sessions without a `bindingRef` are
unaffected and still auto-discover exactly as documented above.

### Template Matching Options

Bindings can match templates using two methods. At least one must be specified:

#### 1. Explicit Template Reference (`templateRef`)

Direct reference to a specific template by name:

```yaml
spec:
  templateRef:
    name: network-debug
    # namespace: optional, defaults to cluster-scoped templates
```

**Use when:** You want to bind to exactly one template.

#### 2. Label Selector (`templateSelector`)

Match templates by their metadata labels:

```yaml
spec:
  templateSelector:
    matchLabels:
      breakglass.t-caas.telekom.com/persona: developer
      breakglass.t-caas.telekom.com/risk-level: low
```

**Use when:** You want to bind to multiple templates with common characteristics.

**Supported label selectors:**
- `matchLabels`: Key-value pairs that must all match
- `matchExpressions`: Complex expressions (In, NotIn, Exists, DoesNotExist)

```yaml
spec:
  templateSelector:
    matchLabels:
      breakglass.t-caas.telekom.com/persona: developer
    matchExpressions:
      - key: breakglass.t-caas.telekom.com/environment
        operator: In
        values:
          - development
          - staging
      - key: breakglass.t-caas.telekom.com/deprecated
        operator: DoesNotExist
```

#### Template Matching Priority

If both `templateRef` and `templateSelector` are specified:
1. `templateRef` is checked first (exact match)
2. If no match, `templateSelector` is evaluated against template labels
3. If neither matches, the binding is skipped

### Cluster Matching Options

Bindings can target clusters using three methods:

#### 1. Explicit Cluster List (`clusters`)

List of exact cluster names:

```yaml
spec:
  clusters:
    - production-eu
    - production-us
    - staging-eu
```

**Use when:** You know exactly which clusters should have access.

**Note:** Cluster names must match exactly; glob patterns are NOT supported.

#### 2. Label Selector (`clusterSelector`)

Match clusters by their `ClusterConfig` resource labels:

```yaml
spec:
  clusterSelector:
    matchLabels:
      environment: production
      region: eu
```

**Use when:** You want to target clusters dynamically by their characteristics.

**Prerequisite:** Clusters must have a `ClusterConfig` resource with appropriate labels:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: production-eu           # Must match the cluster name
  namespace: breakglass-system
  labels:
    environment: production
    region: eu
    breakglass.t-caas.telekom.com/cluster: production-eu
spec:
  # ... cluster configuration
```

**Label selector options:**

```yaml
spec:
  clusterSelector:
    matchLabels:
      environment: production
    matchExpressions:
      - key: region
        operator: In
        values:
          - eu
          - us
      - key: decommissioned
        operator: DoesNotExist
```

#### 3. Template's Allowed Clusters (`allowed.clusters` on template)

Templates can define which clusters they apply to using glob patterns:

```yaml
# In DebugSessionTemplate
spec:
  allowed:
    clusters:
      - "production-*"
      - "staging-*"
      - "dev-*"
```

**Note:** This is on the **template**, not the binding. Bindings can also grant template access for their matched clusters when the binding references or selects the template. When a request uses a binding implicitly or via `bindingRef`, non-empty binding `spec.allowed.users` or `spec.allowed.groups` replace the template requester allowlist for the matched cluster. If `spec.allowed` is omitted or contains no users or groups, the template requester allowlist still applies.

### Matching Combinations

| Template Matching | Cluster Matching | Use Case |
|------------------|------------------|----------|
| `templateRef` | `clusters` | Specific template to specific clusters |
| `templateRef` | `clusterSelector` | Specific template to clusters by labels |
| `templateSelector` | `clusters` | Templates by label to specific clusters |
| `templateSelector` | `clusterSelector` | Templates by label to clusters by label |

**Example: Dynamic binding for all developer templates on all dev clusters**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: dev-clusters-developer-access
spec:
  templateSelector:
    matchLabels:
      breakglass.t-caas.telekom.com/persona: developer
  clusterSelector:
    matchLabels:
      environment: development
  namespaceConstraints:
    allowUserNamespace: true
    allowedNamespaces:
      patterns: ["*"]  # Full namespace access on dev clusters
```

### Cluster Name vs ClusterConfig Matching

Understanding the difference between cluster name matching and `ClusterConfig` label matching:

| Aspect | `clusters` (name list) | `clusterSelector` (labels) |
|--------|----------------------|---------------------------|
| Matching | Exact `ClusterConfig.metadata.name` match across namespaces | Label selector on ClusterConfig |
| Dynamic | No - must update binding | Yes - new clusters auto-match |
| Prerequisite | ClusterConfig must exist and its name must be globally unique | ClusterConfig labels must match the selector; duplicate names remain ambiguous for API resolution |
| Glob patterns | Not supported | Use label expressions |

**Important:** `clusterSelector` membership is based on `ClusterConfig` labels. Readiness controls whether a matched cluster is offered and accepted as a debug target; it does not change selector semantics. Explicit `clusters` entries are resolved by `ClusterConfig` name across namespaces; duplicate names are ambiguous and prevent API resolution until the names are made unique. Debug session creation returns `409 Conflict` for a cluster lookup whose `ClusterConfig` name is duplicated. Template/clusters discovery omits ambiguous cluster targets; there is no standalone cluster-binding REST API.

### Configuration Merge Rules

When a binding is found (explicit or auto-discovered), its configuration is merged with the template's configuration. Most binding fields specialize the template for a cluster or team; namespace constraints are combined restrictively so bindings cannot widen template namespace boundaries.

| Configuration Area | Merge Behavior |
|-------------------|----------------|
| **constraints** | Field-level merge: binding fields override template fields |
| **schedulingConstraints** | Full replacement: binding takes precedence |
| **namespaceConstraints** | Restrictive merge: bindings can narrow, but not widen, template namespace boundaries |
| **schedulingOptions** | Full replacement: binding takes precedence |
| **impersonation** | Full replacement: binding takes precedence |
| **approvers** | Full replacement: binding takes precedence |
| **blockSelfApproval** | Binding value if set, else template value, else `true` |
| **requiredAuxiliaryResourceCategories** | Additive: both template and binding categories required |

#### Extra deploy variable narrowing

Bindings may set `spec.extraDeployVariables` to constrain the form for a
specific cluster. Each entry must refer to an existing template variable.
`options` is an allow-list subset, validation bounds and regexes are
intersected with the template policy, and `required`, `disabled`, and
`default` are checked against the resulting policy. Attempts to add an
unknown variable/option or relax a template bound fail admission/resolution.

#### Constraints Merge (Field-Level)

```yaml
# Template constraints
spec:
  constraints:
    maxDuration: "4h"
    defaultDuration: "1h"
    maxConcurrentSessions: 5
    maxRenewals: 3

# Binding overrides
spec:
  constraints:
    maxDuration: "2h"        # Overrides template
    maxRenewals: 1           # Overrides template
    # defaultDuration: inherited from template ("1h")
    # maxConcurrentSessions: inherited from template (5)

# Effective result
constraints:
  maxDuration: "2h"          # From binding
  defaultDuration: "1h"      # From template
  maxConcurrentSessions: 5   # From template
  maxRenewals: 1             # From binding
```

#### Full Replacement Fields

For scheduling constraints, impersonation, and approvers, the binding's configuration completely replaces the template's when set:

```yaml
# Template
spec:
  schedulingConstraints:
    nodeSelector:
      node-type: debug
    deniedNodeLabels:
      node-role.kubernetes.io/control-plane: ""

# Binding (completely replaces template)
spec:
  schedulingConstraints:
    nodeSelector:
      node-type: team-a
    # Note: deniedNodeLabels is lost since binding replaces template entirely

# Effective result: binding's schedulingConstraints only
schedulingConstraints:
  nodeSelector:
    node-type: team-a
```

#### Namespace Constraints Merge (Restrictive)

Namespace constraints are enforced as a restrictive combination of the template and binding. Bindings can narrow where a debug session runs, but they cannot grant namespace access that the template does not already allow:

| Field | Merge Behavior |
|-------|----------------|
| `allowUserNamespace` | Binding cannot enable user-selected namespaces when the template disables them |
| `denyUserNamespace` | Narrowing only: if either the template or the binding sets `true`, user-selected namespaces are rejected |
| `defaultNamespace` | Binding value is used only when it remains allowed by both template and binding filters |
| `allowedNamespaces` | The effective allow-list is the **intersection** of the template and binding filters. If neither side configures one, only `defaultNamespace` is allowed |
| `deniedNamespaces` | Union: template denies are preserved and binding denies are added. `selectorTerms` are evaluated against live namespace labels on the target cluster |

```yaml
# Template: restrictive base
spec:
  namespaceConstraints:
    allowUserNamespace: false        # Users cannot specify namespace
    defaultNamespace: "debug"
    allowedNamespaces:
      patterns: ["debug-*"]          # Only debug-* namespaces allowed

# Binding: narrows template permissions
spec:
  namespaceConstraints:
    allowUserNamespace: true         # Cannot override a template false value
    allowedNamespaces:
      patterns: ["debug-team-a-*"]   # Further restrict debug-* namespaces

# Effective result
namespaceConstraints:
  allowUserNamespace: false          # Template boundary is preserved
  defaultNamespace: "debug"          # From template (not overridden by binding)
  allowedNamespaces:
    patterns: ["debug-*"]            # Template boundary; binding filter is checked too
```

**Important:** This merge behavior is designed for **least-privilege delegation**:
- Templates define base security policies (e.g., `allowUserNamespace: false`)
- Bindings can selectively narrow access per-cluster or per-team
- Bindings cannot make templates more permissive than defined

##### Narrowing a permissive template with `denyUserNamespace`

`allowUserNamespace` is a v1alpha1 boolean with `default: false`, so a binding cannot distinguish an omitted value from an explicit `false` and therefore cannot use it to disable user-selected namespaces that the template enables. Use the additive `denyUserNamespace` field for that instead:

```yaml
# Template: permissive base
spec:
  namespaceConstraints:
    allowUserNamespace: true
    defaultNamespace: "breakglass-debug"
    allowedNamespaces:
      patterns: ["app-*", "breakglass-debug"]

---
# Binding: locks this cluster down to the default namespace only
spec:
  namespaceConstraints:
    defaultNamespace: "breakglass-debug"
    denyUserNamespace: true          # Supported way to narrow a permissive template
```

Semantics:

- Absent or `false` — behaviour is unchanged (this is why the field carries no `default`, so existing stored objects keep working byte-identically).
- `true` — user-selected namespaces are rejected with an error naming `namespaceConstraints.denyUserNamespace` and the effective default namespace. Only `defaultNamespace` may be used, even if the template sets `allowUserNamespace: true`.
- A binding cannot clear a template's `denyUserNamespace: true`; the merge is an OR because the field only ever narrows.

`allowedNamespaces` / `deniedNamespaces` remain available for narrowing which namespaces are reachable, and are evaluated in addition to this switch.

**Example: Production vs. Development Access**

```yaml
# Template: developer-basic (restrictive)
spec:
  namespaceConstraints:
    allowUserNamespace: false
    allowedNamespaces:
      patterns: ["breakglass-debug"]

---
# Binding for development clusters: narrower namespace scope
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: dev-cluster-extended-access
spec:
  clusterSelector:
    matchLabels:
      environment: development
  templateSelector:
    matchLabels:
      breakglass.t-caas.telekom.com/persona: developer
  namespaceConstraints:
    allowUserNamespace: true         # Does not override the template false value
    allowedNamespaces:
      patterns: ["debug-*", "test-*"]
  # Result: user-specified namespaces remain disabled because the template disables them.
  # If the template allowed user namespaces, requests would need to match both filters.

---
# Binding for production clusters: uses template restrictions
# (no namespaceConstraints override = inherits from template)
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DebugSessionClusterBinding
metadata:
  name: prod-cluster-standard-access
spec:
  clusters:
    - production-eu
    - production-us
  templateRef:
    name: developer-basic
  # Result: prod clusters only allow breakglass-debug namespace
```

#### Additive Merge (Required Auxiliary Resources)

Required auxiliary resource categories are combined from both template and binding:

```yaml
# Template
spec:
  requiredAuxiliaryResourceCategories:
    - network-policy

# Binding
spec:
  requiredAuxiliaryResourceCategories:
    - rbac
    - monitoring

# Effective result: union of both
requiredAuxiliaryResourceCategories:
  - network-policy  # From template
  - rbac            # From binding
  - monitoring      # From binding
```

### ResolvedBinding Status

After binding resolution, the session's status is updated with binding information for observability:

```yaml
status:
  resolvedBinding:
    name: sre-production-access       # Binding name
    namespace: breakglass-system      # Binding namespace
    displayName: "SRE Production"     # Effective display name
  state: Active
```

The `displayName` is computed using this priority:
1. `binding.spec.displayNamePrefix` + template name (if prefix set)
2. `template.spec.displayName` (if set)
3. Template name (fallback)

### Template Clusters API Integration

The `/api/debugSessions/templates/:name/clusters` endpoint uses the same resolution logic to show per-cluster effective configuration for UI discovery. When multiple visible bindings match a cluster, all visible binding options are returned. Bindings with `spec.hidden: true` are omitted from `bindingRef` and `bindingOptions`; clusters available only through hidden bindings are not returned by this discovery endpoint.

```http
GET /api/debugSessions/templates/network-debug/clusters
```

```json
{
  "clusters": [
    {
      "name": "production-eu",
      "bindingRef": {
        "name": "sre-production",
        "namespace": "breakglass"
      },
      "bindingOptions": [
        {
          "bindingRef": {
            "name": "sre-production",
            "namespace": "breakglass"
          },
          "displayName": "SRE Production Access",
          "constraints": {
            "maxDuration": "2h"
          },
          "approval": {
            "required": true,
            "approverGroups": ["security-team"]
          }
        },
        {
          "bindingRef": {
            "name": "oncall-emergency",
            "namespace": "breakglass"
          },
          "displayName": "On-Call Emergency Access",
          "constraints": {
            "maxDuration": "4h"
          },
          "approval": {
            "required": false
          }
        }
      ],
      "constraints": {
        "maxDuration": "2h",
        "defaultDuration": "30m"
      },
      "approval": {
        "required": true,
        "approverGroups": ["security-team"]
      },
      "impersonation": {
        "enabled": true,
        "serviceAccount": "debug-deployer",
        "namespace": "breakglass-system"
      }
    }
  ]
}
```

### Edge Cases

| Scenario | Behavior |
|----------|----------|
| Multiple visible bindings match | All visible matching bindings returned in `bindingOptions` array; user selects which to use |
| User selects binding via API | Include `bindingRef` in `CreateDebugSessionRequest` to specify which binding. The API validates `namespace/name` format, active binding state, template match, cluster match, and requester allowlists before creating the session. |
| Hidden binding selected via API | Explicit `bindingRef` requests can use a hidden binding when it is active, matches the template and cluster, and authorizes the requester |
| Cluster only has hidden bindings | The cluster is omitted from the template clusters discovery response |
| No binding selected | First matching binding used as default (backward compatible) |
| Binding becomes disabled | Auto-discovery skips disabled bindings |
| Binding deleted after session created | Session continues with cached `ResolvedBinding` info |
| Malformed binding reference | Session creation is rejected with `400 Bad Request` |
| Malformed label selector | Binding is skipped (logged as warning) |
| ClusterConfig missing for clusterSelector | clusterSelector cannot match; explicit clusters still work |
| Empty binding list | Session proceeds without binding configuration |

### UI Binding Selection

When multiple bindings match a cluster, the UI displays an "Access Configuration" section allowing users to choose between binding options. Each option shows:

- Display name (from binding or computed)
- Maximum duration constraint
- Approval requirements (required vs auto-approve)
- Impersonation configuration
- Target namespace

The selected binding's configuration is then used for the session's constraints, approval flow, and impersonation settings.
Approval and rejection of a binding-backed session are scoped to the recorded binding reference; approvers from other matching bindings are ignored.
Provider-aware approval also requires the session's persisted identity-provider
name and issuer to match the authenticated approver. The binding does not
extend an expired session or bypass requester self-approval checks. Discovery
and creation match real identity groups/users against the selected binding;
no Breakglass escalation grant is required. Replace synthetic escalation-group
allowlists before upgrading as described in
[the migration guide](debug-session.md#migration-from-escalation-grant-authorization).
A trusted `legacy_identity_allowed` compatibility request may approve or reject
a blank or issuer-only legacy record for its single trusted provider. Provider-
aware multi-provider authentication still requires the persisted provider and
issuer.

### CLI Binding Selection

The `bgctl` CLI provides commands to view and select binding options:

```bash
# List clusters with binding counts and constraints
bgctl debug template clusters <template-name>

# Show detailed binding info (wide format)
bgctl debug template clusters <template-name> -o wide

# List all binding options for a specific cluster
bgctl debug template bindings <template-name> <cluster-name>

# Create session with specific binding
bgctl debug session create --template <template> --cluster <cluster> --binding breakglass/sre-access

# View binding details as JSON
bgctl debug template bindings <template-name> <cluster-name> -o json
```

**Example output for `bgctl debug template clusters`:**

```
NAME          DISPLAY_NAME      ENVIRONMENT   BINDINGS   MAX_DURATION   APPROVAL
cluster-a     Production EU     production    2          2h             yes
cluster-b     Development       development   1          4h             no
cluster-c     Staging           staging       -          1h             no
```

**Example output for `bgctl debug template bindings`:**

```
Binding options for cluster 'cluster-a':

BINDING               DISPLAY_NAME         MAX_DURATION   NAMESPACE      SCHEDULING   IMPERSONATION   APPROVAL
breakglass/sre-access SRE Access           2h             debug-ns       2 options    yes             yes
breakglass/oncall     On-Call Emergency    4h             emergency-ns   -            -               auto
```

### Debugging Binding Resolution

To debug which binding was applied to a session:

```bash
# Check session's resolved binding
kubectl get debugsession <name> -o jsonpath='{.status.resolvedBinding}'

# List all active bindings
kubectl get debugsessionclusterbinding -A

# Check binding status
kubectl get debugsessionclusterbinding <name> -n <namespace> -o yaml

# View controller logs for auto-discovery
kubectl logs -n breakglass-system deployment/breakglass-manager -c breakglass | grep "Auto-discovered binding"
```

## Related Resources

- [Debug Sessions](debug-session.md) - Overview of debug sessions
- [API Reference](api-reference.md#get-template-clusters) - Template clusters endpoint
- [Sample Bindings](../config/samples/debug_session_cluster_binding.yaml) - Example configurations

### API admission policy changes

API-created sessions record a digest of the admitted template and binding UIDs,
specs, labels, and annotations in an immutable annotation before creation. The
first reconciliation requires the same objects and policy content before
persisting approval snapshots. Status updates and server bookkeeping do not
invalidate an otherwise unchanged request.
A concurrent edit or same-name replacement fails the session with a
recreate-required message; submit a new request against the current policy.
This fence also distinguishes an admitted no-binding result from a binding
added before reconciliation. Once snapshots are persisted, activation continues
to use those snapshots. Existing sessions without this annotation retain the
legacy recovery rules described above.
