# BreakglassEscalation Custom Resource

The `BreakglassEscalation` custom resource defines escalation policies that determine who can request elevated privileges, for which clusters, and who must approve these requests.

**Type Definition:** [`BreakglassEscalation`](../api/v1alpha1/breakglass_escalation_types.go)

## Overview

`BreakglassEscalation` enables controlled privilege escalation by:

- Defining allowed privilege escalation paths
- Specifying approval requirements
- Controlling cluster and group access scope

## Resource Definition

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: <escalation-name>
spec:
  # Optional: Human-readable UI/CLI label (max 253 characters)
  displayName: "Production cluster admin"
  # Required: Target group for escalation
  escalatedGroup: "cluster-admin"
  
  # Required: Who can request this escalation
  allowed:
    clusters: ["prod-cluster-1", "staging-cluster"]  # Cluster names (supports glob patterns like "prod-*", "*")
    groups: ["developers", "site-reliability-engineers"]  # User groups
  
  # Optional: Who can approve this escalation (if empty, no approval required)
  approvers:
    users: ["admin@example.com", "manager@example.com"]  # Individual approvers
    groups: ["security-team"]  # Approver groups
  
  # Optional: Session duration settings
  maxValidFor: "1h"      # Max time active after approval (default: 1h)
  idleTimeout: "1h"      # Auto-expire after 1h of inactivity
  retainFor: "720h"      # Time to retain expired sessions (default: 720h)
  
  # Optional: Alternative cluster specification (supports glob patterns)
  clusterConfigRefs: ["cluster-config-1", "cluster-config-2"]  # Or use "*" for all clusters
  
  # Optional: Default deny policies for sessions
  denyPolicyRefs: ["deny-policy-1", "deny-policy-2"]
```

## Target cluster label restriction

`spec.allowed.clusterSelector` is an optional non-empty Kubernetes label
selector over the target **ClusterConfig metadata labels**. It is an AND
restriction on the existing `allowed.clusters` / `clusterConfigRefs` name
patterns, not an alternative OR grant. Missing, ambiguous or unreadable target
ClusterConfigs and invalid selectors fail closed. Omission preserves legacy
name-pattern matching.

Discovery resolves selector-bearing escalations to concrete matching
`spec.allowed.clusters` in its response copy (ready clusters only when
`activeOnly=true`). This keeps existing UI/CLI target selection correct without
changing the stored escalation, wildcard patterns or selectors. No matching or
ambiguous targets means the selector-bearing escalation is hidden.

To partition a mixed-stage hub, stamp a trusted stage label on each
ClusterConfig and use two escalations with identical rights: `In [dev, ref, tst]`
with `blockSelfApproval: false`, and `NotIn [dev, ref, tst]` with
`blockSelfApproval: true`. Kubernetes NotIn includes missing labels, so unknown
or unlabeled targets select only the blocked variant. Keep independent
first-line approvers on the blocked variant. Never use a hub's own stage to
choose policy for all of its targets.

The selector restricts only the escalations that set it. A selector-free legacy
escalation with `allowed.clusters: ["*"]` and `blockSelfApproval: false` still
allows self-approval on production targets, so retire it or give it a stage
selector before relying on the partition. Whoever can change ClusterConfig
labels can move a target between the two variants, so restrict RBAC on
ClusterConfig labels like any other access-policy change.

## Display name

The optional `spec.displayName` labels the escalation in the UI and CLI and
defaults to `metadata.name` when empty or omitted. It does not change the resource
identifier, authorization, or cluster-wide resource-name uniqueness checks.
`bgctl escalation list` keeps the resource identifier in `NAME` and shows the
resolved label in `DISPLAY_NAME`; use the resource name for `bgctl escalation get`.

UI cards keep the granted group separate from the display-name heading. The
existing `escalation-name` lookup selector continues to identify the granted
group; the card exposes its resource name through `data-escalation-name` and all
deduplicated resource names/display labels through `data-escalation-identities`.
When the display label falls back to the resource name, that identity appears only once.
Changing a display label does not change the cluster/group request target.
The UI shows one card per escalation. When it targets multiple clusters, select
a target on the card to see that cluster's session and request, withdraw, or
drop access. The selector marks targets with active or pending sessions. For a
single target, the cluster name is shown on the card.
Multi-cluster cards also show their target names without opening the selector:
up to two names are visible initially, and larger scopes have a
**Show all N clusters** / **Show fewer clusters** control. Expanding the scope
does not select a target or change session actions.
The [UI validation gates](./ui-validation.md) exercise target-specific actions
against two real spoke clusters and capture the selector/session states in the
screenshot stage.

CI exercises this contract against the real kind/Keycloak environment:
`frontend/tests/e2e/escalation-display-name.spec.ts` checks card titles, searches
by display and resource name, and creates a pending access request through the UI.
Its optional-label fixtures live in `e2e/fixtures/escalations/display-name.yaml`,
are applied by the single-cluster setup, and pass `make validate-fixtures`.
`TestEscalationDisplayNameRoundTrip` in the Single-Cluster E2E suite creates
resources through the Kubernetes API server, then checks REST list responses and
real `bgctl escalation list` output for explicit labels and metadata-name fallback.
It also verifies that 253-character Unicode labels round-trip and that the API
server rejects a 254-character label.
The Helm Chart Lint job runs `charts/escalation-config/ci/test-escalation-names.sh`,
including `Hashed64CharacterName`, `HashedLongProviderName`, and
`DistinctHashesBeyondTruncationBoundary`.

## Message of the day

The optional `spec.motd` shows operator guidance in the request dialog of the
escalation card: purpose, allowed actions, safety notes and how to drop or
withdraw the session. `message` is plain text (1-4096 characters, line breaks
preserved); `runbookURL` is an optional `https://` link (at most 2048
characters) shown below the message.

```yaml
spec:
  motd:
    message: |
      Purpose: emergency cluster-admin access for incident handling.
      Terminate: Sessions > Drop, or `bgctl session drop <session>`.
    runbookURL: https://example.com/runbooks/emergency#procedure
```

## Required Fields

### escalatedGroup

The target Kubernetes group that users will be granted during the breakglass session:

```yaml
escalatedGroup: "cluster-admin"     # Full cluster access
# or
escalatedGroup: "namespace-admin"   # Namespace-level access
# or  
escalatedGroup: "view-only"         # Read-only access
```

### allowed

Defines who can request this escalation and for which clusters:

```yaml
allowed:
  clusters: ["prod-cluster", "staging-cluster"]  # ClusterConfig names (supports glob patterns)
  groups: ["developers", "sre"]                  # User groups who can request
```

**Note**: The `groups` field is required and specifies which groups can request this escalation.

> **Note**: There is no `allowed.users` field in BreakglassEscalation. User-level control is achieved through group membership in your identity provider.

**Glob patterns**: The `clusters` field supports glob patterns like `*` (all clusters), `prod-*` (clusters starting with "prod-"), etc. See [Glob Pattern Matching](#glob-pattern-matching) for details.

### approvers

Specifies who can approve escalation requests:

```yaml
approvers:
  users: ["admin@example.com", "security@example.com"]  # Individual approvers
  groups: ["security-team", "management"]               # Approver groups
```

**Note**: At least one of `users` or `groups` must be specified.

Approver group membership is checked against the resolved group members recorded
in escalation status when available. Otherwise, authorization resolves the
approver's groups for the specific target cluster of the session under review
and caches that lookup per target cluster and approver. Authenticated
request-token groups are used as a fallback when the target-cluster lookup
fails, returns no groups, or returns only Kubernetes `system:*` groups, because
identity-provider approver groups may not be visible through Kubernetes
SelfSubjectReview.

## Optional Fields

### maxValidFor

Maximum time a session will remain active after approval. Supports Go `time.ParseDuration` syntax with additional day, week, and year units (`d`, `w`, and `y`). Decimal sub-day units such as `1.5h` are accepted; extended-unit values must be whole numbers, must not exceed 365 days, and the duration must be positive and unsigned (for example, `1h`, not `+1h`). If omitted, admission and runtime behavior use the default `1h`.

```yaml
maxValidFor: "1h"    # 1 hour (default)
maxValidFor: "2h"    # 2 hours
maxValidFor: "30m"   # 30 minutes
maxValidFor: "1.5h"  # 1 hour and 30 minutes
maxValidFor: "4h"    # 4 hours
maxValidFor: "1d12h" # 1 day and 12 hours
```

### idleTimeout

Maximum idle time before a session is automatically expired. Sessions are considered "idle" when no authorization requests have been made. Activity is tracked per session and flushed to the status every ~30 seconds.

> **Prerequisite:** `enableActivityTracking: true` must be set in the server config
> (`config.yaml`). When activity tracking is disabled (the default), sessions will
> never record `lastActivity` and idle timeout will have no effect — the idle expiry
> controller skips sessions without activity data. See the
> [configuration reference](configuration-reference.md) for details.

Only new requests count as activity. An open `exec`, `port-forward`, log follow or watch makes one request at the start, so a user who works in one long shell counts as idle.

```yaml
idleTimeout: "1h"    # Expire after 1 hour of inactivity
idleTimeout: "30m"   # Expire after 30 minutes of inactivity
```

**Minimum value**: 1 minute (`1m`). Values below this are rejected to avoid premature expiry.

**Effective granularity**: Idle checks run every ~5 minutes (the cleanup interval), so a 1-minute idle timeout may not trigger until up to 5 minutes after the true idle point.

**Relationship to maxValidFor**: `idleTimeout` must not exceed `maxValidFor`. If `maxValidFor` is omitted, admission validates against the default `1h`.

This policy constraint does not impose a minimum requested session lifetime.
When an API request supplies a shorter `duration`, the session copies
`min(idleTimeout, requested duration)` while its `maxValidFor` becomes the requested
duration. For example, a `30m` idle timeout permits a `1200`-second (`20m`) request;
both session fields become `20m0s`. The escalation is unchanged, longer requests
keep its configured idle timeout, and hard expiry is never extended by activity.

### retainFor

How long to retain expired/revoked sessions before deletion:

```yaml
retainFor: "720h"    # Keep for 30 days (default: 720h)
retainFor: "168h"    # Keep for 7 days
```

The value must be a positive duration.

### approvalTimeout

Maximum time allowed for approvers to approve a pending session. If this duration elapses without approval, the session automatically transitions to the `ApprovalTimeout` terminal state.

```yaml
approvalTimeout: "30m"   # Timeout after 30 minutes
# approvalTimeout: "1h"  # Timeout after 1 hour (default)
# approvalTimeout: "15m" # Timeout after 15 minutes
```

If not set, a default timeout of `1h` is applied. To change this behavior, explicitly set `approvalTimeout` to the desired duration.

`approvalTimeout` must be a positive duration and must not exceed `maxValidFor`. If `maxValidFor` is omitted, admission validates it against the default `1h`.

**Example:** Require quick approvals for emergency escalations:

```yaml
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["prod-*"]
    groups: ["sre-team"]
  approvers:
    groups: ["security-team"]
  approvalTimeout: "15m"  # Approval must happen within 15 minutes
```

### disableNotifications

Disable email notifications for sessions created via this escalation. When set to `true`, approvers will **not** receive email notifications when:
- A new session is requested
- A session is approved/rejected
- A session expires

This is useful for automated/internal escalations where email notifications are unnecessary.

```yaml
disableNotifications: false   # Enable notifications (default)
disableNotifications: true    # Disable email notifications
```

**Example:** Disable notifications for internal tooling escalations:

```yaml
spec:
  escalatedGroup: "monitoring-access"
  allowed:
    groups: ["monitoring-automation"]
  disableNotifications: true    # No emails for automated monitoring access
```

### mailProvider

Force this escalation to send notifications through a specific [`MailProvider`](./mail-provider.md):

```yaml
mailProvider: "prod-mail-provider"
```

If omitted, Breakglass uses the cluster-level mail provider, and if that is unset, the default MailProvider. This allows sensitive escalations to route via hardened SMTP relays while everything else uses the default.

> **Runtime validation:** The webhook no longer blocks missing MailProviders. The Escalation controller re-checks the reference after admission and flips the `MailProviderValid` condition (and emits a warning event) if the provider is missing or disabled. The controller watches referenced MailProvider create/delete events and update events that change `metadata.generation` or `metadata.deletionTimestamp`; status-only updates are ignored. Creating or enabling the provider refreshes the condition and re-enables notifications.

### notificationExclusions

Exclude specific users or groups from receiving email notifications for this escalation. Useful for excluding automated services, bots, or specific approvers from notification spam.

```yaml
notificationExclusions:
  users:
    - "automation@example.com"
    - "bot-user@example.com"
  groups:
    - "automated-services"
    - "ci-cd-approvers"
```

**Behavior:**

- Excluded users will NOT receive emails when sessions are requested/approved/rejected
- Excluded groups' members will NOT receive emails
- Request notifications reuse the approver memberships already resolved for the session request, so excluded approver groups remain excluded if a follow-up identity-provider lookup is unavailable
- All other approvers will receive emails as normal
- Takes precedence over individual approver lists

**Use Cases:**

- Exclude automated CI/CD systems from notifications
- Exclude specific approver groups that don't need notifications
- Exclude service accounts that shouldn't receive emails
- Mix with `disableNotifications: true` for fully silent escalations

#### Example: Exclude automated services

```yaml
spec:
  escalatedGroup: "deployment-admin"
  approvers:
    groups: ["deployment-team", "platform-team"]
    users: ["ci-system@example.com"]
  notificationExclusions:
    users: ["ci-system@example.com"]  # Exclude CI system from emails
    groups: ["platform-team"]          # But exclude platform team too
```

### approvers.hiddenFromUI

Mark specific approver groups or users as hidden from the UI and notifications. Hidden approvers still function as fallback approvers and can approve sessions, but they are not shown in the UI and do not receive email notifications.

This is useful for fallback escalation paths (e.g., FLM - Facility & Logistics Management) that should be available but shouldn't be bothered with routine notifications.

```yaml
approvers:
  groups: ["security-team", "flm-on-duty"]  # flm-on-duty is a fallback group
  users: ["emergency-contact@example.com"]
  hiddenFromUI:
    - "flm-on-duty"                 # Hide FLM from UI and notifications
    - "emergency-contact@example.com"  # Also hide emergency contact from UI
```

**Behavior:**

- Hidden users/groups are NOT shown in the UI's approver list
- Hidden users/groups do NOT receive email notifications
- Request notifications reuse the memberships already resolved for the session request, including multi-identity-provider status, so a missing follow-up resolver cannot expose hidden approvers
- Hidden users/groups CAN still approve sessions if they know about them
- Hidden users/groups are still counted as valid approvers for approval requirements
- Useful for "on-call" or "last resort" approver groups

**Important Distinction:**

- `hiddenFromUI`: Group exists as a fallback approver but is hidden from UI/emails
- `notificationExclusions`: Group receives no emails but is still shown in UI
- `disableNotifications: true`: All approvers receive no emails and group is still shown in UI

**Use Cases:**

- Hide FLM group (only contact in emergencies)
- Hide on-call escalation groups from routine notifications
- Hide duty manager group from daily UI displays
- Keep emergency approvers as fallback without notifying them
- Hide automated approvers that still function as backup

#### Example: FLM as hidden fallback

```yaml
spec:
  escalatedGroup: "infrastructure-admin"
  allowed:
    clusters: ["prod-cluster"]
    groups: ["infrastructure-team"]
  approvers:
    groups:
      - "security-team"        # Primary approvers (visible, gets emails)
      - "flm-on-duty"          # Fallback escalation (hidden, no emails)
    hiddenFromUI:
      - "flm-on-duty"          # Only FLM is hidden
```

In this example:

- Users see "security-team" as approvers in the UI
- Security team members receive approval emails
- If security-team is unavailable, FLM-on-duty can still approve
- FLM doesn't receive emails and doesn't see this in the UI until activated

#### Example: Hide both direct user and group

```yaml
approvers:
  users:
    - "manager@example.com"
    - "emergency-contact@example.com"
  groups:
    - "duty-team"
    - "backup-team"
  hiddenFromUI:
    - "emergency-contact@example.com"  # Hide individual user
    - "backup-team"                    # Hide entire group
```

### blockSelfApproval

Prevent users from approving their own escalation requests. When set to `true`, a user cannot approve a session they themselves requested.

```yaml
blockSelfApproval: false   # Allow self-approval (default, uses cluster-level setting)
blockSelfApproval: true    # Prevent self-approval for this escalation
```

If not specified, the cluster-level `blockSelfApproval` setting from the
unique `ClusterConfig` with the requested cluster name is used. The
`ClusterConfig` can live in a different namespace than the escalation. Set
`blockSelfApproval` on the escalation only when that escalation needs to
override the cluster-level default. The same unique `ClusterConfig` lookup
also supplies cluster-level `allowedApproverDomains` unless the escalation
sets its own domain allowlist. Approval checks fail closed when the cluster
name resolves to multiple `ClusterConfig` resources.

DebugSessions do not use this escalation setting. They resolve
`blockSelfApproval` from their binding and template and default to blocked; see
[DebugSession self-approval](debug-session.md#self-approval-blockselfapproval).

### Session Limits

Control the maximum number of concurrent active sessions via this escalation. These limits help prevent resource exhaustion and enforce organizational policies for different escalation tiers (e.g., platform vs. tenant).

#### maxActiveSessionsPerUser

Limits concurrent active (Pending or Approved) sessions per user. When set on an escalation, this overrides the IDP per-user limit:

```yaml
sessionLimitsOverride:
  maxActiveSessionsPerUser: 1   # Each user can have at most 1 active session

# Or for higher limits:
sessionLimitsOverride:
  maxActiveSessionsPerUser: 3   # Allow up to 3 concurrent sessions per user
```

When a user reaches this limit, they cannot create new sessions until existing ones expire, are rejected, or are withdrawn.

> **Important:** Per-user limits set here replace the IDP per-user limits (they don't stack). However, per-user session counts are **global across all escalations**, not per-escalation. For example, if a user has 2 approved sessions via escalation A, and their limit (from IDP or this escalation's override) is 3, they can only create 1 more session via any escalation. This prevents users from bypassing limits by using multiple escalations.

#### maxActiveSessionsTotal

Limits the total number of concurrent active sessions across all users via this escalation:

```yaml
sessionLimitsOverride:
  maxActiveSessionsTotal: 10    # Maximum 10 active sessions total for this escalation

# Or for higher limits:
sessionLimitsOverride:
  maxActiveSessionsTotal: 100   # Allow up to 100 concurrent sessions
```

This is useful for limiting resource consumption by heavily-used escalations.

> **Note:** Unlike per-user limits (which are global), total session limits are **counted per-escalation using owner references**. Sessions are linked to the specific escalation that created them. If two escalations grant the same `escalatedGroup`, they each maintain independent total counts. This allows fine-grained control over resource consumption for each escalation tier.

#### Use Cases

**Platform vs. Tenant Differentiation:**

Platform teams often need more flexible access than tenant teams. Configure different limits per tier:

```yaml
# Platform team escalation - higher limits
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: platform-cluster-admin
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["*"]
    groups: ["platform-team"]
  sessionLimitsOverride:
    maxActiveSessionsPerUser: 5    # Platform team can have 5 concurrent sessions
    maxActiveSessionsTotal: 50     # Allow up to 50 total platform sessions
---
# Tenant escalation - stricter limits
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: tenant-namespace-admin
spec:
  escalatedGroup: "namespace-admin"
  allowed:
    clusters: ["prod-*"]
    groups: ["tenant-developers"]
  sessionLimitsOverride:
    maxActiveSessionsPerUser: 1    # Tenants get 1 session at a time
    maxActiveSessionsTotal: 10     # Limit total tenant sessions
```

**Single-Session Policy:**

For sensitive escalations where only one session should be active at a time:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: emergency-cluster-admin
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["prod-critical"]
    groups: ["emergency-responders"]
  sessionLimitsOverride:
    maxActiveSessionsPerUser: 1
    maxActiveSessionsTotal: 1      # Only ONE emergency session at a time globally
```

#### Error Messages

When limits are exceeded, the API returns an HTTP 422 Unprocessable Entity with a clear error message:

- Per-user limit: `"session limit reached: maximum N active sessions per user allowed (SOURCE)"`
- Total limit: `"session limit reached: maximum N total active sessions allowed (SOURCE)"`

Where `SOURCE` indicates where the limit was configured: `"escalation override"`, `"IDP default"`, or `"IDP group override (group-name)"`.

#### Notes

- Only active sessions count against limits (Pending or Approved states)
- Expired, Rejected, Withdrawn, and Timeout sessions do NOT count against limits
- Limits are checked at session creation time, not during approval
- If both limits are set, both must pass for session creation to succeed

### Multi-IDP Fields (Identity Provider Restriction)

When multiple identity providers are configured, you can restrict which IDPs can use an escalation:

```yaml
# Restrict which IDPs can REQUEST this escalation
allowedIdentityProvidersForRequests:
- "corp-oidc"
- "keycloak-idp"

# Restrict which IDPs can APPROVE this escalation
allowedIdentityProvidersForApprovers:
- "corp-oidc"
- "keycloak-idp"
```

**Requirements:**

- Both fields must be set together (mutual requirement)
- Cannot be mixed with legacy `allowedIdentityProviders` field
- All referenced IdentityProviders must exist

> **Runtime validation:** The Escalation controller watches referenced IdentityProvider create/delete events and update events that change `metadata.generation` or `metadata.deletionTimestamp`; status-only updates are ignored. It refreshes the `IDPRefsValid` condition when a provider is created, disabled, enabled, or removed.

**Behavior:**

- If `allowedIdentityProvidersForRequests` is empty, all IDPs can request (default)
- If `allowedIdentityProvidersForApprovers` is empty, all IDPs can approve (default)
- Users can only request via their authenticated IDP
- Approvers can only approve if their IDP is in the allowed list
- While approver group membership status is not populated yet, approval falls
  back to target-cluster group lookup for the missing groups. If that lookup
  cannot expose identity-provider groups and returns no groups or only
  Kubernetes `system:*` groups, the authenticated request-token groups are used.
  Once `status.approverGroupMembers` contains an approver group entry, that
  resolved member list is authoritative for that group.
- Approval endpoints deny requests when an approver allowlist is configured but
  the authenticated caller's IDP is missing or not listed.
- Session admission applies requester IDP restrictions to matching escalations
  found through exact or glob matches in both `allowed.clusters` and
  `clusterConfigRefs`.

#### Example: Restrict to Corporate OIDC only

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: corp-prod-access
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["prod-cluster"]
    groups: ["platform-team"]
  approvers:
    groups: ["security-team"]
  # Only corporate OIDC users can request and approve
  allowedIdentityProvidersForRequests:
  - "corp-oidc"
  allowedIdentityProvidersForApprovers:
  - "corp-oidc"
```

#### Example: Multiple IDPs

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: multi-idp-access
spec:
  escalatedGroup: "developer"
  allowed:
    clusters: ["dev-cluster"]
    groups: ["developers"]
  approvers:
    groups: ["tech-leads"]
  # Both corporate OIDC and Keycloak users can access
  allowedIdentityProvidersForRequests:
  - "corp-oidc"
  - "keycloak-idp"
  allowedIdentityProvidersForApprovers:
  - "corp-oidc"
  - "keycloak-idp"
```

**Status Fields** (Read-Only):

The system automatically updates these status fields:

```yaml
status:
  # Observed generation (standard Kubernetes pattern)
  observedGeneration: 2
  
  # Per-IDP group membership cache (for performance and debugging)
  idpGroupMemberships:
    corp-oidc:
      approvers: ["alice@example.com", "bob@example.com"]
    keycloak-idp:
      approvers: ["alice@example.com", "charlie@example.com"]
  
  # Deduplicated members across all IDPs (used for notifications)
  approverGroupMembers:
    approvers: ["alice@example.com", "bob@example.com", "charlie@example.com"]
  
  # Conditions tracking validation, configuration, and health
  conditions:
  - type: Ready
    status: "True"
    reason: "ConfigurationValid"
    message: "BreakglassEscalation is valid and operational"
    observedGeneration: 2
    lastTransitionTime: "2024-01-15T10:30:00Z"
```

### Understanding Status

The `status` section includes **cached group memberships** for performance and a **Conditions array** for status tracking:

- **idpGroupMemberships**: Per-IDP resolved group members (cached for performance)
- **approverGroupMembers**: Deduplicated approvers across all IDPs (used for notifications)
- **Conditions**: Kubernetes-standard conditions tracking validation, references, and health

**Freshness of cached memberships.** Both maps are rewritten on every group
sync (`--escalation-status-update-interval`, default 10m); there is no separate
TTL. A per-IDP membership authorizes approval only while the group has an
`approverGroupMembers` entry that also contains the member, so a snapshot that
is no longer part of the current resolution cannot approve. When IDP discovery
fails, the updater keeps the last synced, provider-scoped status and sets
`ApprovalGroupMembersResolved=False` (`GroupSyncFailed`); it does not switch to
the legacy resolver, whose results carry no provider provenance. When discovery
finds no enabled IDP, the updater falls back to the legacy single resolver and
removes all per-IDP memberships, because legacy mode does not refresh them. The
`approverGroupMembers` entries built from them are reset too: only groups the
legacy resolver resolves regain members, and a failed lookup leaves the group
empty (deny). A transient lookup failure keeps the last resolved members until
the next successful sync and sets `ApprovalGroupMembersResolved=False`; remove an
approver from a group by fixing the identity provider, and the next successful
sync drops them.

### Conditions

All status information is tracked via **Kubernetes conditions**. Use `kubectl describe` to view them:

```bash
kubectl describe breakglassescalation <name>
# Shows Conditions section with Type, Status, Reason, Message, and timestamps
```

#### Ready Condition

Indicates the BreakglassEscalation is fully valid and operational.

```yaml
conditions:
- type: Ready
  status: "True"
  reason: "ConfigurationValid"
  message: "All references and configurations validated successfully"
```

When `False`:

```yaml
- type: Ready
  status: "False"
  reason: "ClusterReferenceInvalid"
  message: "Referenced cluster 'missing-cluster' does not exist"
```

#### ApprovalGroupMembersResolved Condition

Tracks whether approver group members were resolved by the escalation status updater.
This condition is separate from `Ready`: transient group-sync failures are surfaced
for operators without changing validation/reference readiness.

```yaml
conditions:
- type: ApprovalGroupMembersResolved
  status: "True"
  reason: "GroupMembersResolved"
  message: "Resolved approver group members for 2 group(s) from 2 identity provider(s)."
```

When group synchronization fails for at least one configured approver group or IDP,
the condition becomes `False` with `GroupSyncPartialFailure` or `GroupSyncFailed`.
Check related `BreakglassEscalation` and `IdentityProvider` events for the specific
failing group or provider. Escalations with no approver groups report
`NoApproverGroupsConfigured` because no group member lookup is required.

An existing identity-provider group with no resolvable members is reported
separately with `status: "True"` and reason `GroupMembersEmpty`. This is a
successful lookup, but no approver can approve from that group, so pending
sessions can reach `ApprovalTimeout`. A group that is not present in the
identity provider is a sync failure: when it is the only sync failure, the
condition is `False` with reason `GroupNotFound`; mixed failures retain
`GroupSyncPartialFailure` or `GroupSyncFailed` and name the missing group in
the condition message. In all cases, stale cached members are removed and a
warning event identifies the missing group.

#### Ambiguous approver groups

Approver groups resolve by exact, case-sensitive name. Nested subgroups count
as matches: with `full.path=false` (see
[Keycloak configuration](keycloak-configuration.md)) a member of `/x/admins`
also gets the `admins` token claim. When more than one identity-provider group
matches a configured name (two exact matches, a top-level group and a
same-named subgroup such as `admins` and `/x/admins`, or two case variants
with the transitional
[`approverGroupCaseInsensitiveFallback`](configuration-reference.md#approvergroupcaseinsensitivefallback-optional-transitional)
enabled), the lookup fails closed:

- the controller emits a `Warning` event with reason `ApproverGroupAmbiguous`
  on the escalation (and on the IdentityProvider in multi-IDP mode) and the
  `ApprovalGroupMembersResolved` condition is `False` with the group listed as
  ambiguous;
- cached members of that group are removed and, when every queried identity
  provider reports the group as ambiguous, it is stored as an empty list in
  `status.approverGroupMembers`. Approval through the group is denied, also
  for approvers whose token `groups` claim contains the group name: that claim
  cannot tell the groups apart, so falling back to it would let anyone who can
  create a same-named subgroup grant approver rights;
- in multi-IDP mode, when another provider resolved the group (with members or
  as empty) or reported it missing, that result stays authoritative: the entry
  keeps that provider's members (or `[]`), and approvers from the ambiguous
  provider are denied until the ambiguity is fixed;
- pending and new sessions send no approval notifications to that group,
  because no members can be resolved for it.

A group that exists only as a nested subgroup (for example `/x/admins` with no
top-level `admins`) does not resolve: it is reported as not found, like a
missing group. A not-found group is stored as an empty list, which blocks
token-group approval and notifications for that group.

#### Approval before the first group sync

Until the status updater has synced an approver group (after an escalation is
created, or after a group is added, until the next sync), the group has no
`status.approverGroupMembers` entry and the `ApprovalGroupMembersResolved`
condition is missing or does not cover it. During that window approval falls
back to the approver's cluster or token groups. With `full.path=false`, members
of a same-named nested group such as `/x/admins` carry the same `admins` claim,
so they can approve during the window even though the first sync will deny
them as ambiguous.

Set `--require-synced-approver-groups` (`BREAKGLASS_REQUIRE_SYNCED_APPROVER_GROUPS=true`)
to close the window: approval through a group without a synced entry is denied
with HTTP `403` (`FORBIDDEN`) and a message that the approver group members
have not been synced yet; the controller logs the warning
`Approval by an unsynced approver group denied (--require-synced-approver-groups)` with the escalation and group. The cost is a possible lockout until
the first sync succeeds (bounded by `--escalation-status-update-interval` while
the identity provider is reachable), and group-based approval never works for
providers without group sync. Direct user approvers are not affected. The flag
is off by default.

#### Condition Reasons

| Reason | Status | Description |
|--------|--------|-------------|
| `ConfigurationValid` | True | All specifications are valid |
| `ClusterReferenceInvalid` | False | Referenced cluster doesn't exist |
| `IdentityProviderReferenceInvalid` | False | Referenced IDP doesn't exist or is disabled |
| `DenyPolicyReferenceInvalid` | False | Referenced deny policy doesn't exist |
| `MailProviderValidationFailed` | False | Referenced MailProvider is missing or disabled |
| `GroupMembersResolved` | True | Approver group members were resolved |
| `GroupMembersEmpty` | True | The configured group exists but has no resolvable members; sessions relying on it may time out |
| `NoApproverGroupsConfigured` | True | No approver groups require member resolution |
| `GroupNotFound` | False | A configured approver group does not exist in an identity provider |
| `GroupSyncPartialFailure` | False | Some approver groups or IDPs failed during group sync |
| `GroupSyncFailed` | False | All approver group resolution failed |
| `ValidationInProgress` | Unknown | Configuration being validated |

### Viewing Status

Check escalation status and conditions:

```bash
# Quick status check
kubectl get breakglassescalation
# Output columns: NAME | CLUSTERS | GROUPS | READY | AGE

# Detailed conditions
kubectl describe breakglassescalation <name>

# View specific condition
kubectl get breakglassescalation <name> -o jsonpath='{.status.conditions[?(@.type=="Ready")]}'

# Monitor changes
kubectl get breakglassescalation -w
```

### clusterConfigRefs

Alternative to `allowed.clusters` - list specific `ClusterConfig` resource names or glob patterns:

```yaml
# Specific clusters
clusterConfigRefs: ["prod-cluster-config", "staging-cluster-config"]

# Glob patterns
clusterConfigRefs: ["prod-*"]    # All clusters starting with "prod-"
clusterConfigRefs: ["*"]         # ALL clusters (global escalation)
```

**Glob patterns**: Supports `*` (any characters), `?` (single character), and `[abc]` (character class). See [Glob Pattern Matching](#glob-pattern-matching) for details.

> **Runtime validation:** The admission webhook intentionally accepts escalations even if the referenced `ClusterConfig` objects are missing. The Escalation controller re-validates exact and glob references, watches matching `ClusterConfig` create/delete events and update events that change `metadata.generation` or `metadata.deletionTimestamp`, and updates the `ClusterRefsValid` condition (and emits warning events) whenever a reference cannot be resolved. Status-only updates do not refresh the condition.

The Escalation API defaults `activeOnly=true`. With a concrete or glob `cluster`
filter, escalations are hidden when every matching registered `ClusterConfig`
has `Ready=False` or an ambiguous duplicate name. Unfiltered multi-cluster and
global escalations can still be returned when they match at least one ready
registered cluster. Session creation for a specific unready or ambiguous cluster
is rejected until the `ClusterConfig` returns to `Ready=True` with a unique name.

### denyPolicyRefs

Default deny policies attached to any session created via this escalation:

```yaml
denyPolicyRefs: ["deny-production-secrets", "deny-destructive-actions"]
```

> **Runtime validation:** Missing or misconfigured `DenyPolicy` references do not block creation. Instead, the Escalation controller watches referenced DenyPolicy create/delete events and update events that change `metadata.generation` or `metadata.deletionTimestamp`, then surfaces problems through the `DenyPolicyRefsValid` condition and warning events so operators can react without being prevented from applying manifests. Status-only updates are ignored.

### podSecurityOverrides

Override pod security evaluation rules for sessions created via this escalation. This allows trusted escalation paths (e.g., SRE emergency access) to bypass or relax pod security restrictions defined in `DenyPolicy.podSecurityRules`.

```yaml
podSecurityOverrides:
  enabled: true                       # Enable overrides for this escalation
  maxAllowedScore: 80                 # Override threshold - allow higher scores
  exemptFactors:                      # Bypass specific block factors
    - privilegedContainer
    - hostNetwork
  namespaceScope:                     # Restrict overrides to specific namespaces
    - kube-system
    - monitoring
  requireApproval: true               # Require additional approval
  approvers:                          # Who can approve high-risk access
    users: ["security-lead@example.com"]
    groups: ["security-team"]
```

#### Override Fields

| Field | Description | Default |
|-------|-------------|---------|
| `enabled` | Whether overrides are active | `false` |
| `maxAllowedScore` | Override the risk score threshold (0-1000) | Policy default |
| `exemptFactors` | Skip specific block factors during evaluation | `[]` |
| `namespaceScope` | Limit overrides to specific namespaces (patterns or label selectors) | All namespaces |
| `requireApproval` | Require explicit approval before overrides apply | `false` |
| `approvers` | Who can approve (users/groups, only used when `requireApproval: true`) | - |

#### exemptFactors Valid Values

The `exemptFactors` field accepts these risk factor names:

| Factor | Description | Risk Score |
|--------|-------------|------------|
| `hostNetwork` | Pod uses host network namespace | High |
| `hostPID` | Pod shares host PID namespace | High |
| `hostIPC` | Pod shares host IPC namespace | High |
| `privilegedContainer` | Container runs in privileged mode | Critical |
| `hostPathWritable` | Mounts writable host path volume | High |
| `hostPathReadOnly` | Mounts read-only host path volume | Medium |
| `runAsRoot` | Container runs as root user (UID 0) | Medium |

**Example: Exempt multiple factors for SRE access**

```yaml
podSecurityOverrides:
  enabled: true
  exemptFactors:
    - privilegedContainer    # Allow exec to privileged containers
    - hostNetwork            # Allow exec to host-network pods
    - hostPID                # Allow exec to pods with host PID access
```

#### namespaceScope Configuration

The `namespaceScope` field uses `NamespaceFilter` which supports both glob patterns and label-based selection:

**Option 1: Simple Pattern List (glob-style)**

```yaml
podSecurityOverrides:
  enabled: true
  namespaceScope:
    patterns:
      - "kube-*"             # All kube-system, kube-public, etc.
      - "monitoring"         # Exact match
      - "prod-*-services"    # Pattern matching
```

**Option 2: Label-Based Selection**

```yaml
podSecurityOverrides:
  enabled: true
  namespaceScope:
    selectorTerms:
      - matchLabels:
          environment: production
          team: sre
      - matchExpressions:
          - key: tier
            operator: In
            values: ["critical", "high"]
```

**Option 3: Combined (OR semantics between patterns and selectors)**

```yaml
podSecurityOverrides:
  enabled: true
  namespaceScope:
    patterns:
      - "kube-system"        # Always include kube-system
    selectorTerms:
      - matchLabels:
          override-allowed: "true"
```

**Label Selector Operators:**

| Operator | Description | Example |
|----------|-------------|---------|
| `In` | Value must be in the set | `key: tier, operator: In, values: [critical, high]` |
| `NotIn` | Value must NOT be in the set | `key: team, operator: NotIn, values: [external]` |
| `Exists` | Label key must exist (any value) | `key: override-allowed, operator: Exists` |
| `DoesNotExist` | Label key must NOT exist | `key: protected, operator: DoesNotExist` |

#### requireApproval and approvers

When `requireApproval: true`, the session must receive additional approval specifically for pod security overrides before the overrides take effect:

```yaml
podSecurityOverrides:
  enabled: true
  maxAllowedScore: 150
  exemptFactors:
    - privilegedContainer
  requireApproval: true              # Needs additional approval for overrides
  approvers:
    users:
      - "security-lead@example.com"
    groups:
      - "security-team"
      - "sre-leads"
```

**Approval Flow:**
1. User requests escalation → Standard escalation approval
2. User attempts to exec into high-risk pod → Override approval required
3. Security team member approves override usage
4. User can now exec into the pod

#### Use Cases

**1. SRE Emergency Access to Privileged Pods**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: sre-privileged-access
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["prod-cluster"]
    groups: ["site-reliability-engineers"]
  approvers:
    groups: ["security-team"]
  podSecurityOverrides:
    enabled: true
    maxAllowedScore: 100              # Allow high-risk pods
    exemptFactors:
      - privilegedContainer           # SREs can exec into privileged pods
      - hostNetwork                   # SREs can access host-network pods
```

**2. Namespace-Scoped Overrides**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: monitoring-admin
spec:
  escalatedGroup: "namespace-admin"
  allowed:
    clusters: ["prod-cluster"]
    groups: ["monitoring-team"]
  podSecurityOverrides:
    enabled: true
    maxAllowedScore: 60
    namespaceScope:                   # Only applies to monitoring namespace
      - monitoring
      - prometheus
```

**3. Require Extra Approval for High-Risk Access**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: emergency-privileged-access
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    groups: ["platform-team"]
  approvers:
    groups: ["tech-leads"]
  podSecurityOverrides:
    enabled: true
    maxAllowedScore: 100
    exemptFactors:
      - privilegedContainer
    requireApproval: true             # Needs explicit security approval
    approvers:
      groups: ["security-team"]       # Security team must approve
```

#### Interaction with DenyPolicy

Pod security overrides modify how `DenyPolicy.podSecurityRules` are evaluated:

1. **Score Thresholds**: If `maxAllowedScore` is set and the pod's risk score is at or below it, access is allowed even if the policy would deny it.

2. **Block Factors**: If a factor is listed in `exemptFactors`, it won't trigger an immediate denial even if it's in the policy's `blockFactors` list.

3. **Namespace Scope**: If `namespaceScope` is set, overrides only apply to pods in those namespaces. Pods in other namespaces follow normal policy evaluation.

4. **Order of Evaluation**:
   - Check if subresource is evaluated
   - Check pod availability (fail mode)
   - Check policy exemptions (labels, namespaces)
   - **Check escalation overrides** (if applicable)
   - Check block factors (with exempt factors removed)
   - Calculate and evaluate risk score

## Complete Examples

### Production Emergency Access

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: prod-emergency-access
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["prod-cluster-1", "prod-cluster-2"]
    groups: ["site-reliability-engineers", "platform-team"]
  approvers:
    users: ["security-lead@example.com", "platform-lead@example.com"]
    groups: ["security-team"]
  maxValidFor: "1h"
```

### Development Self-Service

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: dev-self-service
spec:
  escalatedGroup: "namespace-admin"
  allowed:
    clusters: ["dev-cluster", "staging-cluster"]
    groups: ["developers"]
  approvers:
    groups: ["tech-leads"]
  maxValidFor: "4h"
```

### Staging with Approval

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: staging-escalation
spec:
  escalatedGroup: "admin-readonly"
  allowed:
    clusters: ["staging-cluster"]
    groups: ["support-team"]
  approvers:
    users: ["manager@example.com"]
  maxValidFor: "2h"
  idleTimeout: "1h"
```

### External Contractor Access

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: contractor-limited-access
spec:
  escalatedGroup: "view-only"
  allowed:
    clusters: ["staging-cluster"]
    groups: ["external-contractors"]
  approvers:
    users: ["contract-manager@example.com"]
    groups: ["security-team"]
  maxValidFor: "30m"
```

## Escalation Matching

### User Eligibility

A user can request an escalation if:

1. **Group Membership**: User belongs to one of the groups in `allowed.groups`
2. **Cluster Access**: Target cluster is in `allowed.clusters`

### Cluster Matching

The controller matches requested clusters against `spec.allowed.clusters` and `spec.clusterConfigRefs`:

- Use `allowed.clusters` with exact cluster names that clients will request
- Use `clusterConfigRefs` to reference `ClusterConfig` resource names
- Ensure the value used in webhook URLs matches these identifiers exactly

#### Glob Pattern Matching

Both `allowed.clusters` and `clusterConfigRefs` support **glob patterns** for flexible cluster matching. Admission validates patterns with Go's `path.Match` syntax; existing runtime matching for stored `BreakglassEscalation` objects uses Go's `filepath.Match` semantics for cluster names.

| Pattern | Matches |
|---------|---------|
| `*` | Any single cluster (global wildcard) |
| `prod-*` | Clusters starting with `prod-` (e.g., `prod-eu`, `prod-us`) |
| `*-staging` | Clusters ending with `-staging` |
| `cluster-?` | Clusters like `cluster-1`, `cluster-2` (single character) |
| `[abc]-cluster` | `a-cluster`, `b-cluster`, or `c-cluster` |

Malformed glob patterns, for example an unclosed character class like `prod-[`,
are rejected by `BreakglassEscalation` admission. Existing malformed patterns are
ignored during session matching rather than failing unrelated session admission.

**Example: Regional cluster access**

```yaml
spec:
  escalatedGroup: "regional-admin"
  clusterConfigRefs: ["eu-*"]  # Matches eu-west, eu-central, eu-north, etc.
  allowed:
    clusters: ["eu-*"]
    groups: ["eu-ops-team"]
```

**Example: Environment-specific access**

```yaml
spec:
  escalatedGroup: "staging-admin"
  clusterConfigRefs: ["*-staging", "*-dev"]  # All staging and dev clusters
  allowed:
    clusters: ["*-staging", "*-dev"]
    groups: ["developers"]
```

**Example: Using only allowed.clusters (without clusterConfigRefs)**

You can use glob patterns in `allowed.clusters` alone - `clusterConfigRefs` is optional:

```yaml
spec:
  escalatedGroup: "dev-admin"
  allowed:
    clusters: ["dev-*"]   # Glob pattern - matches dev-eu, dev-us, etc.
    groups: ["dev-team"]
  approvers:
    groups: ["dev-leads"]
```

#### Global Escalations

To create an escalation that applies to **all clusters**, use the `*` wildcard pattern:

```yaml
spec:
  escalatedGroup: "breakglass-read-only"
  clusterConfigRefs: ["*"]  # Matches ALL clusters
  allowed:
    clusters: ["*"]         # Required: also use "*" here
    groups: ["all-developers"]
  approvers:
    groups: ["security-team"]
```

This is useful for organization-wide read-only access or emergency response escalations that should work across all managed clusters.

> **Important:** Empty arrays (`[]`) do **not** match any clusters. You must explicitly use `*` for global escalations.

### Approval Requirements

An escalation request can be approved by:

1. **Direct Approvers**: Users listed in `approvers.users`
2. **Group Approvers**: Users who belong to groups in `approvers.groups`

## Session Creation Flow

1. **User Request**: User requests elevated access for a specific cluster and group
2. **Policy Matching**: System finds matching `BreakglassEscalation` policies
3. **Eligibility Check**: Verify user is allowed to request this escalation
4. **Session Creation**: Create `BreakglassSession` in pending state
5. **Approval Process**: Route to approvers or auto-approve based on policy
6. **Session Activation**: Activate once approved, or reject if denied
7. **Webhook Authorization**: Token grants temporary group membership during webhook evaluation

## Troubleshooting

### Checking Escalation Status

Always check conditions first to diagnose issues:

```bash
# Get all escalations with status
kubectl get breakglassescalation -o wide

# Detailed view with conditions
kubectl describe breakglassescalation <name>

# View specific condition
kubectl get breakglassescalation <name> -o jsonpath='{.status.conditions}'

# Export full status
kubectl get breakglassescalation <name> -o yaml | grep -A 20 status:
```

### Common Issues

#### Ready Condition: False (ClusterReferenceInvalid)

**Cause:** Referenced cluster in `allowed.clusters` or `clusterConfigRefs` doesn't exist.

**Diagnosis:**

```bash
# List available clusters
kubectl get clusterconfig

# Check which cluster is referenced in escalation
kubectl get breakglassescalation <name> -o jsonpath='{.spec.allowed.clusters}'
```

**Solution:**

- Verify cluster names in `allowed.clusters` match existing `ClusterConfig` names
- Use exact names as shown in `kubectl get clusterconfig`
- If using `clusterConfigRefs`, ensure those `ClusterConfig` resources exist

#### Ready Condition: False (IdentityProviderReferenceInvalid)

**Cause:** Referenced identity provider doesn't exist or is disabled.

**Diagnosis:**

```bash
# List available IDPs
kubectl get identityprovider

# Check referenced IDP
kubectl get identityprovider <name> -o yaml | grep -E '(name:|disabled:)'
```

**Solution:**

- Verify IDP names in `allowedIdentityProvidersForRequests/Approvers` exist
- Check if referenced IDP is disabled (`spec.disabled: true`)
- Enable the IDP or update the escalation references

#### ApprovalGroupMembersResolved Condition: False (GroupSyncFailed)

**Cause:** Failed to synchronize approver groups from identity provider.

**Diagnosis:**

```bash
# Check sync error details
kubectl describe breakglassescalation <name> | grep -A 3 "GroupSyncFailed"

# Check the dedicated group-sync condition
kubectl get breakglassescalation <name> -o jsonpath='{.status.conditions[?(@.type=="ApprovalGroupMembersResolved")]}'

# Check related IdentityProvider status
kubectl describe identityprovider <idp-name>
```

**Solution:**

- Verify identity provider is healthy (check `Ready` condition)
- Ensure approver groups exist in configured IDP
- Check IDP connectivity and credentials
- Review events for more details: `kubectl get events --field-selector involvedObject.name=<escalation-name>`

#### Ready Condition: False (DenyPolicyReferenceInvalid)

**Cause:** Referenced deny policy doesn't exist.

**Diagnosis:**

```bash
# List available deny policies
kubectl get denypolicy

# Check referenced policies
kubectl get breakglassescalation <name> -o jsonpath='{.spec.denyPolicyRefs}'
```

**Solution:**

- Verify all deny policy names in `denyPolicyRefs` exist
- Create missing deny policies or remove invalid references

### Approver Group Issues

#### Users can't see escalation as an option

**Check user group membership:**

```bash
# User must belong to one of the groups in allowed.groups
# Verify in your identity provider that user belongs to one of the allowed.groups
kubectl get breakglassescalation <name> -o jsonpath='{.spec.allowed.groups}'
```

**Check cluster configuration:**

```bash
# Verify the cluster they're requesting is in allowed.clusters
kubectl get breakglassescalation <name> -o jsonpath='{.spec.allowed.clusters}'
```

#### Approvals not working

**Check approver configuration:**

```bash
# Verify approvers exist
kubectl get breakglassescalation <name> -o yaml | grep -A 10 'approvers:'
```

**Verify approver group membership:**

```bash
# If using group-based approvals, ensure approvers belong to those groups
# in the configured identity provider
```

### Session Creation Issues

#### Sessions not created from escalations

**Check if escalation is Ready:**

```bash
kubectl get breakglassescalation <name> -o jsonpath='{.status.conditions[?(@.type=="Ready")]}'
# Should show status: True
```

**Check webhook authorization:**

```bash
# Ensure webhook is properly configured and accessible
# Review breakglass controller logs for details
```

### Group Membership Sync

#### Approver groups not resolved

**Check sync status in status section:**

```bash
kubectl get breakglassescalation <name> -o jsonpath='{.status.approverGroupMembers}'
# Should show resolved email addresses
```

**If empty or missing:**

- Verify identity provider is healthy
- Check IDP group names exist
- Review IDP reconciler logs for sync errors

### Debugging Commands

```bash
# Show all escalations with sync status
kubectl get breakglassescalation -o wide

# Watch for status changes
kubectl get breakglassescalation -w

# Export for analysis
kubectl get breakglassescalation <name> -o json | jq '.status'

# Get only conditions
kubectl get breakglassescalation <name> -o jsonpath='{.status.conditions}' | jq '.'

# Monitor events
kubectl get events --field-selector involvedObject.kind=BreakglassEscalation

# Check controller logs (if accessible)
kubectl logs -n breakglass-system deployment/breakglass-manager -f | grep escalation
```

## Best Practices

### Security Design

- **Principle of Least Privilege**: Grant minimum necessary permissions
- **Time Bounds**: Set reasonable `maxValidFor` limits (typically 1-4 hours)
- **Approval Requirements**: Require approval for sensitive escalations
- **Separate Policies**: Use distinct escalations for different access levels

### Operational Excellence

- **Clear Naming**: Use descriptive names indicating purpose and scope
- **Group Alignment**: Align escalation groups with organizational structure
- **Regular Review**: Periodically audit and update escalation policies

## Related Resources

- [BreakglassSession](./breakglass-session.md) - Session management
- [ClusterConfig](./cluster-config.md) - Cluster configuration
- [DenyPolicy](./deny-policy.md) - Access restrictions
- [Webhook Setup](./webhook-setup.md) - Authorization webhook configuration
