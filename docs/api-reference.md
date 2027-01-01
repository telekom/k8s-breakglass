# REST API Reference

The breakglass controller exposes a REST API for managing sessions. This API is used by the frontend and can be integrated with external systems.

**Implementation:** [`api package`](../pkg/api/)

## Base URL and Authentication

### Base URL

```text
https://breakglass.example.com/api
```

### Authentication

The API uses OIDC/JWT bearer token authentication:

```bash
Authorization: Bearer <jwt-token>
```

Obtain tokens through the configured OIDC provider (e.g., Keycloak).

### Error Response Codes

The API uses standard HTTP status codes with the following conventions:

| Status Code | Meaning | When Returned |
|-------------|---------|---------------|
| `401 Unauthorized` | Authentication failure | No token, invalid token format, token from wrong IDP, invalid signature, expired token |
| `403 Forbidden` | Authorization failure | Authenticated but not authorized for the requested action |
| `400 Bad Request` | Malformed request | Authenticated user sends invalid request body or parameters |
| `404 Not Found` | Resource not found | Authenticated user requests a resource that doesn't exist |
| `429 Too Many Requests` | Rate limit exceeded | Request throttled due to rate limiting |
| `500 Internal Server Error` | Server error | Unexpected server-side error |

With [step-up authentication](configuration-reference.md#stepup-optional) enabled
(off by default), the configured critical actions can also return:

| Status Code | Header | When Returned | What to Do |
|-------------|--------|---------------|------------|
| `401 Unauthorized` | `WWW-Authenticate: Bearer error="insufficient_user_authentication", ...` with `max_age` and/or `acr_values` | The token is valid, but the authentication is too old or its `acr` is not accepted | Log in again with these values, then retry with the new token |
| `428 Precondition Required` | `X-Breakglass-Step-Up-Challenge: <challenge>` | The request has no valid step-up challenge | Repeat the identical request (path, query and body) with this header within two minutes; each challenge works once |
| `429 Too Many Requests` | `Retry-After: <seconds>` | The user has 100 pending challenges | Wait, then retry |
| `503 Service Unavailable` | none | The replica holds 10,000 pending challenges in total | Retry later |

**Key Principle:** All authentication/token issues return `401 Unauthorized`. Once authenticated, the API returns appropriate error codes (`403`, `400`, `404`, etc.) based on the specific issue.

**Error Response Format:**

Every REST error response, including middleware rejections (rate limits, a
blocked browser `Origin` on non-preflight requests, unknown `/api/` routes) and artifact
endpoints, uses one JSON body. A rejected CORS preflight (`OPTIONS`) gets an
empty `403` from the CORS middleware, and the OIDC proxy relays the identity
provider's status and body unchanged.

```json
{
  "error": "Human-readable error message",
  "code": "ERROR_CODE",
  "cid": "6f1c2a4e-1d1b-4c69-9a7a-0c4b8c3f9e21"
}
```

- `error`: human-readable message. Its text is unchanged from earlier releases.
- `code`: machine-readable code, for example `UNAUTHORIZED`, `FORBIDDEN`,
  `BAD_REQUEST`, `NOT_FOUND`, `CONFLICT`, `GONE`, `PAYLOAD_TOO_LARGE`,
  `UNPROCESSABLE_ENTITY`, `TOO_MANY_REQUESTS`, `BAD_GATEWAY`,
  `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR`. Some endpoints use a more specific
  code, for example `AMBIGUOUS_ESCALATION`.
- `cid`: the request correlation ID, the same value as the `X-Request-ID`
  response header.
- `details` (optional): extra context, for example the `; `-separated list of
  validation messages.

Some errors add fields next to these, for example `session`, `candidates`,
`valid` or `authenticated`. Clients must ignore fields they do not know.

## Identity Provider Configuration

### Overview

The identity provider is configured via the `IdentityProvider` Kubernetes resource (cluster-scoped). This resource is **MANDATORY** and defines:

- OIDC authentication configuration
- Optional group synchronization (Keycloak)
- Cross-namespace secret references

For complete information, see the [IdentityProvider documentation](identity-provider.md).

### Configuration Example

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  primary: true
  oidc:
    authority: "https://keycloak.example.com/realms/master"
    clientID: "breakglass-ui"
  groupSyncProvider: Keycloak
  keycloak:
    baseURL: "https://keycloak.example.com"
    realm: "master"
    clientID: "breakglass-admin"
    clientSecretRef:
      name: keycloak-secret
      namespace: default
      key: clientSecret
```

**Note:** The legacy `config.yaml` fields `authorizationserver` and `frontend.identityProviderName` have been removed. All OIDC/IDP configuration is now managed via IdentityProvider CRDs. See [Identity Provider documentation](identity-provider.md).

## Session State and Validation

The breakglass API implements a **state-and-lease validation architecture**:

### State and Lease Priority Rules

1. **Terminal state takes precedence** - Sessions in Rejected, Withdrawn, Expired, IdleExpired, or ApprovalTimeout states can NEVER be valid, regardless of timestamp values
2. **Approved requires a live lease** - An `Approved` session is valid only when `expiresAt` is present and strictly later than the authorization decision time; a missing, zero, or equal/past expiry fails closed
3. **Timestamp preservation** - Timestamps are never cleared, and regular sessions have no renewal operation; terminal cleanup may shorten a still-live lease but never move an elapsed expiry forward

### Session Validity Rules

A session is considered valid for access ONLY if:

1. **State is Approved** - Session must be in `Approved` state
2. **Not in terminal state** - Must not be in Rejected, Withdrawn, Expired, IdleExpired, or ApprovalTimeout
3. **Not scheduled for future** - If `scheduledStartTime` is in the future, session is not yet valid
4. **Not expired** - `expiresAt` must be present and in the future; a missing or zero expiry fails closed

**Pseudocode:**

```go
isSessionValid(session) {
    // Terminal states override everything
    if (session.state in [Rejected, Withdrawn, Expired, IdleExpired, ApprovalTimeout]) {
        return false
    }
    
    // Approved state specific checks
    if (session.state == Approved) {
        // Check scheduled time
        if (session.spec.scheduledStartTime > now) {
            return false
        }
        // Check expiration only for Approved
        if (session.status.expiresAt is missing || session.status.expiresAt <= now) {
            return false
        }
        return true
    }
    
    // Other states (Pending, WaitingForScheduledTime) are not valid
    return false
}
```

### State Query Parameter

The `state` parameter in list/filter operations supports filtering by session state. Valid values:

- `all` - Disable state filtering
- `pending` - Sessions awaiting approval
- `approved` - Sessions whose recorded `status.state` is `Approved`
- `active` - Currently valid approved sessions according to scheduled-start and expiry checks
- `waiting`, `waitingforscheduledtime`, `scheduled` - Sessions waiting for their scheduled start time
- `rejected` - Rejected by approver (terminal)
- `withdrawn` - Withdrawn by requester (terminal)
- `expired` - Recorded `Expired` state, or an approved session whose `status.expiresAt` has passed
- `idleexpired` - Exceeded configured idle timeout (terminal)
- `timeout`, `approvaltimeout` - Approval request timed out (terminal)

**Note:** Most state tokens compare the session's recorded `status.state`. The `expired` token also matches approved sessions whose `status.expiresAt` has passed, and `active` matches only approved sessions that are currently valid according to access-time checks.

## Breakglass Session API

The API provides endpoints for managing breakglass sessions.

### List/Filter Sessions

Query sessions with server-side filtering.

```http
GET /api/breakglassSessions?cluster=<cluster>&user=<user>&group=<group>&mine=<true|false>&state=<state>&approver=<true|false>&approvedByMe=<true|false>&activeOnly=<true|false>&token=<session-name>
Authorization: Bearer <token>
```

**Status Code:** `200 OK`

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cluster` | string | Filter by cluster name |
| `user` | string | Filter by user |
| `group` | string | Filter by granted group |
| `mine` | boolean | Own sessions only (default: `false`; set `true` to include requester-owned sessions). Matches the authenticated requester identity, including the persisted provider/issuer-aware subject or mapped username for OIDC sessions, with legacy email, preferred username, and subject/user ID matching where applicable. Requests with no usable identity return `401 Unauthorized`. |
| `approver` | boolean | Sessions user can approve. Defaults to `true` only when neither `mine=true` nor `approvedByMe=true` is requested; set `approver=true` explicitly to combine filters. |
| `approvedByMe` | boolean | Sessions the caller has already approved. This filter matches the caller's email when available, or the authenticated mapped username for no-email OIDC identities, against the recorded provider-aware approver identity. Requests with no usable identity return `401 Unauthorized`. |
| `activeOnly` | boolean | Only return currently running sessions that are in `Approved` state and granting access; pending approval and scheduled-wait sessions are excluded |
| `state` | string | Accepts a single value, comma-separated list, or repeated parameter. Supported tokens: `all`, `pending`, `approved`, `active`, `waiting`, `waitingforscheduledtime`, `scheduled`, `rejected`, `withdrawn`, `expired`, `idleexpired`, `timeout`, `approvaltimeout`. The `active` token matches only currently running `Approved` sessions. Unknown non-empty tokens return `400 Bad Request`. |
| `token` | string | Validate approval-link metadata for a session name. This mode returns metadata for one session instead of the normal session list. |

**Response:** An object containing `items`, an array of enriched `BreakglassSession`
resources, and `total`. Each item includes `isRequester`, calculated by the
server from the authenticated provider-aware requester identity. Full
`approvalMeta` is returned by the single-session detail endpoint; list responses
keep only the ownership flag and `approvedByMe` to avoid repeating approval and
group lookups for every item.

For new OIDC sessions, `spec.user` is the target Kubernetes username, while
`spec.requesterUsername` and `spec.requesterSubject` preserve the authenticated
API identity. Read `spec.requesterEmail` for the separate email address; it is
absent when the bearer token has no standard `email` claim. These fields are
also available in the single-session response. See [requester identity](breakglass-session.md#requester-identity-and-kubernetes-username)
and [email claim configuration](oidc-compatibility.md#email-is-independent-from-the-kubernetes-principal).

```json
{
  "items": [
    {
    "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
    "kind": "BreakglassSession",
    "metadata": {
      "name": "session-abc123",
      "namespace": "breakglass-system",
      "creationTimestamp": "2024-01-15T10:30:00Z"
    },
    "spec": {
      "cluster": "prod-cluster-1",
      "user": "user@example.com",
      "grantedGroup": "cluster-admin",
      "requestReason": "Emergency access for incident response"
    },
    "status": {
      "state": "Pending",
      "expiresAt": null,
      "approver": "",
      "approvers": []
    },
    "isRequester": true,
    "approvedByMe": false
    }
  ],
  "total": 1
}
```

When `token=<session-name>` is present, the API treats the token value as a
BreakglassSession `metadata.name` and returns only approval-link metadata:

```json
{
  "valid": true,
  "alreadyActive": false,
  "canApprove": true
}
```

The token metadata response is authorization-gated. The caller must be allowed
to read the referenced session, for example as the requester, a currently
authorized approver, or a historical approver. Missing sessions return
`404 Not Found` with `{"valid": false}`. Existing sessions that the caller may
not read return `403 Forbidden`. If user identity cannot be verified, the
endpoint returns `401 Unauthorized`.

**Examples:**

```bash
# Your pending sessions
curl -H "Authorization: Bearer <token>" \
  "https://breakglass.example.com/api/breakglassSessions?cluster=prod&mine=true&state=pending"

# Your sessions plus sessions you can approve
curl -H "Authorization: Bearer <token>" \
  "https://breakglass.example.com/api/breakglassSessions?mine=true&approver=true"

# All approved sessions for a group
curl -H "Authorization: Bearer <token>" \
  "https://breakglass.example.com/api/breakglassSessions?group=cluster-admin&state=approved"

# Sessions you can approve
curl -H "Authorization: Bearer <token>" \
  "https://breakglass.example.com/api/breakglassSessions?approver=true"

# Sessions you have approved that are still active or timed out
curl -H "Authorization: Bearer <token>" \
  "https://breakglass.example.com/api/breakglassSessions?approvedByMe=true&state=approved,timeout"

# Validate approval-link metadata for a session
curl -H "Authorization: Bearer <token>" \
  "https://breakglass.example.com/api/breakglassSessions?token=session-abc123"
```

### Request Session

Create a session request.

```http
POST /api/breakglassSessions
Content-Type: application/json
Authorization: Bearer <token>

{
  "cluster": "prod-cluster-1",
  "user": "user@example.com",
  "group": "cluster-admin",
  "reason": "Emergency access for incident response",
  "ticketSystemID": "external tracker / arbitrary reference"
}
```

**Request validation:**

- JSON bodies must contain only known field names; requests with unknown or typo'd fields are rejected with `422 Unprocessable Entity`
- JSON bodies must contain exactly one JSON object; trailing data is rejected
- `cluster` must name one registered `ClusterConfig`. A glob pattern such as
  `*` or `prod-*` is rejected with `422 Unprocessable Entity`. A name without a
  registered `ClusterConfig` is rejected with `422` after the escalation match,
  so only requesters with a matching escalation learn that it is unregistered. An escalation may allow a pattern, but each
  session targets one concrete cluster.
- `reason` is optional unless the escalation's `requestReason.mandatory` is `true`.
- `reason` must be at most 500 characters after trimming.
- `ticketSystemID` must be at most 256 characters.
- `user` must match the authenticated identity in the request token; mismatches are rejected.
- `duration` optionally requests a session lifetime in integer seconds, at least
  `60` and no greater than the selected escalation's `maxValidFor`. Omitted or
  zero uses the escalation's full lifetime. A positive value becomes the session's
  `spec.maxValidFor`; a configured idle timeout is copied as
  `min(escalation.idleTimeout, duration)`. For example, `duration: 1200` with a
  `30m` idle timeout creates a valid `20m` session with a `20m` idle timeout.
  Requesting less time never extends access or changes the escalation policy.
- `escalationName` optionally selects a `BreakglassEscalation` by Kubernetes
  `metadata.name`, not its display name. The policy must be ready, grant the
  requested `group`, match the requested cluster, allow the requester's groups,
  and allow the authenticated identity provider. A name never bypasses eligibility.
- Without `escalationName`, exactly one eligible ready policy must grant the
  requested group. Multiple matches return `409 Conflict` with
  `code: "AMBIGUOUS_ESCALATION"` and sorted eligible resource names in `candidates`.
  Select one and retry; no session is created by an ambiguous request.
- The selected policy's name and UID are persisted as the session's controller
  owner reference. Approval remains scoped to that UID and its approver policy;
  another escalation granting the same group cannot supply approvers.
  Escalation admission already enforces cluster-wide unique resource names
  across namespaces; conflicting legacy names fail closed instead of selecting
  an arbitrary owner.
  Escalation discovery preserves `metadata.uid` so clients can pair sessions
  with the exact policy owner rather than a same-name replacement.

**Optional audit reference:** `ticketSystemID` is freeform, optional and stored
verbatim in `spec.ticketSystemID`. It is limited to 256 characters (longer
values return `422 Unprocessable Entity`); there is no required or pattern
validation and it does not affect authorization or approval eligibility. The UI
shows it to approvers as unverified; lifecycle audit events include it as
`details.ticketSystemID`, and session creation includes it in structured logs.
The immutable spec retains the reference through status transitions. This is
user-supplied audit context, not proof that a ticket exists or authorizes access.
See [Ticket system ID](./ticket-system-id.md) for API and CLI examples.

**User group resolution:** As with the escalations list endpoint, the
requester's groups are resolved from the JWT `groups`/`realm_access` claim
when present, falling back to a live cluster-based group lookup only when
the token carries no group claim at all. A token whose group claim resolves
to zero groups is honored as-is and does not trigger the cluster fallback.

**Status Code:** `201 Created`

**Rate limiting:** Session creation is rate-limited per authenticated user (10 requests/minute, burst of 1). When the limit is exceeded, the server responds with `429 Too Many Requests` and a `Retry-After` header (integer seconds) indicating when to retry. A valid `email` claim in the JWT is required; requests without one are rejected before session creation proceeds.

**Response:** Complete `BreakglassSession` resource (as Kubernetes object):

```json
{
  "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
  "kind": "BreakglassSession",
  "metadata": {
    "name": "session-abc123",
    "namespace": "breakglass-system",
    "uid": "...",
    "creationTimestamp": "2024-01-15T10:30:00Z"
  },
  "spec": {
    "cluster": "prod-cluster-1",
    "user": "user@example.com",
    "grantedGroup": "cluster-admin",
    "requestReason": "Emergency access for incident response",
    "ticketSystemID": "external tracker / arbitrary reference"
  },
  "status": {
    "state": "Pending",
    "expiresAt": null,
    "rejectedAt": null,
    "withdrawnAt": null,
    "approvedAt": null,
    "approver": "",
    "approvers": [],
    "conditions": [
      {
        "type": "Pending",
        "status": "True",
        "lastTransitionTime": "2024-01-15T10:30:00Z",
        "reason": "Created",
        "message": "Session created and awaiting approval"
      }
    ]
  }
}
```

### Approve Session

Approve a pending request.

```http
POST /api/breakglassSessions/{session-name}/approve
Content-Type: application/json
Authorization: Bearer <token>

{
  "reason": "Verified identity and incident details"
}
```

**Status Code:** `200 OK`

**Authorization:** Only users who can approve the `BreakglassEscalation`
referenced by the session's `metadata.ownerReferences` controller reference,
when present. For legacy sessions without that owner reference, approval falls
back to the existing cluster/group escalation lookup. Sibling escalations for the
same cluster and group are not considered when an owner reference is present.
Authorization is checked before request-body validation and state-specific
responses, so unrelated callers receive only authorization errors instead of
learning whether the session is terminal, timed out, or has malformed request
details.

**Request validation:** `reason` is required when the session's stored
`approvalReasonConfig.mandatory` is `true`. If `status.timeoutAt` has already
elapsed, approval fails with `400 Bad Request` and the stale pending session is
left unchanged for cleanup to transition to `ApprovalTimeout`.

**Response:** Complete updated `BreakglassSession` resource with approved status.

When the approval notification email is successfully enqueued, the response includes an `X-Notification-Sent: true` header.

```json
{
  "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
  "kind": "BreakglassSession",
  "metadata": {
    "name": "session-abc123",
    "namespace": "breakglass-system",
    "uid": "...",
    "creationTimestamp": "2024-01-15T10:30:00Z"
  },
  "spec": {
    "cluster": "prod-cluster-1",
    "user": "user@example.com",
    "grantedGroup": "cluster-admin",
    "requestReason": "Emergency access for incident response"
  },
  "status": {
    "state": "Approved",
    "approvedAt": "2024-01-15T10:31:00Z",
    "expiresAt": "2024-01-15T12:31:00Z",
    "approver": "admin@example.com",
    "approvers": ["admin@example.com"],
    "approvalReason": "Verified identity and incident details",
    "conditions": [
      {
        "type": "Approved",
        "status": "True",
        "lastTransitionTime": "2024-01-15T10:31:00Z",
        "reason": "ApprovedByUser",
        "message": "Session approved by admin@example.com"
      }
    ]
  }
}
```

### Reject Session

Reject a pending request.

```http
POST /api/breakglassSessions/{session-name}/reject
Content-Type: application/json
Authorization: Bearer <token>

{
  "reason": "Request does not meet policy requirements"
}
```

**Status Code:** `200 OK`

**Authorization:** Approvers can reject any pending request. Session requesters can also reject their own pending requests.
New sessions use the persisted authenticated requester subject and provider provenance for ownership. Legacy sessions match authenticated email, `preferred_username`, or subject claims. Kubernetes username mappings do not change requester ownership.
Approver authorization is checked before request-body validation and
state-specific responses; unrelated callers receive only authorization errors.

**Request validation:** `reason` is required when the session's stored
`approvalReasonConfig.mandatory` is `true`. If `status.timeoutAt` has already
elapsed, rejection fails with `400 Bad Request` and the stale pending session is
left unchanged for cleanup to transition to `ApprovalTimeout`.

**Response:** Complete updated `BreakglassSession` resource with rejected status:

```json
{
  "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
  "kind": "BreakglassSession",
  "metadata": {
    "name": "session-abc123",
    "namespace": "breakglass-system",
    "uid": "...",
    "creationTimestamp": "2024-01-15T10:30:00Z"
  },
  "spec": {
    "cluster": "prod-cluster-1",
    "user": "user@example.com",
    "grantedGroup": "cluster-admin",
    "requestReason": "Emergency access for incident response"
  },
  "status": {
    "state": "Rejected",
    "rejectedAt": "2024-01-15T10:31:00Z",
    "expiresAt": null,
    "approver": "admin@example.com",
    "approvers": ["admin@example.com"],
    "reasonEnded": "rejected",
    "conditions": [
      {
        "type": "Rejected",
        "status": "True",
        "lastTransitionTime": "2024-01-15T10:31:00Z",
        "reason": "RejectedByUser",
        "message": "Session rejected by admin@example.com: Request does not meet policy requirements"
      }
    ]
  }
}
```

### Get Session by Name

Retrieve a specific session by name.

```http
GET /api/breakglassSessions/{session-name}
Authorization: Bearer <token>
```

**Authorization:** Only the session requester, an authorized approver, or a recorded historical approver can read an individual session by name. Other authenticated users receive `403 Forbidden`.

**Status Codes:** `200 OK` | `401 Unauthorized` | `403 Forbidden` | `404 Not Found`

**Response:** Object containing the complete `BreakglassSession` resource and authorization metadata for the current user:

```json
{
  "session": {
    "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
    "kind": "BreakglassSession",
    "metadata": {
      "name": "session-abc123",
      "namespace": "breakglass-system",
      "creationTimestamp": "2024-01-15T10:30:00Z"
    },
    "spec": {
      "cluster": "prod-cluster-1",
      "user": "user@example.com",
      "grantedGroup": "cluster-admin",
      "requestReason": "Emergency access for incident response"
    },
    "status": {
      "state": "Approved",
      "approvedAt": "2024-01-15T10:31:00Z",
      "expiresAt": "2024-01-15T12:31:00Z",
      "approver": "admin@example.com",
      "approvers": ["admin@example.com"],
      "conditions": [
        {
          "type": "Approved",
          "status": "True",
          "lastTransitionTime": "2024-01-15T10:31:00Z",
          "reason": "ApprovedByUser",
          "message": "Session approved by admin@example.com"
        }
      ]
    }
  },
  "approvalMeta": {
    "isRequester": true,
    "isApprover": false,
    "canApprove": false,
    "canReject": false,
    "sessionState": "Approved",
    "stateMessage": "This session has already been approved by admin@example.com"
  }
}
```

If a session is still stored as `Pending` but its `status.timeoutAt` has already
elapsed, approval metadata treats it as timed out immediately: `canApprove` and
`canReject` are `false`, approvers keep read access, and `stateMessage` explains
that the session timed out waiting for approval. The token validation endpoint
also returns `valid: false` and `canApprove: false` for those stale approval links.

### Withdraw Session Request

Withdraw your own pending session request (before approval).

```http
POST /api/breakglassSessions/{session-name}/withdraw
Authorization: Bearer <token>
```

This action does not accept a request body. Non-empty bodies return `400 Bad Request`.

**Status Code:** `200 OK`

**Authorization:** Only the session requester can withdraw a pending request. New sessions use the persisted authenticated requester subject and provider provenance for ownership. Legacy sessions match authenticated email, `preferred_username`, or subject claims. Kubernetes username mappings do not change requester ownership.

**Response:** Complete updated `BreakglassSession` resource with withdrawn status:

```json
{
  "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
  "kind": "BreakglassSession",
  "metadata": {
    "name": "session-abc123",
    "namespace": "breakglass-system",
    "uid": "...",
    "creationTimestamp": "2024-01-15T10:30:00Z"
  },
  "spec": {
    "cluster": "prod-cluster-1",
    "user": "user@example.com",
    "grantedGroup": "cluster-admin",
    "requestReason": "Emergency access for incident response"
  },
  "status": {
    "state": "Withdrawn",
    "withdrawnAt": "2024-01-15T10:31:00Z",
    "expiresAt": null,
    "approver": "",
    "approvers": [],
    "reasonEnded": "withdrawn",
    "conditions": [
      {
        "type": "Canceled",
        "status": "True",
        "lastTransitionTime": "2024-01-15T10:31:00Z",
        "reason": "EditedByApprover",
        "message": "Session withdrawn by requester"
      }
    ]
  }
}
```

### Drop Session

Drop your own non-terminal session (pending, waiting for scheduled start, or active).

```http
POST /api/breakglassSessions/{session-name}/drop
Authorization: Bearer <token>
```

This action does not accept a request body. Clients should omit `Content-Type`
when sending an empty request. Non-empty bodies return `400 Bad Request`.

**Status Codes:**

- `200 OK` - Session was dropped and updated
- `400 Bad Request` - Session is already terminal and was not modified

**Authorization:**

- **Session owner/requester**: Can drop pending requests, approved scheduled
  sessions waiting for their start, or active non-terminal sessions

Requester/owner matching uses persisted authenticated requester provenance for new sessions and the legacy claim matcher for older sessions. The mapped Kubernetes username remains the authorization identity.

The UI matches owner actions against the authenticated user's OIDC identity in
this order: `profile.email`, `profile.preferred_username`, top-level `email`,
then top-level `preferred_username`; subject-claim owners remain manageable
through the backend requester/owner matching above.

Terminal sessions (`Rejected`, `Withdrawn`, `Expired`, `IdleExpired`, `ApprovalTimeout`)
return `400 Bad Request` and are not modified.

Pending requests become `Withdrawn`. Approved active sessions and approved sessions
waiting for their scheduled start become `Expired`; their approval timestamp,
approver list, and approval reason are preserved for audit history.

**Response:** Complete updated `BreakglassSession` resource with dropped/terminated status

### Cancel Session (Approver)

Approver cancels/terminates a running or approved session.

```http
POST /api/breakglassSessions/{session-name}/cancel
Authorization: Bearer <token>
```

This action does not accept a request body. Non-empty bodies return `400 Bad Request`.

**Status Code:** `200 OK`

**Authorization:** Only users who can approve the escalation can cancel active sessions

**Response:** Complete updated `BreakglassSession` resource with canceled status

## Escalations API

### List Escalations

GET /api/breakglassEscalations?activeOnly=<true|false>&cluster=<cluster>
Authorization: Bearer <token>
```

**Status Code:** `200 OK`

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `activeOnly` | boolean | Only return ready escalations for ready clusters (default: `true`). With a concrete or glob `cluster` filter, escalations are hidden when every matching registered `ClusterConfig` is `Ready=False` or has an ambiguous duplicate name. Unfiltered multi-cluster/global escalations can still be returned when they match at least one ready registered cluster. |
| `cluster` | string | Filter by target cluster name. Supports exact matching and glob patterns. |

Escalation discovery applies the same authenticated requester-provider filter as
session creation: `allowedIdentityProvidersForRequests` takes precedence over
`allowedIdentityProviders`. Unrestricted policies remain visible; restricted
policies are hidden when the authenticated provider is missing or ineligible.

**User group resolution:** The user's groups are resolved from the JWT
`groups` claim (or Keycloak's `realm_access.roles`) when present, falling
back to a live cluster-based group lookup only when the token carries **no**
group claim at all. A token that carries a `groups`/`realm_access` claim
resolving to zero groups is treated as an explicit "user belongs to no
groups" assertion and does **not** trigger the cluster-based fallback; this
avoids replacing the token's group assertion with unrelated cluster RBAC
group bindings.

**Response:** Array of `BreakglassEscalation` resources filtered by user's groups and readiness:

Each resource includes `spec.displayName`, the human-readable UI/CLI label
(maximum 253 characters). When the stored field is empty or omitted, the list
response resolves it to `metadata.name`. Resource identifiers and existing
JSON fields are unchanged.

For policies with `spec.allowed.clusterSelector`, discovery ANDs the selector
with stored cluster-name patterns using target ClusterConfig metadata labels.
The response copy resolves `spec.allowed.clusters` to sorted concrete matching
targets (ready targets only when `activeOnly=true`) so older UI/CLI clients
cannot offer the wrong stage variant. Stored policies are unchanged. Missing,
ambiguous or unmatched targets never appear; read errors fail closed.

For other policies whose `spec.allowed.clusters` or `spec.clusterConfigRefs`
contain a glob pattern, each item carries `clusterOptions`: the sorted
registered clusters that the patterns match (ready clusters only when
`activeOnly=true`, narrowed by the `cluster` filter). Clusters already listed
by exact name are not repeated. Clients offer these names as the session
target; the stored patterns stay unchanged in `spec`.

```json
[
  {
    "apiVersion": "breakglass.t-caas.telekom.com/v1alpha1",
    "kind": "BreakglassEscalation",
    "metadata": {
      "name": "cluster-admin-escalation",
      "namespace": "breakglass-system",
      "uid": "...",
      "creationTimestamp": "2024-01-01T00:00:00Z"
    },
    "spec": {
      "displayName": "Cluster Admin Access",
      "description": "Temporary cluster admin access for incident response",
      "escalatedGroup": "cluster-admin",
      "maxValidFor": "2h",
      "approvers": {
        "users": ["admin@example.com"],
        "groups": ["admins"]
      },
      "requestReason": {
        "mandatory": true,
        "description": "Please provide the incident ticket ID"
      },
      "blockSelfApproval": true,
      "allowedApproverDomains": ["example.com"]
    }
  }
]
```

## Webhook Authorization API

### Authorize Request

Used by Kubernetes authorization webhook to validate requests.

`POST /api/breakglass/webhook/authorize/{cluster-name}` and the legacy
`POST /breakglass/webhook/authorize/{cluster-name}` share a
[SAR limit](./rate-limiting.md#sar-webhook-limiter) of 1,000/s per source
IP per pod (burst 5,000). Both listeners and all source IPs also share
64 concurrent requests per pod, of which one cluster can use 32.
When both listeners serve SARs, the main aliases together can occupy at
most 56 slots, reserving eight for the dedicated listener. The dedicated
listener or a sole listener can use all 64.
The body must arrive within five seconds.
Exhausting any applicable limit returns `429 Too Many Requests`. This is
an HTTP error, not a `200` review with `allowed: false`.
The ordinary API limit does not apply.

The endpoint does not read an `Authorization` header, so the kube-apiserver webhook kubeconfig needs no token. To authenticate the API server, opt in to mTLS with [`clientAuth`](configuration-reference.md#clientauth-optional) or the dedicated [`webhook`](configuration-reference.md#webhook-optional) listener.

```http
POST /api/breakglass/webhook/authorize/{cluster-name}
Content-Type: application/json

{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "spec": {
    "user": "user@example.com",
    "groups": ["system:authenticated"],
    "resourceAttributes": {
      "verb": "get",
      "resource": "pods"
    }
  }
}
```

**Response:**

```json
{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SubjectAccessReview",
  "status": {
    "allowed": true,
    "reason": "Authorized by BreakglassSession"
  }
}
```

Evaluates requests against:

- Active `BreakglassSession` resources
- `DenyPolicy` restrictions

## Utility Endpoints

### Get Configuration

Retrieve frontend configuration including OIDC settings.

```http
GET /api/config
```

**Response:**

```json
{
  "frontend": {
    "oidcAuthority": "https://keycloak.example.com/realms/master",
    "oidcClientID": "breakglass-ui",
    "brandingName": "Breakglass",
    "uiFlavour": "oss",
    "monitorSession": true
  }
}
```

### Get Identity Provider

Retrieve the primary (or default) identity provider configuration. This endpoint returns only non-sensitive metadata suitable for frontend authentication setup.

```http
GET /api/identity-provider
```

**Response (200 OK):**

```json
{
  "type": "keycloak",
  "authority": "https://keycloak.example.com/realms/master",
  "clientId": "breakglass-ui",
  "keycloakMetadata": {
    "baseUrl": "https://keycloak.example.com",
    "realm": "master"
  }
}
```

**Error Responses:**

- `404 Not Found` - No identity provider configured

| Field | Type | Description |
|-------|------|-------------|
| `type` | string | Identity provider type (e.g., "keycloak", "oidc") |
| `authority` | string | OIDC authority URL for token validation |
| `clientId` | string | OIDC client ID for frontend authentication |
| `keycloakMetadata` | object | Optional Keycloak-specific metadata (only present for Keycloak IDPs) |
| `keycloakMetadata.baseUrl` | string | Keycloak server base URL |
| `keycloakMetadata.realm` | string | Keycloak realm name |

**Security Note:** This endpoint never exposes secrets (client secrets, service account tokens, etc.).

### Get Multi-IDP Configuration

Retrieve all configured identity providers for multi-IDP deployments. Used by the frontend to display an IDP selector and show which IDPs are allowed for each escalation.

```http
GET /api/config/idps
```

**Response (200 OK):**

```json
{
  "identityProviders": [
    {
      "name": "keycloak-prod",
      "displayName": "Production Keycloak",
      "issuer": "https://keycloak.example.com/realms/master",
      "enabled": true,
      "oidcAuthority": "https://keycloak.example.com/realms/master",
      "oidcClientID": "breakglass-ui"
    },
    {
      "name": "azure-ad",
      "displayName": "Azure Active Directory",
      "issuer": "https://login.microsoftonline.com/tenant-id/v2.0",
      "enabled": true,
      "oidcAuthority": "https://login.microsoftonline.com/tenant-id/v2.0",
      "oidcClientID": "breakglass-azure-client"
    }
  ],
  "escalationIDPMapping": {
    "production-admin": ["keycloak-prod"],
    "emergency-access": ["keycloak-prod", "azure-ad"],
    "dev-cluster-access": []
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `identityProviders` | array | List of enabled identity providers |
| `identityProviders[].name` | string | IDP resource name (used in escalation references) |
| `identityProviders[].displayName` | string | Human-readable name for UI display |
| `identityProviders[].issuer` | string | JWT issuer claim URL |
| `identityProviders[].enabled` | boolean | Whether the IDP is currently enabled |
| `identityProviders[].oidcAuthority` | string | OIDC authority URL |
| `identityProviders[].oidcClientID` | string | OIDC client ID |
| `escalationIDPMapping` | object | Map of escalation names to allowed IDP names |

**Usage Notes:**

- If `escalationIDPMapping[escalationName]` is empty or missing, the escalation allows any IDP
- Frontend uses this to pre-populate IDP selection based on escalation choice
- Data is cached by the reconciler to prevent API server overload
- The frontend maintains `IDPInfo` and `MultiIDPConfig` as a single shared TypeScript contract in `frontend/src/model/multiIDP.ts`; service helpers import those shared types rather than redefining the response shape.

### OIDC Authority Proxy

Proxy for OIDC discovery and JWKS endpoints to avoid browser CORS issues with external OIDC providers.

```http
GET /api/oidc/authority/.well-known/openid-configuration
GET /api/oidc/authority/protocol/openid-connect/certs
```

Proxies requests to the configured OIDC authority, allowing the browser to fetch OIDC metadata through the breakglass server origin.

In multi-IDP deployments, clients may send `X-OIDC-Authority` with the exact authority URL of an enabled `IdentityProvider`. The proxy only accepts configured authorities and uses the selected provider's `spec.oidc.certificateAuthority` for upstream TLS validation.

### Metrics Discovery

The `/api/metrics` endpoint is a discovery/helper endpoint that returns a JSON pointer to the actual Prometheus metrics endpoint, which is served by controller-runtime on a separate port. It does not serve Prometheus metrics directly.

```http
GET /api/metrics
```

**Response (200 OK):**

```json
{
  "message": "Metrics are served by controller-runtime on port 8081 at /metrics",
  "endpoint": "http://localhost:8081/metrics",
  "note": "Use the controller-runtime metrics endpoint for all breakglass and controller metrics"
}
```

**Note:** Prometheus metrics (text/plain) are served at `/metrics` by controller-runtime, not on the API server. The default port is **8081**, but this is configurable via `--metrics-bind-address` / `METRICS_BIND_ADDRESS`. The `endpoint` URL shown in the response reflects the pod's internal perspective — use a Kubernetes Service or port-forward to access metrics externally. Health probes are served on port **8082** (`/healthz` and `/readyz`), also configurable.

See [Metrics Documentation](./metrics.md) for complete metric reference, alerting recommendations, and dashboard setup.

### Build Info

Retrieve build metadata for the running controller. Useful for diagnostics and version tracking.

```http
GET /api/debug/buildinfo
```

**Response (200 OK):**

```json
{
  "version": "v0.1.0",
  "buildDate": "2024-01-15T10:00:00Z"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `version` | string | Release version (or `"dev"` for local builds) |
| `buildDate` | string | Build date string (RFC3339 when set at compile time, `"unknown"` for dev builds) |

> **Note:** The build info endpoint intentionally exposes only `version` and `buildDate`.
> Fields like `gitCommit`, `goVersion`, and `platform` are omitted to reduce the
> fingerprinting surface available to unauthenticated callers.
> See [Security Best Practices](./security-best-practices.md#build-info-endpoint) for details.

---

## Debug Sessions API

Discovery and creation authorize the authenticated requester's identity
groups/users against the debug template and selected cluster binding. No active
BreakglassSession or escalation grant is required. IdentityProvider group
mapping and optional group-sync continue unchanged. Provider/issuer provenance,
approval and self-approval restrictions remain enforced. Administrators using
synthetic escalation-group debug allowlists must migrate them to real identity
groups; see [the migration guide](debug-session.md#migration-from-escalation-grant-authorization).

The debug sessions API provides endpoints for managing temporary debug access to clusters. For full feature documentation, see [Debug Session](./debug-session.md).

DebugSession object responses omit `status.resolvedTemplate.audit.destinations`,
including webhook URLs and headers. Other audit settings remain available. The
controller retains the configured destinations for audit delivery.

### List Debug Sessions

```http
GET /api/debugSessions
```

**Query Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `cluster` | string | Filter by cluster name |
| `state` | string | Filter by state (Pending, Active, Expired, etc.) |
| `user` | string | Filter by requesting user |
| `mine` | boolean | Show only sessions owned by current user |

**Response fields (per session):**

| Field | Type | Description |
|-------|------|-------------|
| `participants` | integer | Number of **active** participants (excludes users who have left) |
| `isParticipant` | boolean | Whether the current authenticated user is an active participant |

**Response:**

```json
{
  "sessions": [
    {
      "name": "debug-user-cluster-1703706123",
      "templateRef": "standard-debug",
      "cluster": "production",
      "requestedBy": "user@example.com",
      "state": "Active",
      "startsAt": "2024-01-15T10:00:00Z",
      "expiresAt": "2024-01-15T12:00:00Z",
      "participants": 2,
      "isParticipant": false,
      "allowedPods": 3
    }
  ],
  "total": 1
}
```

### Get Debug Session

```http
GET /api/debugSessions/:name
```

**Response:** `DebugSession` object including status and participants, with controller-only fields omitted.

### Create Debug Session

```http
POST /api/debugSessions
```

**Request Body:**

```json
{
  "templateRef": "standard-debug",
  "cluster": "production",
  "bindingRef": "breakglass/sre-access",
  "requestedDuration": "2h",
  "nodeSelector": {
    "zone": "us-east-1a"
  },
  "reason": "Investigating issue #12345",
  "targetNamespace": "debug-team-sre",
  "selectedSchedulingOption": "network-capable"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `templateRef` | string | Yes | Name of the DebugSessionTemplate to use |
| `cluster` | string | Yes | Name of the target cluster. When a matching `ClusterConfig` exists, it must have `Ready=True`. |
| `bindingRef` | string | No | Binding reference as "namespace/name" (when multiple bindings match cluster). The referenced binding must be active, match the selected template, grant the selected cluster, and allow the authenticated requester. |
| `requestedDuration` | string | No | Desired session duration (e.g., "2h") |
| `nodeMaintenance` | object | Conditional | Exact operator-allowlisted Node name/UID and neighbour or FDB tuple, required only for a typed maintenance template. No action/image/command overrides. See [the complete contract](node-maintenance-controller.md#template-and-typed-request). |
| `admissionRecipe` | object | Conditional | `targets`: 1 to 16 entries, each equal to an allowlist entry of a typed admission recipe template (`kind`, `apiVersion`, `name`, `webhook`). Required only for such a template; no field, value or patch input. See [Typed admission recipes](admission-recipes.md#request). |
| `trafficMirror` | object | Conditional | `podNamespace`/`podName` or `nodeName`, plus `interface`, matched against a traffic mirror template allowlist. The API records the resolved `podUID`, `nodeName` and `nodeUID` before approval. See [Traffic mirroring](traffic-mirroring.md#request). |
| `nodeSelector` | object | No | Additional node selector labels |
| `reason` | string | No | Explanation for the debug session request. Required when the effective template or binding `requestReason.mandatory` is `true`; enforced after sanitization with configured `minLength` and `maxLength`. |
| `targetNamespace` | string | No | Target namespace for debug pods (if allowed by template's `namespaceConstraints`) |
| `namespace` | string | No | Deprecated alias for `targetNamespace`; if both fields are sent they must match. This field does not control the namespace of the DebugSession object. |
| `selectedSchedulingOption` | string | No | Name of a scheduling option from template's `schedulingOptions`; restricted options must allow the requester's username, email, or group |
| `invitedParticipants` | array | No | List of users to invite to the session |

JSON bodies for debug-session create requests must contain only known field names and exactly one JSON object. Unknown fields, malformed JSON, and trailing JSON values are rejected with `400 Bad Request`.

`DebugSessionTemplate.spec.expirationBehavior: notify-only` is deprecated. It
now requests the configured expiry notification and still performs mandatory
hard expiry, access revocation, and cleanup. Use `expirationBehavior: terminate`
with `notification.notifyOnExpiry` for new templates.

ClusterConfig readiness, missing-cluster, and tenant-alias errors are returned only after the request is authorized by the selected template or binding.

The same strict JSON parsing applies to DebugSession renew, approve, reject, and kubectl-debug operation bodies. Bodyless actions such as join, leave, and terminate reject any non-empty body before JSON parsing.

Status-changing DebugSession actions such as renew, terminate, approve, reject, join, and leave use optimistic locking. Renewal retries concurrent status conflicts using the latest session and revalidates authorization, state, expiry, and template limits. It returns `409 Conflict` if the session changes or becomes ineligible during a retry, or if retries are exhausted. Other actions return `409 Conflict` when another request updates the session; clients should refresh before retrying.

**Response:** Created `DebugSession` object (201 Created).

**Error Responses:**
- `400 Bad Request`: Unknown JSON fields, malformed request body, invalid template, malformed or missing binding, invalid cluster, invalid duration, invalid scheduling option, or invalid request reason
- `403 Forbidden`: Requester, namespace, scheduling option, cluster readiness, or binding is not allowed by the effective template/binding constraints; provider-aware authentication is missing either the provider name or issuer, or the selected identity provider is not allowed

For provider-aware authentication, session creation requires both the identity
provider name and issuer claims. Requests without either claim are rejected with
`403 Forbidden` before a session is persisted. The trusted
`legacy_identity_allowed` compatibility path may create sessions without this
pair for legacy single-provider deployments.

### Join Debug Session

```http
POST /api/debugSessions/:name/join
```

Only invited users can join an active, unexpired session, and only when terminal sharing is enabled for that session. The join endpoint adds callers as `viewer` participants; callers cannot self-select the privileged `participant` role.

This action does not accept a request body. Non-empty bodies return `400 Bad Request`.

If the session changes concurrently while recording the joined participant, the
endpoint returns `409 Conflict`; refresh the `DebugSession` before retrying.

**Response:** `200 OK` with the updated `DebugSession`, the same shape as
approve and terminate. `status.participants` contains the new `viewer` entry.

### Leave Debug Session

```http
POST /api/debugSessions/:name/leave
```

Allows a participant (not owner) to leave a session. Owners must use terminate instead.
The API sets the participant's `leftAt` timestamp; users with `leftAt` set are
excluded from active participant checks and cannot use debug-session pod
operations.

This action does not accept a request body. Non-empty bodies return `400 Bad Request`.

If the session changes concurrently while recording `leftAt`, the endpoint
returns `409 Conflict`; refresh the `DebugSession` before retrying.

**Response:** `200 OK` with the updated `DebugSession`; the caller's
participant entry has `leftAt` set.

### Renew Debug Session

```http
POST /api/debugSessions/:name/renew
```

**Request Body:**

```json
{
  "extendBy": "1h"
}
```

Extends the session duration. Subject to template constraints (`maxDuration`,
`maxRenewals`); the renewed expiration cannot exceed
`status.startsAt + maxDuration`. Without template constraints, the defaults
are 3 renewals and a `4h` maximum duration; exceeding them returns
`403 Forbidden`. For a Job-backed workload, the renewed expiry
and count are committed before the tracked Job's `activeDeadlineSeconds` is
synchronized. A target update failure is retried by the active reconciler and
does not reject an otherwise committed renewal; each target patch rechecks the
live session and privileged cluster configuration. Only the requester or an active `owner` or
`participant` status entry can renew; `viewer` entries and participants with
`leftAt` set cannot renew sessions.

Renewal retries concurrent status conflicts against the latest session. The
request still returns `409 Conflict` if the session changes, is deleted, or
becomes ineligible while retrying; refresh the `DebugSession` before retrying.

**Response:** `200 OK` with the updated `DebugSession`. Read the new expiry
from `status.expiresAt` and the count from `status.renewalCount`. Releases
before this change returned `{"message", "newExpiresAt", "renewalCount"}`.

### Terminate Debug Session

```http
POST /api/debugSessions/:name/terminate
```

Terminates the session early. Only the session owner can terminate.

This action does not accept a request body. Non-empty bodies return `400 Bad Request`.

If the session changes concurrently while recording termination status, the
endpoint returns `409 Conflict`; refresh the `DebugSession` before retrying.

**Response:** Updated `DebugSession` object with `state: Terminated`.

### Approve Debug Session

```http
POST /api/debugSessions/:name/approve
```

**Request Body (optional):**

```json
{
  "reason": "Approved for incident response"
}
```

When present, the optional approval body must contain only the known `reason` field and exactly one JSON object.

Approves a session in `PendingApproval` state.

If the `DEBUG_SESSION_APPROVAL_TIMEOUT` deadline has elapsed, the handler
returns `409 Conflict`. Before returning the conflict, it reloads the latest
session state and may mark the session `Failed` with an approval-timeout
message; already decided approvals and already recorded timeout failures also
return `409 Conflict`.

`reason` is required when the session's stored `approvalReasonConfig.mandatory`
is `true`, and must satisfy the configured `minLength` after sanitization.

If the session changes concurrently while recording approval status, the
endpoint returns `409 Conflict`; refresh the `DebugSession` before retrying.

Provider-aware approval requires the authenticated identity's provider name and
issuer to match the persisted session provenance. A persisted provider/issuer
mismatch returns `403 Forbidden`. A legacy pending session with missing
provenance returns `409 Conflict`; a cluster administrator must remove it
through the supported DebugSession cleanup workflow before a new request is
created. The trusted `legacy_identity_allowed` compatibility path may approve a
blank or issuer-only legacy session for its single trusted provider; this
exception does not infer provider provenance for provider-aware authentication.

**Response:** Updated `DebugSession` object with recorded approval fields. The
controller transitions approved sessions after the API update.

### Reject Debug Session

```http
POST /api/debugSessions/:name/reject
```

**Request Body (optional):**

```json
{
  "reason": "Insufficient justification"
}
```

Rejects a session in `PendingApproval` state.

If the `DEBUG_SESSION_APPROVAL_TIMEOUT` deadline has elapsed, the handler
returns `409 Conflict`. Before returning the conflict, it reloads the latest
session state and may mark the session `Failed` with an approval-timeout
message; already decided approvals and already recorded timeout failures also
return `409 Conflict`.

When present, the rejection body must contain only the known `reason` field and exactly one JSON object.

`reason` is required when the session's stored `approvalReasonConfig.mandatory`
or `approvalReasonConfig.mandatoryForRejection` is `true`, and must satisfy the
configured `minLength` after sanitization.

If the session changes concurrently while recording rejection status, the
endpoint returns `409 Conflict`; refresh the `DebugSession` before retrying.

Provider-aware rejection uses the same provider fence as approval: a persisted
provider/issuer mismatch returns `403 Forbidden`, while missing legacy
provenance returns `409 Conflict` and requires supported administrator cleanup.
The trusted `legacy_identity_allowed` compatibility path may reject a blank or
issuer-only legacy session for its single trusted provider.

**Response:** Updated `DebugSession` object with `state: Rejected`.

### List Debug Session Templates

```http
GET /api/debugSessions/templates
```

Returns templates the current requester can use directly through
`DebugSessionTemplate.spec.allowed` or indirectly through at least one active
matching `DebugSessionClusterBinding`. User, email, group, and binding-granted
access are all considered before a template is included in the response.

`workloadType` accepts `DaemonSet`, `Deployment`, or `Job`. `Job` is the
bounded one-shot workload form; it is not normalized into a long-running
Deployment or DaemonSet.

**Query Parameters:**
- `includeHidden` (optional, boolean): When `true`, includes templates marked `hidden`.

**Response:**

```json
{
  "templates": [
    {
      "name": "standard-debug",
      "displayName": "Standard Debug Access",
      "description": "Bounded workload diagnostic tools",
      "mode": "workload",
      "workloadType": "DaemonSet",
      "podTemplateRef": "workload-diagnostics",
      "targetNamespace": "breakglass-debug",
      "constraints": {
        "maxDuration": "4h",
        "defaultDuration": "1h",
        "allowRenewal": true,
        "maxRenewals": 3
      },
      "allowedClusters": ["production-*", "staging-*"],
      "allowedGroups": ["sre-team"],
      "requiresApproval": true,
      "priority": 10,
      "hidden": false,
      "deprecated": false,
      "deprecationMessage": "",
      "motd": {
        "message": "Purpose: bounded workload diagnostics.\nTerminate: end the session in the UI.",
        "runbookURL": "https://runbooks.example.com/debug#standard-debug"
      },
      "schedulingOptions": {
        "required": false,
        "options": [
          {
            "name": "any-worker",
            "displayName": "Any Worker Node",
            "description": "Deploy to any available worker",
            "default": true
          },
          {
            "name": "dedicated-debug",
            "displayName": "Dedicated Debug Nodes",
            "description": "Deploy to nodes labeled for debugging",
            "allowedGroups": ["sre-team"]
          }
        ]
      },
      "namespaceConstraints": {
        "defaultNamespace": "breakglass-debug",
        "allowUserNamespace": true,
        "allowedPatterns": ["breakglass-*", "debug-*"],
        "deniedPatterns": ["kube-*", "*-system"],
        "allowedLabelSelectors": [
          {
            "matchLabels": {"debug-allowed": "true"}
          },
          {
            "matchExpressions": [
              {"key": "environment", "operator": "In", "values": ["dev", "staging"]}
            ]
          }
        ],
        "deniedLabelSelectors": [
          {
            "matchLabels": {"protected": "true"}
          }
        ]
      }
    }
  ],
  "total": 1
}
```

| Field | Type | Description |
|-------|------|-------------|
| `schedulingOptions` | object | Available scheduling options for the template |
| `schedulingOptions.required` | boolean | Whether user must select a scheduling option |
| `schedulingOptions.options` | array | List of available scheduling configurations |
| `namespaceConstraints` | object | Namespace selection constraints |
| `namespaceConstraints.defaultNamespace` | string | Default namespace if user doesn't specify |
| `namespaceConstraints.allowUserNamespace` | boolean | Whether user can specify a custom namespace |
| `namespaceConstraints.allowedPatterns` | array | Glob patterns for allowed namespaces |
| `namespaceConstraints.deniedPatterns` | array | Glob patterns for denied namespaces |
| `namespaceConstraints.allowedLabelSelectors` | array | Label selectors for allowed namespaces |
| `namespaceConstraints.deniedLabelSelectors` | array | Label selectors for denied namespaces |

Identity groups authorize template and binding access directly, including
groups with historic escalation names. No BreakglassSession is required.
Discovery may additionally show deprecated compatibility aliases for configured
allowlist groups held through active BreakglassSessions. It queries requester
identities using selectable fields, then validates the fresh snapshot's provider,
issuer, target cluster, state, and expiry without querying grants again per cluster.
Lookup failures suppress aliases only; identity-authorized discovery continues.
Aliases never authorize creation, approval, or pod access.
Auto-approval hints use the identity's groups, not discovery aliases. Group
allowlist globs use the same matcher for identities and optional aliases.
The trusted single-provider `legacy_identity_allowed` compatibility path retains
legacy provenance rules; provider-aware authentication requires both
the matching provider name and issuer. Template-wide variable and scheduling fields aggregate authorized
target clusters; the cluster endpoint returns each target's scoped fields.

Grant targets use the same unique ClusterConfig name/tenant-alias resolution as
creation. An exact ClusterConfig name takes precedence over a tenant alias;
ambiguous aliases (including collisions with unready configurations) do not grant
alias discovery. Discovery returns canonical ClusterConfig names, and creation
uses those names with the authenticated identity's template/binding allowlists.
Direct template cluster patterns match the resolved cluster's canonical name or
uniquely resolved tenant alias consistently during discovery, creation, and
reconciliation. Both direct templates and binding aliases include unready configs
in ambiguity checks and preserve exact-name precedence before filtering targets
for readiness. Approved binding aliases are rechecked against the current full
config snapshot before activation; a newly ambiguous or shadowed alias cannot
create a workload.

`motd` is the template's `spec.motd` (message of the day: `message` and
optional `runbookURL`) and is omitted when unset. Clients show it before a
cluster is selected; the cluster endpoint returns the effective MOTD per
selection.

### Get Debug Session Template

```http
GET /api/debugSessions/templates/:name
```

Returns the same flattened template summary shape as the list endpoint. The
requester must be allowed by the template itself or by at least one active
`DebugSessionClusterBinding` that references the template; otherwise the
endpoint returns `403 Forbidden`. Scheduling options and extra deploy variables
that are restricted to other users or groups are omitted from the response.

### Get Template Clusters

```http
GET /api/debugSessions/templates/:name/clusters
```

Returns available clusters for a template with resolved constraints from cluster bindings. Used by the two-step session creation wizard to show users cluster-specific options. A matching `ClusterConfig` must have `Ready=True`; clusters with `Ready=False`, `Ready=Unknown`, or no ready condition are hidden and cannot be selected for new debug sessions. `DebugSessionClusterBinding` resources with `spec.hidden: true` are omitted from this discovery response and cannot become the default `bindingRef` here, but explicit `POST /api/debugSessions` requests may still use a hidden binding by providing `bindingRef`.

The response is filtered for the authenticated requester. A template is readable
only when the requester is allowed by `DebugSessionTemplate.spec.allowed` or by
at least one active matching `DebugSessionClusterBinding.spec.allowed`. Cluster
and `bindingOptions` entries are returned only for direct template or binding
paths the requester can use at session creation time. Restricted scheduling
options are omitted.

`clusters[].extraDeployVariables` and each `clusters[].bindingOptions[].extraDeployVariables`
contain the effective variable definitions for that selection. Each definition
has a `name`, `inputType`, optional `options` (`value`, `displayName`, `disabled`, and `allowedGroups`), `validation`, `required`, and `default`, using the template
variable schema. Bindings can narrow option sets and validation bounds, add
validation patterns, require or disable variables, and set valid defaults;
they cannot widen the template policy. Definitions unavailable to the requester,
including disabled variables, are filtered out. An explicit empty array `[]`
means this selection exposes no variables; clients must not fall back to the
template variable list. A selected binding option's list takes precedence over
the cluster's primary list.

Send chosen values in `POST /api/debugSessions` as `extraDeployValues`, an object
mapping variable names to JSON values. Select a specific binding using the
request string `bindingRef: "namespace/name"` (the discovery response reference
is an object). For example:

```json
{"templateRef":"network-debug","cluster":"production-eu","bindingRef":"breakglass/sre-access","extraDeployValues":{"mode":"safe"}}
```

Omitted explicit binding defaults are applied and validated consistently by the
API and controller. Disabled values are rejected as inputs and excluded from
rendering, including stored direct-CR values. A value equal to the effective
binding default has the same group-validation treatment as omission; other
values require the variable's and option's group permissions. The approved
policy and binding are captured for activation and retries. Internal original
variable-policy recovery data is not included in session REST responses.

**Response (200 OK):**

```json
{
  "templateName": "network-debug",
  "templateDisplayName": "Network Debug Access",
  "clusters": [
    {
      "name": "production-eu",
      "displayName": "Production EU",
      "environment": "production",
      "location": "Frankfurt",
      "bindingRef": {
        "name": "sre-production-binding",
        "namespace": "breakglass",
        "displayName": "SRE Production Access"
      },
      "motd": {
        "message": "Purpose: SRE production network checks.\nTerminate: end the session in the UI.",
        "runbookURL": "https://runbooks.example.com/debug#sre-production"
      },
      "constraints": {
        "maxDuration": "2h",
        "defaultDuration": "30m",
        "maxRenewals": 2
      },
      "schedulingOptions": {
        "required": false,
        "options": [
          {
            "name": "any-worker",
            "displayName": "Any Worker Node",
            "description": "Deploy to any available worker node",
            "default": true
          }
        ]
      },
      "namespaceConstraints": {
        "defaultNamespace": "breakglass-debug",
        "allowUserNamespace": true,
        "allowedPatterns": ["breakglass-*", "debug-*"]
      },
      "impersonation": {
        "enabled": true,
        "serviceAccountRef": "breakglass/debug-deployer"
      },
      "approval": {
        "required": true,
        "approverGroups": ["security-leads"],
        "approverUsers": ["admin@example.com"],
        "canAutoApprove": false
      },
      "status": {
        "healthy": true,
        "lastChecked": "2024-01-15T10:30:00Z"
      }
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `templateName` | string | Template resource name |
| `templateDisplayName` | string | Human-readable template name |
| `clusters` | array | Available clusters with resolved constraints |
| `clusters[].name` | string | Cluster identifier |
| `clusters[].displayName` | string | Human-readable cluster name |
| `clusters[].environment` | string | Cluster environment (production, staging, etc.) |
| `clusters[].bindingRef` | object | Reference to the visible `DebugSessionClusterBinding` providing access |
| `clusters[].motd` | object | Effective message of the day (`message`, optional `runbookURL`): the primary binding's `spec.motd` when set, otherwise the template's; omitted when neither is set |
| `clusters[].bindingOptions[].motd` | object | Effective message of the day for that binding option, with the same precedence; a selected option's MOTD replaces the cluster's |
| `clusters[].constraints` | object | Resolved session constraints (from binding or template) |
| `clusters[].schedulingOptions` | object | Available scheduling options for node selection |
| `clusters[].namespaceConstraints` | object | Namespace restrictions and defaults |
| `clusters[].impersonation` | object | Impersonation configuration |
| `clusters[].approval` | object | Approval requirements |
| `clusters[].approval.required` | boolean | Whether the session requires approval |
| `clusters[].approval.approverGroups` | string[] | Groups that can approve sessions |
| `clusters[].approval.approverUsers` | string[] | Individual users that can approve sessions; matched against username and email claims |
| `clusters[].approval.canAutoApprove` | boolean | Whether the requesting user qualifies for auto-approval |
| `clusters[].status` | object | Cluster health status |

**Error Responses:**

- `404 Not Found`: Template does not exist
- `401 Unauthorized`: Missing or invalid authentication

### List Debug Pod Templates

```http
GET /api/debugSessions/podTemplates
```

**Response:**

```json
{
  "templates": [
    {
      "name": "workload-diagnostics",
      "displayName": "Workload Diagnostics",
      "description": "Bounded workload diagnostic tools",
      "containers": 1
    }
  ],
  "total": 1
}
```

### Get Debug Pod Template

```http
GET /api/debugSessions/podTemplates/:name
```

Returns full `DebugPodTemplate` CRD object.

---

## Kubectl Debug API

These endpoints provide kubectl-debug style operations for sessions in `kubectl-debug` or `hybrid` mode.

The request schemas below are the wire-compatible API contract in this release. They
are not an image, command, node, or security-profile approval mechanism. Providers
must expose only an administrator-authored operation profile (normally one of the
[utility images](./README.md#debug-utility-images), pinned by digest) and
validate the selected target before calling these endpoints. The API accepts some
caller-supplied fields for compatibility; an upstream deployment must not treat
those fields as an unrestricted debugging interface. See the [DebugSession authoring
guide](./debug-session-authoring.md) for the provider boundary and cleanup contract.

### Inject Ephemeral Container

```http
POST /api/debugSessions/:name/injectEphemeralContainer
```

Injects an ephemeral container into a running pod for live debugging without
restarting the pod. This is the only Breakglass-mediated ephemeral-container
path: the manager validates the authenticated session and policy and fences the
live session and target Pod UID immediately before the target update. It
persists a `Prepared` operation intent, including the target Pod UID and a
canonical digest of the complete submitted container request, before the
target update. The manager then records a terminal `Completed`, `Failed`, or
`Unknown` outcome. On restart, stale prepared intents are recovered by
comparing the exact Pod UID and request; ambiguous outcomes remain `Unknown`
for operator handling. Recovery leaves a prepared intent untouched for the
duration of the API mutation timeout so a slow in-flight request keeps ownership
of its outcome. Deterministic target `Forbidden`, `Invalid`, and `Conflict`
responses are recorded as `Failed`. Cleanup removes copied Pods while retaining
operation evidence; if the target `ClusterConfig` was deleted, cleanup retains
all inventories and operation states unchanged and returns a retryable error
for operator handling.
Direct writes to
`pods/ephemeralcontainers` through
the target cluster API are governed by target-cluster RBAC and are outside
Breakglass.

**Request body fields:**

Send the required fields `namespace`, `podName`, `containerName`, and `image`.
`command` and `securityContext` are optional wire fields. This reference omits
sample values intentionally: the provider must select the image, entrypoint, and
security context from its approved profile rather than accepting arbitrary values
from the caller.

For templates with `allowPrivileged: false`, template security-context
overrides are applied first; an effective omitted `allowPrivilegeEscalation`
is set to `false` except for Pods with `spec.os.name: windows`, where the field
is omitted because Kubernetes rejects it. An effective `true` is rejected.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `namespace` | string | Yes | Target pod's namespace |
| `podName` | string | Yes | Target pod's name |
| `containerName` | string | Yes | Name for the ephemeral container |
| `image` | string | Yes | Provider-selected image; the resolved template validates its allowlist and, when configured, requires an `@sha256:` digest |
| `command` | string[] | No | Provider-selected command; an upstream deployment must not expose this as unrestricted caller input |
| `securityContext` | object | No | Provider-selected security context; capabilities, privileged mode, and non-root requirements are checked against the resolved template |

**Response (200 OK):**

```json
{
  "message": "ephemeral container injected successfully",
  "pod": "my-app-pod-xyz",
  "namespace": "default",
  "container": "debug"
}
```

**Error Responses:**
- `400 Bad Request` - Invalid request or ephemeral containers not enabled
- `403 Forbidden` - Session not active or namespace not allowed
- `404 Not Found` - Session or target pod not found

### Create Pod Copy

```http
POST /api/debugSessions/:name/createPodCopy
```

Creates a copy of an existing pod for debugging. The original pod is not modified.
The configured `podCopy.targetNamespace` must equal the source pod namespace.
The default target `debug-copies` permits only copies of pods in that namespace;
other requests return 403 rather than being redirected.

**Request body fields:**

Send `namespace` and `podName`. `debugImage` is an optional compatibility field;
the provider should omit it unless the selected, administrator-authored copy
profile explicitly requires it. The current handler does not apply the ephemeral
container image allowlist to this field, so callers must not be allowed to choose
it directly. The copied pod uses the source pod specification and, when
`debugImage` is supplied, adds a debugger container with the fixed `sleep
infinity` command.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `namespace` | string | Yes | Target pod's namespace |
| `podName` | string | Yes | Target pod's name |
| `debugImage` | string | No | Optional provider-selected debugger image; not a general image replacement or caller-controlled profile |

**Response (200 OK):**

```json
{
  "message": "pod copy created successfully",
  "copyName": "my-app-pod-xyz-debug-abc123",
  "copyNamespace": "default",
  "originalPod": "my-app-pod-xyz",
  "originalNamespace": "default"
}
```

**Error Responses:**
- `400 Bad Request` - Invalid request or pod copy not enabled
- `403 Forbidden` - Session not active, namespace not allowed, or copy target differs from source namespace
- `404 Not Found` - Session or target pod not found

### Create Node Debug Pod

```http
POST /api/debugSessions/:name/createNodeDebugPod
```

Creates a privileged debug pod on a specific node for node-level debugging. The
operation is intentionally high risk: the implementation uses host namespaces and
a read-write `/host` host-path, and its debugger container is privileged. Expose it
only through a separately approved node-maintenance or artifact-collection profile
with the required admission policy and short expiry.

**Request body fields:**

Send the required `nodeName` field. This reference does not provide a concrete
node value: the provider must resolve the target from an approved maintenance
workflow and the resolved template's node selector. It must not turn this field
into arbitrary caller-selected node access.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `nodeName` | string | Yes | Target node's name |

**Response (200 OK):**

```json
{
  "message": "node debug pod created successfully",
  "podName": "node-debug-worker-node-1-abc123",
  "namespace": "breakglass-debug",
  "node": "worker-node-1"
}
```

**Error Responses:**
- `400 Bad Request` - Invalid request or node debug not enabled
- `403 Forbidden` - Session not active or node not allowed
- `404 Not Found` - Session or target node not found

---

## Related Resources

- [ClusterConfig](./cluster-config.md) - Cluster configuration
- [BreakglassEscalation](./breakglass-escalation.md) - Escalation policies
- [BreakglassSession](./breakglass-session.md) - Session management
- [Debug Session](./debug-session.md) - Debug session feature guide
- [Webhook Setup](./webhook-setup.md) - Authorization webhook configuration

### Debug-session binding selection and cluster selectors

The create-session UI submits the selected visible binding reference even when only one binding is offered. Hidden bindings remain excluded from discovery results but can still be selected explicitly through the API with `bindingRef: "namespace/name"`.

A template's `allowed.clusters` patterns and `allowed.clusterSelector` are alternative direct grants: either may match a cluster. Discovery, admission, and controller activation use the same matching rule; selectors are evaluated against the uniquely resolved, ready ClusterConfig's labels. Existing requester restrictions still apply. A binding selected with `templateSelector` retains compatible template matches when another matching template has incompatible variable constraints. An explicit incompatible `templateRef`, or a selector with only incompatible matches, remains an error.

Session list items include the server-computed `isRequester` ownership flag and
`approvedByMe`. The single-session detail endpoint also includes full
`approvalMeta` with approval permissions. Clients should use these fields for
ownership actions and filters; OIDC usernames may be derived from custom claims
or CEL expressions and need not be email addresses.
