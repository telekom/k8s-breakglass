# Security Best Practices

This document covers security considerations and best practices for deploying and operating the breakglass controller.

## Administrative and requester trust boundaries

Ordinary users request and approve sessions through the authenticated REST API.
The API derives their identity from verified tokens and applies requester,
approver, and session policies. Kubernetes RBAC is a separate boundary:
permission to create or modify session CRs or their status is privileged
controller or automation authority. Admission accepts a new `BreakglassSession`
or `DebugSession` only from the breakglass service identity (resolved with a
`SelfSubjectReview` when the webhooks start), from members of `system:masters`,
or from a principal that RBAC grants the custom `set-requester` verb on the
session resource (checked with a `SubjectAccessReview`, so `cluster-admin`
qualifies). Plain `create` permission is rejected, because requester fields
such as `spec.user`, `spec.requestedBy` and `spec.userGroups` are supplied by
the creator and cannot be trusted. When the API and webhooks run as separate
deployments with different service accounts, grant the API's service account
`set-requester` on `breakglasssessions` and `debugsessions`:

```yaml
- apiGroups: ["breakglass.t-caas.telekom.com"]
  resources: ["breakglasssessions", "debugsessions"]
  verbs: ["create", "set-requester"]
```

Do not grant session CR write permissions or `set-requester` to ordinary REST
users as an alternative way to request access.

Writers of `IdentityProvider`, `ClusterConfig`, `MailProvider`, `AuditConfig`,
`DebugSessionTemplate`, `DebugPodTemplate`, bindings, and credential Secrets
control administrative policy. Selecting endpoints, service accounts, and
reviewed workload templates is intentional authority. Restrict these writes
with Kubernetes RBAC, and scope controller credentials to the resources they
need. This does not remove validation requirements or narrower constraints
promised by a policy. See [debug session authoring](debug-session-authoring.md).

Development exceptions are specific to each subsystem. Explicit SMTP or Kafka
TLS bypass options are unsafe on untrusted networks; they are not production
recommendations. The API OIDC verifier and OIDC proxy reject IDP
`insecureSkipVerify`; configure a certificate authority instead. See
[mail providers](mail-provider.md), [audit configuration](audit-config.md), and
[OIDC proxy configuration](configuration-reference.md).

## Rate Limiting

The breakglass API includes **built-in rate limiting** (per-IP, and for some endpoints per-user when authenticated). In production environments, you may still want additional rate limiting at the infrastructure level (ingress/API gateway) to prevent:

- **Denial of Service (DoS)** - Prevents attackers from overwhelming the API with requests
- **Brute Force Attacks** - Limits session request/approval attempts
- **Resource Exhaustion** - Prevents excessive Kubernetes resource creation

### Recommended Approaches

#### Built-in API rate limiting (default)

The API applies rate limiting in-process:

- Public API endpoints: differentiated unauthenticated (per-IP) vs authenticated (per-user) limits
- SAR webhook endpoint: much higher per-IP limits (Kubernetes calls this very frequently)

If you need to tune these limits beyond the defaults, prefer applying ingress/API-gateway limits. (The built-in defaults are defined in code under `pkg/ratelimit/`.)

> **⚠️ Security Warning: Trusted Proxies and Rate Limiter IP Spoofing**
>
> The built-in rate limiter uses Gin's `ClientIP()` function to identify clients, which reads the
> `X-Forwarded-For` header when `trustedProxies` is configured. This creates a **critical security
> consideration**:
>
> - **Without `trustedProxies`**: Rate limiting uses the direct connection IP. This is secure but may
>   rate-limit your ingress/proxy instead of individual clients.
> - **With `trustedProxies` misconfigured**: If an attacker's IP is in the trusted range, or if requests
>   bypass your trusted proxies, attackers can **spoof the `X-Forwarded-For` header** to bypass rate
>   limits entirely by sending different fake IPs with each request.
>
> **Best Practices:**
> 1. **Only add IPs/CIDRs of proxies you fully control** (your ingress controllers, load balancers).
> 2. **Never trust public or untrusted network ranges** in `trustedProxies`.
> 3. **Use network policies** to ensure the breakglass API pod only accepts traffic from your ingress.
> 4. **Consider defense in depth** - add rate limiting at the ingress layer (see below) where the real
>    client IP is known.
>
> See [configuration-reference.md](./configuration-reference.md#trustedproxies-optional) for trusted proxy
> configuration details.

#### 1. Ingress Rate Limiting (Recommended)

Configure rate limiting on your ingress controller:

**nginx-ingress:**

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: breakglass-ingress
  annotations:
    # Limit to 10 requests per second per IP
    nginx.ingress.kubernetes.io/limit-rps: "10"
    # Burst limit
    nginx.ingress.kubernetes.io/limit-burst-multiplier: "5"
    # Connections per IP
    nginx.ingress.kubernetes.io/limit-connections: "5"
spec:
  rules:
    - host: breakglass.example.com
      http:
        paths:
          - path: /api
            pathType: Prefix
            backend:
              service:
                name: breakglass
                port:
                  number: 8080
```

**Traefik:**

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: breakglass-ratelimit
spec:
  rateLimit:
    average: 10
    burst: 50
    period: 1s
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: breakglass
spec:
  routes:
    - match: Host(`breakglass.example.com`) && PathPrefix(`/api`)
      kind: Rule
      middlewares:
        - name: breakglass-ratelimit
      services:
        - name: breakglass
          port: 8080
```

#### 2. Service Mesh Rate Limiting

If using Istio or similar service mesh:

```yaml
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: breakglass-ratelimit
spec:
  workloadSelector:
    labels:
      app: breakglass
  configPatches:
    - applyTo: HTTP_FILTER
      match:
        context: SIDECAR_INBOUND
        listener:
          filterChain:
            filter:
              name: envoy.filters.network.http_connection_manager
              subFilter:
                name: envoy.filters.http.router
      patch:
        operation: INSERT_BEFORE
        value:
          name: envoy.filters.http.local_ratelimit
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
            stat_prefix: http_local_rate_limiter
            token_bucket:
              max_tokens: 100
              tokens_per_fill: 10
              fill_interval: 1s
```

#### 3. API Gateway Rate Limiting

## Authentication Token Handling

The API validates JWTs using an **explicit allowlist of signing algorithms** (RS/PS/ES families). This helps prevent algorithm-confusion attacks if an IdP ever misconfigures supported algorithms.

To reduce accidental credential exposure, the API middleware **strips the Authorization header** after extracting token data, so downstream logs or error handlers do not emit bearer tokens.

Debug-level log statements redact sensitive data to prevent accidental exposure when verbose logging is enabled:

- JWT group memberships (`rawTokenGroups`) are omitted from all log output; only the count is logged
- Session approval tokens (the `?token=` query parameter) are redacted in request-path logs by recording only their length (`tokenLen`), and token metadata authorization helpers receive a redacted session name before emitting downstream authorization logs. Token metadata validation also requires the caller to be the requester, an authorized approver, or a historical approver before returning session state.
- OIDC group names from the token claims are logged as `[REDACTED]` in the enriched request logger

### Issuer Validation (SEC-003)

Before routing a JWT to a JWKS endpoint, the middleware validates the `iss` claim extracted from the unverified token:

- Must be a well-formed HTTPS URL (non-HTTPS schemes like `http://`, `file://`, or `javascript:` are rejected)
- Must not exceed 512 characters
- Must have a non-empty host component
- Must not include query strings, URL fragments, or userinfo (for example, `https://idp.example.com?x=1`, `https://idp.example.com/#foo`, and `https://user@idp.example.com` are all rejected)

This prevents an attacker from using a crafted issuer to trigger SSRF-like JWKS fetches to arbitrary endpoints.

### JWKS Fetch Rate Limiting (SEC-004)

The system enforces a per-issuer cooldown (`10s` minimum interval) on the initial JWKS client load. This reduces repeated startup or misconfiguration-related fetches for the same issuer and limits tight retry loops against the OIDC provider.

Subsequent JWKS refreshes (including those triggered by unknown `kid` values) are handled by the underlying JWKS client library and are not subject to this additional cooldown. You should still configure network-level and IdP-side protections (for example, rate limits) for JWKS endpoints.

These protections are in addition to the existing LRU cache for JWKS key sets.

### OIDC Proxy Egress Controls

The API exposes an **unauthenticated** OIDC proxy at `GET|POST /api/oidc/authority/*proxyPath`. It exists so the browser can fetch discovery and JWKS documents through the server origin instead of having to trust the IdP certificate directly. Because it is unauthenticated and performs server-side outbound requests, it is an SSRF-sensitive boundary and is defended in depth:

- **Path allowlist** — only well-known OIDC endpoints are proxied; absolute URLs, `..`, backslashes, and encoded traversal are rejected.
- **Authority allowlist** — the target authority must match a configured `IdentityProvider` authority by **exact string equality**. An attacker-supplied `X-OIDC-Authority` header for an unknown host is rejected with `403`.
- **Host pinning** — the resolved target URL is rejected if its scheme or host differs from the selected authority.
- **No redirect following** — the HTTP client refuses upstream `30x` responses. Only the *first* hop is validated against the authority allowlist, so following a redirect would let a trusted-but-redirecting IdP steer a server-side request to an arbitrary host. The `30x` status is relayed to the caller, but `Location` and `Set-Cookie` are stripped by the response-header allowlist.
- **Response size cap** — the relayed body is capped at 1 MiB. Real discovery documents are a few KiB and even a large JWKS stays well under 256 KiB, so this leaves ample headroom while removing an unbounded-copy DoS vector. A truncated response is logged at `Error` level and counted as `response_too_large`. A body of *exactly* 1 MiB is relayed in full and reported as a success: hitting the limit is only treated as truncation if the upstream body actually continues past it.
- **No credential relay** — `Authorization` and `Cookie` are never forwarded upstream.

**Always configure an `https://` authority.** A plaintext `http://` authority gives the outbound first hop no CA policy and no server identity check, so DNS or on-path control of the authority hostname becomes a full SSRF primitive with *no redirect involved* — the redirect refusal cannot help. The `IdentityProvider` CRD enforces `^https://.+` for `spec.oidc.authority` and `spec.keycloak.baseURL`; only legacy file-based configuration can reach the plaintext path, and doing so logs a loud `oidc_proxy_insecure_http_authority` warning and reports `breakglass_oidc_proxy_tls_mode{mode="http"} 1`.

> `server.allowOIDCProxyRedirects: true` restores redirect following for a non-conforming IdP. This re-enables the SSRF path described above and logs a warning at startup. Leave it unset unless you have verified the redirect targets are trusted.

### Audience Validation (SEC-005)

Every `IdentityProvider` CRD must set `spec.oidc.expectedAudience`. The middleware validates the JWT `aud` claim against that value. This prevents token reuse from other services that share the same OIDC provider — a common cross-service token confusion attack.

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
spec:
  oidc:
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
```

This requires a matching audience protocol mapper in your identity provider (e.g., Keycloak) that adds the expected value to the `aud` claim in issued tokens. Existing `IdentityProvider` resources created before this requirement must be updated with `spec.oidc.expectedAudience` before applying the new CRD or rolling out the new controller.

### Token Storage in the Browser

The browser frontend uses `sessionStorage` through `oidc-client-ts` by default.
Development builds may explicitly opt into persistent `localStorage` storage;
that mode is warned about because browser scripts can read it. Production builds
use `sessionStorage` or an in-memory fallback when browser storage is
unavailable, reset a stale persistent preference, and make a best-effort purge
of legacy localStorage OIDC artifacts, including IDP name hints used for
reauthentication. Access tokens remain readable by same-origin JavaScript and
are explicitly attached as Bearer tokens to API requests. Session storage limits
persistence and prevents other origins from reading it; it does not protect
tokens from compromised same-origin scripts. Browser-local cached runtime
configuration is bootstrap state, not the server's issuer authorization policy.

CSP restricts script sources and reduces injection opportunities, but cannot
guarantee that every XSS payload is blocked. Keep access tokens short-lived
(for example, 5–15 minutes), constrain their audience, and avoid logging token
objects or authenticated HTTP request configurations. Bearer authentication
avoids the automatic cookie credential attachment that enables conventional
cookie-based CSRF; it does not remove XSS or other request-forgery risks.

An `httpOnly` cookie design would require a server-side session or
Backend-for-Frontend layer with its own CSRF protection. That is a different
architecture, not a configuration switch in this SPA. The development mock API
uses synthetic records and does not exercise production authentication; see
[the frontend development guide](../frontend/README.md).

If using an API gateway (Kong, Ambassador, etc.), configure rate limiting there.

### Recommended Rate Limits

| Endpoint Pattern | Recommended Limit | Rationale |
|-----------------|-------------------|-----------|
| `POST /api/sessions` | 5/minute per user | Prevent session request spam |
| `PUT /api/sessions/*` | 10/minute per user | Allow reasonable approval flow |
| `GET /api/*` | 100/minute per user | Support UI refresh |
| `POST /api/debug-sessions` | 3/minute per user | Debug sessions are resource-intensive |

## Input Sanitization

The breakglass API automatically sanitizes user-provided text fields to prevent injection attacks:

### Sanitized Fields

- **Session reason** - Sanitized on creation
- **Approval/rejection reason** - Sanitized before storage
- **Debug session reason** - Sanitized on creation

### Sanitization Rules

The following patterns are stripped from text fields:

- HTML tags (`<script>`, `<iframe>`, `<svg>`, etc.)
- JavaScript handlers (`onerror=`, `onclick=`, etc.)
- Protocol handlers (`javascript:`, `data:text/html`, etc.)
- Template injection markers (`<?php`, `<%`, etc.)
- HTML comments (`<!--`, `-->`)

**Note:** Content after a dangerous pattern is also removed to prevent bypasses.

## Authentication

### OIDC Best Practices

1. **Use short-lived tokens** - Configure your IDP to issue tokens with 5-15 minute expiry
2. **Disable UI refresh tokens** - Do not issue `offline_access` or refresh tokens for breakglass UI sessions; use short access-token lifetimes and require explicit re-authentication instead
3. **Keep session monitoring on** (`frontend.monitorSession`, default) - The UI signs out when the identity provider session ends. Where the browser blocks third-party cookies, the access token lifetime is the upper bound of the UI session. See [Configuration Reference](configuration-reference.md#monitorsession-optional).
4. **Validate audiences** - Ensure tokens are issued for the breakglass client
5. **Use HTTPS** - Always use TLS for OIDC communication
6. **Keep `hardenedIDPHints` enabled** (default) - Prevents disclosure of configured identity provider names and URLs in webhook error messages. See [Configuration Reference](configuration-reference.md#hardenedidphints-optional) for details.

### Multi-Cluster OIDC Service Account

When using OIDC authentication for spoke cluster connections (via `ClusterConfig.spec.oidcAuth`), the breakglass manager's OIDC identity has elevated permissions on spoke clusters:

| Permission | Resources | Security Implication |
|------------|-----------|---------------------|
| Impersonation | users, groups | Can impersonate `system:auth-checker` for RBAC checks |
| Read | namespaces, nodes | Cluster-wide visibility |
| Full control | pods, deployments, daemonsets | Can create/delete workloads in any namespace |
| Full control | secrets, configmaps | Can read/write secrets in any namespace |

**Recommendations:**

1. **Audit the OIDC identity** - Enable Kubernetes audit logging and monitor operations by the OIDC identity
2. **Rotate credentials regularly** - Change the OIDC client secret periodically
3. **Restrict debug session namespaces** - If possible, limit `DebugSessionTemplate.targetNamespace` to specific namespaces and use RoleBindings instead of ClusterRoleBindings
4. **Monitor for abuse** - Set up alerts for unexpected resource creation by the OIDC identity
5. **Exclude from webhook** - Always add the OIDC identity to webhook matchConditions to prevent recursive calls. See [Preventing Recursive Webhook Calls](webhook-setup.md#preventing-recursive-webhook-calls)

For the complete RBAC setup, see [RBAC Requirements for OIDC Authentication](cluster-config.md#rbac-requirements-for-oidc-authentication).

### Group Membership

1. **Use group claims** - Prefer group-based authorization over user-based
2. **Minimize group scope** - Request only necessary group claims
3. **Regular audits** - Periodically review group memberships in your IDP
4. **Reject escalated groups on target clusters** - Configure every target API server to refuse IdP tokens that already carry any configured escalated group (every `escalatedGroup`, for example groups with a `breakglass:` prefix), a `system:` group or a `system:` username; see [Reject escalated groups from the identity provider](webhook-setup.md#reject-escalated-groups-from-the-identity-provider)

## Network Security

### Ingress and Reverse Proxy

When deploying behind an ingress controller, configure trusted proxies to ensure:

- Correct client IP identification for rate limiting
- HSTS header is set based on `X-Forwarded-Proto`
- Accurate logging of client addresses

```yaml
server:
  trustedProxies:
    - 10.0.0.0/8      # Kubernetes pod network
    - 172.16.0.0/12   # Private networks
```

**See [Ingress Configuration](ingress-configuration.md) for complete ingress setup.**

### TLS Configuration

```yaml
# Recommended TLS settings
server:
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key
```

For webhook endpoints, the controller automatically generates TLS certificates. See [Webhook Setup](webhook-setup.md).

To require client certificates (mutual TLS) on the breakglass server, set
`server.clientAuth: require` and `server.clientCAFile`. The default `none`
keeps today's behaviour. See
[`clientAuth`](configuration-reference.md#clientauth-optional) for the modes and
the clients that need a certificate under `require`.

### Network Policies

Restrict network access to the breakglass pods. The SAR authorization webhook (`/breakglass/webhook/authorize/:cluster_name`) is intentionally unauthenticated — see [SAR Authorization Webhook](#sar-authorization-webhook-design-decision) below for details. Use a NetworkPolicy to ensure only the Kubernetes API server can reach the webhook port. Alternatively, serve it on the [dedicated mTLS listener](webhook-setup.md#dedicated-mtls-listener) (`server.webhook`), which requires a per-cluster kube-apiserver client certificate.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: breakglass-policy
spec:
  podSelector:
    matchLabels:
      app: breakglass
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-nginx
      ports:
        - port: 8080
    # Allow Kubernetes API server to reach the SAR webhook (served by Gin API)
    - from:
        - ipBlock:
            cidr: <API_SERVER_CIDR>  # Replace with your API server IP range
      ports:
        - port: 8080  # SAR webhook via Gin API port
  egress:
    - to:
        - namespaceSelector: {}
      ports:
        - port: 443 # HTTPS to API servers
        - port: 6443 # Kubernetes API
```

### SAR Authorization Webhook (Design Decision)

The SAR handler accepts Kubernetes
[SubjectAccessReview](https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access)
requests without authenticating the HTTP caller. It is exposed on the shared
Gin API listener (default port 8080) at both
`/breakglass/webhook/authorize/:cluster_name` and
`/api/breakglass/webhook/authorize/:cluster_name`. The admission webhook listener
on port 9443 is separate. Rate limiting reduces abuse but does not authenticate
SAR callers.

The SAR body contains asserted user and group identities. Only the API server
or another explicitly trusted caller should reach these routes. A direct call
returns an authorization decision, not Kubernetes permissions or credentials,
but can disclose decisions and affect activity tracking, counters, and logs.
The [Kubernetes webhook protocol](https://kubernetes.io/docs/reference/access-authn-authz/webhook/) can use transport authentication; the built-in
Gin handler does not validate a configured kubeconfig bearer token or client
certificate. A validating gateway or proxy must provide that protection when
required; see [webhook setup](webhook-setup.md#transport-authentication).

Restrict direct pod access with NetworkPolicy and protect **both route aliases**
at any ingress or gateway. Allowing ingress-controller pods through a
NetworkPolicy does not authenticate public callers of `/api/*`. Deny public
routing to the SAR paths or require authentication at a trusted gateway.
Kubernetes audit logs cover requests processed by the API server; use service
and gateway logging to observe direct HTTP calls as well.

### Build Info Endpoint

The `/api/debug/buildinfo` endpoint exposes only the application version and build date. Infrastructure details (Go version, OS/architecture, commit hash) are omitted from the public response to prevent reconnaissance.

If full build metadata is needed for debugging, check the controller logs at startup (which include version, commit, and build date) or inspect the compiled binary's `-ldflags` values.

## Audit Logging

Enable audit logging to track all privilege escalation events:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: AuditConfig
metadata:
  name: default
spec:
  enabled: true
  verbosity: Detailed
```

See [Audit Configuration](audit-config.md) for details.

## Session Security

### ExtraDeployVariables Access Control

The `allowedGroups` field on ExtraDeployVariables enables fine-grained access control:

#### Variable-Level Restrictions

Restrict entire variables to specific groups:

```yaml
extraDeployVariables:
  - name: hostNetwork
    displayName: "Host Network Mode"
    inputType: boolean
    allowedGroups:  # Only these groups can set this variable
      - platform_poweruser
      - infrastructure-admin
```

Users not in allowed groups will receive a `403 Forbidden` error when trying to use this variable.

#### Option-Level Restrictions  

Restrict specific options within select/multiSelect variables:

```yaml
extraDeployVariables:
  - name: accessLevel
    inputType: select
    options:
      - value: "readonly"
        displayName: "Read-Only"  # Available to all
      - value: "privileged"
        displayName: "Privileged Access"
        allowedGroups:  # Only available to admins
          - infrastructure-admin
          - platform_emergency
```

This enables a single template to serve multiple personas with different capability levels.

#### Enforcement

- **Frontend**: Shows only options the user can select
- **API**: Validates user groups server-side and rejects unauthorized selections with clear error messages
- **Webhooks**: Validate resource shape and configured values. Direct CR writes are privileged; admission must not be treated as authenticating the declared requester or replacing REST group authorization.

### Duration Limits

1. **Set maximum duration** - Configure `maxValidFor` on escalations
2. **Use approval timeouts** - Set `approvalTimeout` to auto-expire pending requests
3. **Enable cleanup** - Ensure the cleanup task is running to remove expired sessions

### Approval Requirements

1. **Require approvers** - Always configure approver groups
2. **Prevent self-approval** - The system automatically prevents users from approving their own requests
3. **Multi-person approval** - Consider requiring multiple approvers for sensitive escalations

### Approver Group Verification and the Unverified-Groups Fallback

Approval authorization normally resolves the approver's groups **on the target spoke cluster** (via `SelfSubjectReview` under impersonation), not from the caller's JWT. Cluster-verified groups are strictly stronger evidence than JWT claims.

When that spoke-side lookup fails (spoke unreachable, credentials expired, RBAC changed), breakglass does **not** hard-fail. This is deliberate and reflects an asymmetric failure model: a wrong *deny* locks operators out of production during exactly the kind of incident breakglass exists to resolve, which is generally worse than a wrong *allow* that is fully attributed and alertable. Instead the lookup failure is treated as "**no verified groups**" and the decision falls through to the pre-existing, explicitly scoped request-context (JWT-claim) group fallback:

- If the caller would have been authorized on verified groups anyway, the outcome is unchanged.
- If the caller has no matching group in either source, they are denied as before.
- If the JWT-claim groups are **load-bearing** for an allow, the approval is granted but recorded as based on unverified evidence.

Every lookup failure is observable, so the fallback is never silent:

| Signal | Meaning |
|---|---|
| `breakglass_approval_group_lookup_failures_total{cluster}` | A spoke-side approver group lookup failed. At least one approval lost its verified basis. |
| `breakglass_approval_unverified_group_decisions_total{cluster}` | An approval was **granted** on unverified JWT-claim groups. Security-relevant subset of the above. |
| `session.approval_unverified_groups` audit event | Per-decision record (severity `warning`, classified as sensitive) with approver, cluster, matched group, and identity provider. |
| `Error`-level log | The underlying lookup error with cluster context, emitted on every failure. |

**Recommendations:**

1. **Alert on `breakglass_approval_unverified_group_decisions_total`** — any non-zero rate means approvals are being granted on weaker evidence and warrants review of both the approvals and the spoke connectivity.
2. **Alert on `breakglass_approval_group_lookup_failures_total`** as an availability signal — it is the leading indicator for the above.
3. **Review the `session.approval_unverified_groups` audit trail** after any spoke outage.
4. **Keep spoke credentials healthy** — the fallback is a safety net for incidents, not a supported steady state.

### Approval Before the First Approver Group Sync

Approver group members are synced from the identity provider into
`status.approverGroupMembers` every `--escalation-status-update-interval`
(default 10m). Until a group's first successful sync, approval falls back to
the approver's cluster or token groups. With the recommended Keycloak mapper
setting `full.path=false`, a member of a nested group such as `/x/admins`
carries the same `admins` claim as a member of the top-level `admins`, so
during that window anyone who can create a same-named subgroup can approve.
After the sync, such ambiguous groups are denied.

Enable `--require-synced-approver-groups` to deny approval through a group
until it has been synced (HTTP `403`, logged as
`Approval by an unsynced approver group denied (--require-synced-approver-groups)`). This closes the
window at the cost of possible lockout until the first sync succeeds, so only
enable it when group sync is configured and healthy for every approver
identity provider. Also restrict who can create groups in the identity
provider. See [Approval before the first group sync](breakglass-escalation.md#approval-before-the-first-group-sync).

## Reserved debug-session labels

Debug pods carry labels and annotations with the prefixes
`breakglass.telekom.com/debug-session` (for example `debug-session` and
`debug-session-uid`) and `breakglass.telekom.com/ephemeral.`. Runtime-security
integrations key on them: Falco exceptions and Tetragon policies relax their
rules for debug sessions, and session recording attributes activity to the
session named there. Kubernetes does not protect label keys, so without an
extra policy anyone who may create or edit a pod can set these keys on their
own pod. That pod then passes as a debug session: it gets the relaxed
runtime rules and its activity is attributed to a session that never
approved it. Removing the label from a real debug pod would hide it from the
same tools.

The optional component `config/components/runtime-label-reservation` closes
this. Its ValidatingAdmissionPolicy denies every create or update that adds,
changes or removes a reserved key, unless the request comes from the
breakglass controller. It covers:

- Pods, including the `pods/status` and `pods/ephemeralcontainers`
  subresources, and Pod bindings (`pods/binding`, `bindings`), whose
  annotations the API server copies onto the Pod;
- the pod templates of Deployments, ReplicaSets, StatefulSets, DaemonSets,
  Jobs, CronJobs and ReplicationControllers, and the templates that
  ControllerRevisions store for StatefulSets and DaemonSets (a StatefulSet
  creates Pods from its current revision, so a forged revision would
  otherwise launder the keys through the exempt StatefulSet controller).

The MOTD hook annotation `breakglass.t-caas.telekom.com/motd-profile` is
reserved in the same places: it is projected into a file that interactive
shells in the debug Pod source, so whoever could edit it could run code in
the participants' shells without exec rights.

A marked Pod must also not outlive its session through a long grace period:
a debug container that ignores SIGTERM keeps running until the grace period
ends, and a later delete without one does not shorten it. Non-exempt deletes
of a marked Pod may therefore not set `gracePeriodSeconds` above the Pod's
`terminationGracePeriodSeconds`. An Eviction does not go through Pod DELETE
admission and does not carry the Pod's labels, so the policy cannot check it.
The controller closes that gap instead, with or without the policy. On every
cleanup attempt that reaches the target cluster it finds the session's Pods:
those the session status records as deployed Pods (read by name and matched
by UID), and those that descend from a tracked workload (Deployment,
ReplicaSet, ReplicationController, StatefulSet, DaemonSet, Job or CronJob)
through controller references (other owner references, which anyone who may
create a Pod can add, are ignored). Labels play no part,
so stripping them hides nothing. Application Pods a session only injected an
ephemeral container into, and resources an auxiliary template retains with
`deleteAfter: false` (and their Pods), are left alone. Before it deletes any owner, it records these Pods in the
session status, so a restart cannot lose the ones it could only find through
their owners, and it shortens any pending deletion to the Pod's own
`terminationGracePeriodSeconds` with a UID precondition. It also records the
ReplicaSets and Jobs between a workload and its Pods, already while the
session is active, so their Pods stay discoverable after the garbage
collector removes them (for example when a workload is deleted before
cleanup). Workloads that the auxiliary and pod-template cleanup track are
followed the same way. After the owners are
deleted it looks again, for Pods created or evicted in the meantime, and
keeps a deleted owner tracked while its dependents are torn down; an owner
whose delete failed, or whose dependents are held more than two minutes past
their deletion (for example by a finalizer), is a `CleanupFailed` residual,
also once its Pods are gone. A copied Pod is handed
over to the same tracking when the kubectl-debug cleanup deletes it.

Cleanup completes only once every tracked Pod is gone: NotFound, or replaced
by an object with another UID; terminating is not gone. While the Pods
terminate within their deadline, cleanup is in progress, not failed:
`CleanupFailed` is `False` with reason `CleanupInProgress` (or
`CleanupRecovering` after an earlier failure), no
`debug_session.cleanup_failed` event is emitted, `cleanup_recovered` is
emitted only once the inventory is empty, and cleanup is retried every second, shortening a pending deletion
again each time. A Pod still terminating two minutes after its shortened
deletion deadline is force-deleted with a zero grace period, but only if its
Node is Ready; either way it is recorded on `CleanupFailed`, with the normal
backoff and audit. On a Node that is NotReady, Unknown or gone a force delete
would only remove the API object while the kubelet may keep the containers
running, so the Pod stays a residual and the cleanup error names it as
`node-unreachable: <node>`. Fence, drain or reboot such a node; cleanup
completes once the Pod is really gone. Cleanup records at most 256 Pods per
session. Beyond that it still deletes the owners and shortens every pending
deletion, but fails closed: it keeps the inventory, reports `CleanupFailed`
with a "pod tracking capacity exceeded" error, and completes only once a
sweep finds the Pods gone. If any step
fails, cleanup keeps its inventory and retries.

`--disable-debug-session-pod-grace-enforcement`
(`BREAKGLASS_DISABLE_DEBUG_SESSION_POD_GRACE_ENFORCEMENT`) turns all of this
off; a marked Pod evicted or deleted with a long grace period can then keep
running after the session.

For the same reason, a Binding (which since Kubernetes 1.35 copies its labels
onto the Pod) may carry only the `topology.kubernetes.io/` and
`topology.k8s.io/` labels that the PodTopologyLabelsAdmission plugin adds;
otherwise a binding creator could, for example, overwrite a pending debug
Pod's `pod-template-hash` so its ReplicaSet releases it. Custom schedulers
that set other Binding labels are denied while the policy is installed.

Debug workloads are Deployments, DaemonSets or Jobs, so their Pods are
created by the kube-controller-manager, not by the controller. The policy therefore also
exempts the kube-controller-manager users that copy a template into Pods
(`system:kube-controller-manager` and the `kube-system` controller
ServiceAccounts, including the garbage collector and the namespace
controller, which only delete). This is safe only because the templates themselves are
reserved: nobody but the controller can put a reserved key into a template
that the kube-controller-manager would copy. Other operators that create Pods
from their own custom resources are not exempt, so they cannot be used to
launder the keys.

Keeping the keys is not enough on its own: anyone allowed to edit a debug pod
or a debug Deployment could otherwise swap its image or command, or add an
ephemeral container, through the API and run their own code under the
genuine markers. The policy blocks these spec edits (see below); exec, attach
and port-forward are a separate path that it cannot block (see the
limitation further down). They could also
remove a marked ReplicaSet's owner reference, or change its labels so the
Deployment does not adopt it again; cleanup deletes the Deployment and the
detached ReplicaSet keeps creating marked Pods. On every Pod and workload
whose Pod or pod template carries a reserved key, the policy therefore also
freezes the pod spec, the owner references, the labels and the selector, and
refuses new finalizers (on the object and in its pod template, which the
workload controllers copy onto the Pods), for everyone except the exempt users, through the main
resource and its `status` subresource. Workload status itself is reserved for
the kube-controller-manager as well: a StatefulSet's `status.currentRevision`
selects the ControllerRevision its Pods are created from, and a partial
revision without metadata would inherit the reserved labels. For the same
reason nobody else may delete a marked ControllerRevision: the StatefulSet
controller looks its current revision up by name only, so a deleted revision
could be recreated under that name with a spec-only patch carrying another
image. A revision's data is raw JSON that the StatefulSet controller
decodes case-insensitively (`Spec`, or `spec` spelled with a Unicode long s,
both mean `spec`), so for revisions owned by a StatefulSet or adoptable by one
the policy also refuses any spelling of `spec`, `template`, `metadata`,
`labels` or `annotations` other than the exact ASCII one. A foreign finalizer would otherwise hold
a deleted debug workload while its Pods keep running; independently of the
policy, cleanup switches a delete that such a finalizer holds to Foreground, so
the garbage collector removes the Pods anyway. Orphaning deletes
of such workloads are denied too: deletes must set `propagationPolicy`
`Background` (the `kubectl delete` default) or `Foreground`, because Jobs and
ReplicationControllers orphan their Pods when no policy is given, and the
exempt garbage collector would carry out the orphaning. Scaling, kubelet status
updates, annotation edits and cascading deletes stay allowed, and so does
`kubectl rollout restart`: it only sets the unreserved
`kubectl.kubernetes.io/restartedAt` template annotation, so the new Pods run
the same spec under the same markers. `kubectl debug` against debug Pods is
denied. The `scale` subresource carries only a replica count, so scaling a
debug workload stays allowed and cannot change what its Pods run or how they
are marked.

**Limitation: exec, attach and port-forward.** `pods/exec`, `pods/attach` and
`pods/portforward` are CONNECT requests. Admission policies cannot see the
target Pod's labels on CONNECT, so this policy cannot stop them, and the
breakglass authorizer only grants extra rights to session participants; it
does not take away existing RBAC. Anyone whose RBAC allows exec into a marked
Pod (for example through the built-in `edit` or `admin` ClusterRoles in its
namespace) can therefore run commands there that runtime-security tools
attribute to the session. Run debug Pods in dedicated namespaces where no
identity other than the controller and the session's participants holds
`pods/exec`, `pods/attach` or `pods/portforward`, and audit the bindings
there regularly. The following script reads the RoleBindings in the debug
namespace, all ClusterRoleBindings and the Roles and ClusterRoles they
reference, and lists every subject whose rules allow exec, attach or
port-forward there. It counts wildcard verbs, resources and API groups, and
aggregated ClusterRoles such as `edit` and `admin` already contain their
aggregated rules. It aborts with an error if any list cannot be read:

```bash
#!/usr/bin/env bash
# Lists every subject whose RoleBinding (in the debug namespace) or
# ClusterRoleBinding grants exec, attach or port-forward on Pods there.
set -euo pipefail
ns=${1:-breakglass-debug}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() { # file, kubectl get arguments...
  local file=$1; shift
  kubectl get "$@" -o json >"$tmp/$file" || { echo "error: cannot list $*" >&2; exit 1; }
}
fetch rb.json rolebindings -n "$ns"
fetch roles.json roles -n "$ns"
fetch crb.json clusterrolebindings
fetch cr.json clusterroles
jq -nr --slurpfile rb "$tmp/rb.json" --slurpfile roles "$tmp/roles.json" \
  --slurpfile crb "$tmp/crb.json" --slurpfile cr "$tmp/cr.json" --arg ns "$ns" '
  # Rules that allow exec, attach or port-forward (get pods/exec: WebSocket exec
  # before Kubernetes 1.31). Wildcards count, including forms RBAC may not honour.
  def grants: [.rules[]? | select(
      any(.apiGroups[]?; . == "" or . == "*") and
      any(.verbs[]?; . == "*" or . == "create" or . == "get") and
      any(.resources[]?; . as $r | ["*", "*/*", "pods/*", "pods/exec", "pods/attach", "pods/portforward",
                                   "*/exec", "*/attach", "*/portforward"] | index($r) != null))];
  ($roles[0].items | map({key: .metadata.name, value: .}) | from_entries) as $role
  | ($cr[0].items | map({key: .metadata.name, value: .}) | from_entries) as $clusterrole
  | [ ($rb[0].items[], $crb[0].items[]) as $b
      | ((if $b.roleRef.kind == "Role" then $role else $clusterrole end)[$b.roleRef.name]) as $target
      | ([$b.subjects[]? | "\(.kind) \(.name)"] | join(", ")) as $who
      | if $target == null then
          # Grants nothing today, but whatever role is created under that name later.
          "WARNING roleRef \($b.roleRef.kind)/\($b.roleRef.name) not found (\($b.kind) \($b.metadata.name), subjects: \($who))"
        else
          ($target | grants) as $g
          | select($g | length > 0)
          | (if any($g[]; (.resourceNames // []) == []) then "all Pods"
             else "only Pods " + ([$g[].resourceNames[]] | unique | join(", ")) end) as $scope
          | $b.subjects[]?
          | "\(.kind) \(.name)\(if .kind == "ServiceAccount" then " (namespace \(.namespace // $ns))" else "" end): \($scope) in \($ns), via \($b.kind) \($b.metadata.name) -> \($b.roleRef.kind) \($b.roleRef.name)"
        end ]
  | if length == 0 then "no subjects with exec, attach or port-forward found in \($ns)" else .[] end'
```

A `Group system:authenticated` (or `system:serviceaccounts`) line means every
user (or every ServiceAccount) has that access. A `WARNING roleRef ... not
found` line is a binding whose Role or ClusterRole does not exist: it grants
nothing today, but whatever role is later created under that name; review
or delete it. To spot-check one identity,
including its group memberships, use
`kubectl auth can-i create pods --subresource=exec -n <ns> --as=<user> --as-group=<group>`.

Only the controller's identity and the identities of session participants
should appear, plus identities the cluster trusts anyway: cluster
administrators, `system:masters`, and control-plane subjects bound through
the built-in `system:` ClusterRoleBindings. Remove any other binding that
grants these rights in the debug namespace, for example a binding to `edit`,
`admin` or `cluster-admin`.

A possible future hardening is an opt-in authorizer or validating-webhook
check that denies exec, attach and port-forward on marked Pods for anyone
who is not a participant of the matching session; it is not part of this
policy.

Session cleanup deletes the resources the controller recorded, not everything
that carries the session label. A label-based sweep would turn label forgery
into a way to make the controller delete other workloads on clusters without
this policy, so the policy prevents detachment at admission instead.

Admission is not retroactive, and a label value proves nothing about who set
it: before the policy was installed, anyone could have labelled an unrelated
Pod or Deployment with the name of a real session. Establish a clean start
instead of trying to vouch for existing objects:

1. Install the policy.
2. Terminate or let expire every DebugSession targeting the cluster.
3. Delete every remaining object that carries a reserved key, for example
   all objects listed by:

   ```bash
   kubectl get pods,deployments,replicasets,statefulsets,daemonsets,jobs,cronjobs,replicationcontrollers,controllerrevisions \
     -A -o json | jq -r '.items[]
       | select([(.metadata, .spec.template.metadata, .spec.jobTemplate.spec.template.metadata, .data.spec.template.metadata)
           | (.labels // {}), (.annotations // {}) | keys[]
           | select(startswith("breakglass.telekom.com/debug-session") or startswith("breakglass.telekom.com/ephemeral.")
               or . == "breakglass.t-caas.telekom.com/motd-profile")]
         | length > 0)
       | "\(.kind) \(.metadata.namespace)/\(.metadata.name)"'
   ```

4. Only then let runtime-security rules trust the keys. From here on, every
   object carrying them was created by the controller, or by the
   kube-controller-manager from a template the controller wrote.

Deploy the component on every cluster where debug pods run, and list every
identity the controller writes debug pods as on that cluster. Otherwise the
policy denies the controller's own writes and debug sessions fail to deploy:

- the ClusterConfig credentials' user, shown by `kubectl auth whoami` with
  them. With `kubeconfigSecretRef` this is the kubeconfig's user or
  ServiceAccount. With `oidcAuth` or `oidcFromIdentityProvider` it is the
  username the target API server maps from the token, including its
  configured prefix (for example `oidc:breakglass@example.com`).
  Alternatively, list an OIDC group that only the controller's client is in
  under `controllerGroups` (`variables/1`);
- every ServiceAccount a DebugSessionTemplate impersonates through
  `spec.impersonation`, because those writes reach the API server as the
  ServiceAccount;
- the in-cluster controller ServiceAccount
  (`system:serviceaccount:breakglass-system:breakglass-manager`, the
  default), if the hub is itself a target.

```yaml
components:
  - ../../components/runtime-label-reservation
patches:
  - target:
      kind: ValidatingAdmissionPolicy
      name: breakglass-runtime-label-reservation
    patch: |
      - op: replace
        path: /spec/variables/0/expression
        value: '["system:serviceaccount:breakglass-system:breakglass-manager", "oidc:breakglass@example.com"]'
      - op: replace
        path: /spec/variables/1/expression
        value: '["oidc:breakglass-controllers"]'
```

With Helm, set `runtimeLabelReservation.enabled=true` and
`runtimeLabelReservation.controllerUsers` and/or
`runtimeLabelReservation.controllerGroups` in the `escalation-config` chart.
If the kube-controller-manager runs without
`--use-service-account-credentials`, `system:kube-controller-manager` already
covers it; adjust `workloadControllerUsers` only for distributions that use
other identities.

The component needs Kubernetes 1.30 or newer (ValidatingAdmissionPolicy GA).
It is not part of `config/base`, so clusters from Kubernetes 1.24 keep working
without it; on those clusters, runtime-security rules must not trust the
labels alone. Treat the keys as trustworthy only on clusters with the policy
in place, and keep RBAC that lets users write to the controller's identity or
impersonate the exempt users, or add users to an exempt group, as tightly held
as cluster-admin.

## Cross-Site Request Forgery (CSRF) Protection

The breakglass frontend is **not vulnerable to CSRF** because it uses **OIDC Bearer token authentication** rather than cookie-based sessions:

- All API requests include an `Authorization: Bearer <token>` header injected by the HTTP client interceptor (`frontend/src/services/httpClient.ts`).
- OIDC access tokens default to browser `sessionStorage` via `oidc-client-ts`, **not** cookies; development-only persistent `localStorage` is an explicit opt-in and production uses session storage or an in-memory fallback when browser storage is unavailable.
- The browser never automatically attaches credentials to cross-origin requests, so a malicious site cannot forge authenticated API calls.

This architecture inherently mitigates CSRF because:

1. **No ambient credentials** — Unlike session cookies, Bearer tokens must be explicitly attached to each request by JavaScript code.
2. **Same-origin policy** — A cross-origin page cannot read `sessionStorage` of the breakglass domain.
3. **No `withCredentials`** — The axios client does not set `withCredentials: true`, so cookies (if any existed) would not be sent cross-origin.

> **If you add cookie-based session state in the future**, you must implement CSRF protection (e.g., `SameSite=Strict` cookies, double-submit token pattern, or the `Synchronizer Token Pattern`).

## Related Documentation

- [Identity Provider Configuration](identity-provider.md)
- [Webhook Setup](webhook-setup.md)
- [Audit Configuration](audit-config.md)
- [Troubleshooting](troubleshooting.md)
