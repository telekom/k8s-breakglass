# Webhook Setup and Integration

This guide covers setting up the breakglass authorization webhook for real-time access control.

**Implementation:** [`webhook.go`](../pkg/webhook/)

## Overview

The breakglass authorization webhook integrates with the Kubernetes API server to:

- Intercept authorization requests for managed clusters
- Validate requests against active `BreakglassSession` resources
- Enforce `DenyPolicy` restrictions
- Provide real-time access control without modifying cluster RBAC

The authorization webhook covers SubjectAccessReview requests for supported
Breakglass operations. It does not intercept direct `pods/ephemeralcontainers`
updates: no target-cluster validating webhook is deployed for that subresource,
and such writes are governed solely by the target cluster's RBAC. Use the
authenticated DebugSession API injection operation for Breakglass-mediated
ephemeral-container debugging; it performs the session, policy, and target-Pod
identity checks before updating the target Pod. PR
[#1277](https://github.com/telekom/k8s-breakglass/pull/1277) records ephemeral
operation evidence after the effect. Durable pre-effect intent and
interrupted-write recovery depend on the operation outbox in PR
[#1278](https://github.com/telekom/k8s-breakglass/pull/1278).

## Architecture

```text
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   User Request  │    │  API Server     │    │ Breakglass Hub  │
│                 │────▶│  Authorization  │────▶│    Webhook      │
│ kubectl get pods│    │    Webhook      │    │   Controller    │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                                │                        │
                                │                        ▼
                                │               ┌─────────────────┐
                                │               │ BreakglassSession│
                                │               │   DenyPolicy    │
                                │               │  ClusterConfig  │
                                └───────────────┤                 │
                                 ALLOW/DENY     └─────────────────┘
```

## Kubernetes API Server Configuration

### Authorization Configuration

Configure the API server with webhook authorization. On Kubernetes 1.34 and
later, use this structured configuration:

```yaml
# /etc/kubernetes/authorization-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  # Node authorizer for kubelet operations (first for performance)
  - type: Node
    name: node
  
  # RBAC handles normal permissions
  - type: RBAC
    name: rbac
  
  # Breakglass webhook AFTER RBAC - grants ADDITIONAL temporary access
  # Only consulted when RBAC denies but user has valid breakglass session
  - type: Webhook
    name: breakglass
    webhook:
      # Connection settings
      timeout: 3s
      unauthorizedTTL: 30s
      # Required for exact BreakglassSession expiry; do not cache allows.
      authorizedTTL: 5m
      cacheAuthorizedRequests: false
      cacheUnauthorizedRequests: false
      
      # Webhook endpoint configuration
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
      
      # SubjectAccessReview API version
      subjectAccessReviewVersion: v1
      matchConditionSubjectAccessReviewVersion: v1
      
      # Failure handling: Use NoOpinion for resilience, Deny for strict security
      failurePolicy: Deny  # Deny on webhook failure (recommended for security)
      
      # Match conditions filter which requests go through the webhook
      # System users skip the webhook and fall through to RBAC
      matchConditions:
        - expression: "'system:authenticated' in request.groups"
        - expression: "!request.user.startsWith('system:')"
        - expression: "!('system:serviceaccounts' in request.groups)"
        # IMPORTANT: Skip the breakglass manager's OIDC identity to prevent
        # recursive webhook calls (see "Preventing Recursive Webhook Calls" below)
        - expression: "request.user != 'breakglass-group-sync@service.local'"
```

Disabling positive authorization caching adds a webhook round trip to each
authorization request, but it is required for exact session expiry. Keep the
webhook path low-latency and size its capacity for that request rate; the
ordinary in-flight native stream limitation is documented in the session
lifecycle guide.

On Kubernetes versions older than 1.34, use the legacy webhook mode and
disable both decision caches:

```text
--authorization-mode=Node,RBAC,Webhook
--authorization-webhook-config-file=/etc/kubernetes/breakglass-webhook-config.yaml
--authorization-webhook-cache-authorized-ttl=0s
--authorization-webhook-cache-unauthorized-ttl=0s
```

The structured `cacheAuthorizedRequests` field is not available there, so set
the legacy authorized cache TTL flag to `0s`. In structured configuration,
`cacheAuthorizedRequests: false` is the invariant; `authorizedTTL` is inactive
while that cache is disabled.

> **Important:** The last matchCondition excludes the breakglass manager's OIDC identity from webhook processing. This is critical for multi-cluster setups using OIDC authentication. See [Preventing Recursive Webhook Calls](#preventing-recursive-webhook-calls) for details.

### API Server Flags
Add the authorization configuration to your API server:

```bash
# Add to kube-apiserver command line arguments
--authorization-config=/etc/kubernetes/authorization-config.yaml
```

For **kubeadm** clusters, update the static pod manifest:

```yaml
# /etc/kubernetes/manifests/kube-apiserver.yaml
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    - --authorization-config=/etc/kubernetes/authorization-config.yaml
    # ... other flags
    volumeMounts:
    - name: webhook-config
      mountPath: /etc/kubernetes/authorization-config.yaml
      readOnly: true
    - name: webhook-kubeconfig
      mountPath: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
      readOnly: true
  volumes:
  - name: webhook-config
    hostPath:
      path: /etc/kubernetes/authorization-config.yaml
  - name: webhook-kubeconfig
    hostPath:
      path: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
```

### Reject escalated groups from the identity provider

Breakglass never adds the `escalatedGroup` to a user's token. The webhook
checks the RBAC permissions of the session's group on behalf of the user. The
RBAC authorizer runs before the webhook, so a token that already carries an
`escalatedGroup` gets the access of that group directly. That access has no
session, no approval, no DenyPolicy check and no Breakglass audit event. The
same applies to a token whose username or groups start with `system:`, for
example `system:masters`. Anyone who can add a group to a user in the identity
provider, or give a user such a name, gets that access.

The target cluster's kube-apiserver must therefore never accept these names
from a token. Use one or both of the following in its structured
authentication configuration (`--authentication-config`, Kubernetes 1.30 and
later).

**Prefix all identity provider groups.** With `claimMappings.groups.prefix`,
every group from the token starts with that prefix, for example `oidc:`. A
token can then never produce an unprefixed `escalatedGroup` or a `system:`
group. For this to hold:

- Set `kubernetes.oidcPrefixes` in the Breakglass configuration to the prefix.
  The list is empty unless you set it. See
  [`oidcPrefixes`](configuration-reference.md#oidcprefixes).
- Do not start any `escalatedGroup` with the prefix.
- Bind the RBAC roles of an escalation only to the plain `escalatedGroup`,
  never to the prefixed name. The webhook also checks `<prefix><escalatedGroup>`
  for a session, so a binding to `oidc:admin` works for sessions of the
  escalated group `admin`. It also works for every token whose identity
  provider group is `admin`, because the apiserver maps that group to
  `oidc:admin`. Find such bindings with
  `kubectl get clusterrolebindings,rolebindings -A -o wide | grep 'oidc:'` and
  move them to the plain group.
- The prefix does not cover the username. Keep the username rule below, or
  map usernames with a prefix that does not start with `system:`.

**Reject reserved names with validation rules.** Use this when groups must stay
unprefixed, or as a second line of defence. Give all escalated groups one
reserved prefix and reject tokens that carry it. The `extra` mapping is not
part of the protection; it carries the verified issuer that DebugSession
`exec`, `attach` and `portforward` need (see
[Keycloak Configuration](keycloak-configuration.md)):

```yaml
# /etc/kubernetes/authentication-config.yaml
apiVersion: apiserver.config.k8s.io/v1  # v1beta1 on Kubernetes 1.30 to 1.33
kind: AuthenticationConfiguration
jwt:
  - issuer:
      url: https://idp.example.com/realms/example
      audiences:
        - kubernetes
    claimMappings:
      username:
        claim: email
        prefix: ""
      groups:
        claim: groups
        prefix: ""
      extra:
        - key: identity.t-caas.telekom.com/issuer
          valueExpression: claims.iss
    userValidationRules:
      - expression: "!user.username.startsWith('system:')"
        message: "username must not use the reserved system: prefix"
      - expression: "user.groups.all(g, !g.startsWith('system:'))"
        message: "groups must not use the reserved system: prefix"
      - expression: "user.groups.all(g, !g.startsWith('breakglass:'))"
        message: "breakglass: groups are granted by Breakglass sessions only"
```

`userValidationRules` check the user after the claim mappings, so they work
the same whether the groups come from one claim, an expression or carry a
prefix. A token that fails a rule is rejected with `401 Unauthorized`; the
apiserver logs the rule's message.

To pick the reserved prefix:

- Choose one that no group in your identity provider uses, for example
  `breakglass:`.
- Rename every `escalatedGroup` and its RBAC bindings to start with it. List
  the current values with
  `kubectl get breakglassescalations -A -o jsonpath='{range .items[*]}{.spec.escalatedGroup}{"\n"}{end}' | sort -u`.
- If you also prefix the identity provider groups, neither prefix may start
  with the other (`breakglass:` and `breakglass:oidc:` overlap; `breakglass:`
  and `oidc:` do not). With disjoint prefixes the group rules always pass, and
  only the username rule still matters.

Keep the username mapping in line with the identity mapping of Breakglass
(see [OIDC Compatibility](oidc-compatibility.md)). On Kubernetes 1.29 and
earlier, without structured authentication configuration, use
`--oidc-groups-prefix` with the RBAC rules above, and `--oidc-username-prefix`
with a value that does not start with `system:`; the `--oidc-*` flags cannot
reject tokens. They also do not pass the issuer extra.

The example was checked against a kind cluster (Kubernetes 1.37) with a test
issuer. Tokens with the group `breakglass:admin`, the group `system:masters` or
the username `system:admin` were rejected with `401`; a token with the group
`developers` was accepted and `kubectl auth whoami` showed the user, the group
and the issuer extra.

## Webhook Kubeconfig

### Configuration File

Create the webhook kubeconfig file:

```yaml
# /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
apiVersion: v1
kind: Config
clusters:
  - name: breakglass
    cluster:
      # Breakglass service endpoint (cluster-specific)
      server: https://breakglass.example.com/authorize/my-cluster-name
      
      # TLS configuration
      certificate-authority-data: LS0tLS1CRUdJTi... # Base64 CA cert
      # OR for development/testing (not recommended for production):
      # insecure-skip-tls-verify: true

users:
  - name: kube-apiserver
    user:
      # Authentication token
      token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
      # OR use client certificates:
      # client-certificate-data: LS0tLS1CRUdJTi...
      # client-key-data: LS0tLS1CRUdJTi...

contexts:
  - name: webhook
    context:
      cluster: breakglass
      user: kube-apiserver

current-context: webhook
```

If the breakglass server runs `server.clientAuth: require` (mutual TLS, see
[`clientAuth`](configuration-reference.md#clientauth-optional)), the
`kube-apiserver` user must use `client-certificate-data`/`client-key-data`
signed by `server.clientCAFile`. A token alone is then rejected at the TLS
handshake.

### Endpoint URL Format

The webhook endpoint is exposed by the hub server. By default the controller registers the webhook
under the API group path and also provides a legacy root path for backwards compatibility:

```text
https://breakglass.example.com/api/breakglass/webhook/authorize/{cluster-name}
https://breakglass.example.com/breakglass/webhook/authorize/{cluster-name}  # legacy
```

Where `{cluster-name}` must match:

- A `ClusterConfig` resource name in the hub cluster
- The cluster identifier used in `BreakglassSession` resources

Both POST aliases share a 1,000 requests/s, burst-5,000 bucket per client
IP per replica, including when both listeners serve them. The same replica
accepts at most 64 concurrent SARs across **all** IPs and both listeners,
and at most 32 for one cluster.
When both listeners serve SARs, the main listener is capped at 56, leaving
eight slots for the dedicated listener. Stalled uploads take no slot. The
dedicated listener can use all 64 when available. A main-only deployment
also gets all 64. This reservation does not authenticate clients or
reserve tokens for clients sharing a source IP.
Saturation returns HTTP 429 without waiting for a slot. The main API's 20/s limiter is independent.
Check shared egress addresses, gateway limits
and the webhook timeout before sizing the [authorization pool](./performance.md).
An HTTP 429 triggers error handling, not a SAR denial.

Notes on matching behavior

- The `{cluster-name}` path segment is used by the webhook to determine which managed cluster the request targets. The webhook will match this value against the following, in order of relevance:
  - `ClusterConfig.metadata.name` (recommended canonical identifier)
  - `BreakglassSession.spec.cluster` values present on active sessions
  - Entries listed in `BreakglassEscalation.spec.allowed.clusters` for escalation-based checks

- Make sure the value you expose in the webhook URL is identical (including case) to the `ClusterConfig` name or the cluster identifier used in session/escalation objects. URL-encode any characters that are not valid in a URL path.

- If a ClusterConfig is not present for the provided `{cluster-name}`, the webhook immediately denies the request with a human-friendly message (`Cluster "foo" is not registered with Breakglass`) and emits a `cluster-missing` reason in metrics. This reduces confusion for platform users and surfaces onboarding gaps early. Create the missing ClusterConfig or update the webhook URL path to match an existing name.

### Split deployments

The API and authorization webhook use the reconciler manager's shared cache to
select `BreakglassSession` resources. The session field indexes remain enabled
when controller reconcilers are disabled, so split deployments continue to
discover approved sessions by cluster and user.

### Cache consistency after approval

Authorization selection normally uses the indexed shared cache. If that cache
has not observed a newly approved session yet, the selection path refreshes
from the live API reader before deciding that no session exists.
A recent negative lookup can suppress a repeat live miss for one second;
it does not suppress a newly visible eligible session. A warm spoke client
does not cache a decision. Session-derived allows still require live checks.

### Transport authentication

The built-in SAR HTTP handler does not authenticate bearer tokens or client
certificates. Adding a token or certificate to the API server's webhook
kubeconfig alone does not protect the receiver. When enabled and configured
with a trusted CA, TLS server verification protects the API server's connection
to its configured webhook endpoint. Setting `insecure-skip-tls-verify: true`
disables that server verification.

If mutual TLS or bearer authentication is required, use the
[dedicated mTLS listener](#dedicated-mtls-listener), or configure a gateway,
reverse proxy, or dedicated listener that actually validates those credentials
before forwarding to Breakglass. Restrict direct access so callers cannot
bypass that component. Protect both the `/breakglass/webhook/authorize/` and
`/api/breakglass/webhook/authorize/` route prefixes, including ingress routes.
The supplied SAR identities are trusted only within that caller/network
boundary; rate limiting is not authentication. See the
[SAR security model](security-best-practices.md#sar-authorization-webhook-design-decision).

### Dedicated mTLS listener

Instead of a proxy, Breakglass can authenticate the kube-apiservers itself on a
dedicated listener (`server.webhook`, see the
[configuration reference](configuration-reference.md#webhook-optional)):

```yaml
# Breakglass config.yaml
server:
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key
  webhook:
    listenAddress: :8443
    clientAuth: require
    clientCAFile: /etc/breakglass/apiserver-ca/ca.crt
    disableOnMainListener: true
```

Under `clientAuth: require` every connection must present a certificate signed
by `clientCAFile`, and the certificate must name the cluster in the request
path: a DNS SAN equal to the `ClusterConfig` name or, only for a certificate
without a subjectAltName extension, a matching common name. A spoke apiserver therefore cannot
query the webhook for another cluster (HTTP 403). `disableOnMainListener`
removes the routes from the main listener, so the unauthenticated path is
closed. Expose port 8443 through its own Service and a TLS-passthrough route
(a TLS-terminating ingress would replace the client certificate).

Issue one client certificate per spoke cluster, for example with cert-manager
and a dedicated CA `Issuer` that signs nothing else:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: apiserver-webhook-my-cluster-name
spec:
  secretName: apiserver-webhook-my-cluster-name
  commonName: my-cluster-name
  dnsNames: [my-cluster-name] # must equal the ClusterConfig name
  usages: [client auth, digital signature]
  issuerRef: {name: breakglass-apiserver-ca, kind: Issuer}
```

Then use it in that cluster's webhook kubeconfig:

```yaml
# /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
apiVersion: v1
kind: Config
clusters:
  - name: breakglass
    cluster:
      server: https://breakglass-webhook.example.com:8443/api/breakglass/webhook/authorize/my-cluster-name
      certificate-authority-data: LS0tLS1CRUdJTi... # CA of server.tlsCertFile
users:
  - name: kube-apiserver
    user:
      client-certificate: /etc/kubernetes/pki/breakglass-webhook.crt # tls.crt of the Secret
      client-key: /etc/kubernetes/pki/breakglass-webhook.key         # tls.key of the Secret
contexts:
  - name: webhook
    context: {cluster: breakglass, user: kube-apiserver}
current-context: webhook
```

The kube-apiserver re-reads `client-certificate`/`client-key` files when they
change; the `-data` variants need a restart to rotate. Breakglass reloads its
server certificate and `clientCAFile` without a restart (see
[`tlsReloadDisabled`](configuration-reference.md#tlsreloaddisabled-optional)).

Rollout: enable the listener with `clientAuth: verifyIfGiven` and
`requireCommonNameMatch: true`, move each cluster's kubeconfig to port 8443 with
its client certificate, switch to `require`, then set
`disableOnMainListener: true`. `requireCommonNameMatch: false` is a
transitional escape for a shared apiserver certificate and will be removed in
a future release.

## Hub Cluster Configuration

### ClusterConfig Resource

Create a `ClusterConfig` for the managed cluster:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: managed-cluster-admin
  namespace: default
type: Opaque
data:
  kubeconfig: <base64-encoded-admin-kubeconfig>
---
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: my-cluster-name  # Must match webhook URL path
spec:
  clusterID: my-cluster-name
  kubeconfigSecretRef:
    name: managed-cluster-admin
    namespace: default
```

### Service Configuration

Ensure the breakglass service is accessible from managed clusters:

```yaml
# Service exposure (example using Ingress)
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: breakglass-webhook
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/backend-protocol: "HTTP"
spec:
  tls:
    - hosts:
        - breakglass.example.com
      secretName: breakglass-tls
  rules:
    - host: breakglass.example.com
      http:
        paths:
          - path: /authorize
            pathType: Prefix
            backend:
              service:
                name: breakglass
                port:
                  number: 8080
```

## Webhook Behavior

### Decision Logic

The webhook evaluates requests in this order:

1. **Check DenyPolicies** → Deny if matched
2. **Check Active Sessions** → Allow if matched
3. **Pass Through** → Let RBAC decide (no opinion)

### Response Codes

- **Allowed**: Authorized by active session
- **Denied**: Blocked by policy or security rule
- **No Opinion**: No breakglass authorization applies

## Security Considerations

### Network Security

- Use HTTPS for all webhook communication
- Restrict network access between clusters
- Configure firewall rules for webhook traffic

### Authentication

- Validate caller credentials at the gateway or proxy when configured; the built-in SAR handler does not validate them.
- Rotate credentials used by that validating component.
- Restrict direct listener access and both SAR route aliases to trusted callers.

### Availability

- Set appropriate failure policy (Deny for security)
- Configure reasonable timeout values (3-5s)
- Monitor webhook availability
- Consider redundancy for high availability

## Testing and Validation

### Basic Connectivity

```bash
# Test webhook endpoint
curl -k https://breakglass.example.com/authorize/my-cluster/healthz
```

### Authorization Testing

```bash
# Check permissions (uses RBAC)
kubectl --as=user@example.com auth can-i get pods

# After creating a breakglass session, re-check (may allow)
kubectl --as=user@example.com auth can-i get pods
```

## Troubleshooting

### Webhook Unreachable

```text
Error: failed to call webhook: Post "https://breakglass.example.com/authorize/my-cluster": dial tcp: connection refused
```

Check:

- Network connectivity between API server and webhook
- DNS resolution
- Firewall rules
- TLS certificates

### Authentication Failures

```text
Error: Unauthorized (401)
```

Check:

- Bearer token validity
- Client certificate validity
- Kubeconfig format

### Timeout Issues

```text
Error: context deadline exceeded
```

Check:

- Webhook timeout settings
- Network latency
- Webhook performance
- **Recursive webhook calls** (see [Preventing Recursive Webhook Calls](#preventing-recursive-webhook-calls))

### Debugging

```bash
# Check API server logs
journalctl -u kubelet | grep authorization

# Verify webhook kubeconfig
kubectl --kubeconfig=/etc/kubernetes/breakglass-webhook-kubeconfig.yaml cluster-info

# Check breakglass logs
kubectl logs -n breakglass-system deployment/breakglass-manager
```

## Preventing Recursive Webhook Calls

In multi-cluster setups where the breakglass manager uses OIDC authentication to connect to spoke clusters, **recursive webhook calls** can cause authorization timeouts. This section explains the issue and how to prevent it.

### The Problem

When the breakglass authorization webhook processes a request, it may need to call back to the spoke cluster to:

1. **Fetch namespace labels** for DenyPolicy evaluation
2. **Deploy debug session workloads** (pods, daemonsets, deployments)
3. **Perform RBAC checks** via impersonation

If the breakglass manager connects to spoke clusters using OIDC authentication, and the OIDC identity doesn't have explicit RBAC permissions, these callback requests trigger the spoke cluster's authorization webhook - which calls the breakglass manager again, creating a recursive loop:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│  User kubectl command                                                    │
│         │                                                                │
│         ▼                                                                │
│  Spoke Cluster API Server                                                │
│         │                                                                │
│         ▼ (authz webhook)                                                │
│  Breakglass Manager (hub)                                                │
│         │                                                                │
│         ▼ (fetch namespace labels using OIDC)                            │
│  Spoke Cluster API Server                                                │
│         │                                                                │
│         ▼ (authz webhook - RECURSIVE!)                                   │
│  Breakglass Manager (hub) ← TIMEOUT                                      │
└─────────────────────────────────────────────────────────────────────────┘
```

### The Solution

Implement **two layers of protection**:

#### 1. Grant RBAC Permissions to the OIDC Identity

Create ClusterRoles and ClusterRoleBindings on each spoke cluster that grant the breakglass manager's OIDC identity the permissions it needs. Since RBAC runs before the webhook in the authorization chain, these operations are allowed directly without triggering the webhook.

See [RBAC Requirements for OIDC Authentication](cluster-config.md#rbac-requirements-for-oidc-authentication) for the complete list of required permissions.

#### 2. Exclude the OIDC Identity from Webhook Processing

Add a `matchCondition` to the authorization webhook configuration that skips requests from the breakglass manager's OIDC identity:

```yaml
matchConditions:
  - expression: "'system:authenticated' in request.groups"
  - expression: "!request.user.startsWith('system:')"
  - expression: "!('system:serviceaccounts' in request.groups)"
  # Exclude the breakglass manager's OIDC identity
  - expression: "request.user != 'breakglass-group-sync@service.local'"
```

Replace `breakglass-group-sync@service.local` with the actual username claim value from your OIDC tokens.

### Identifying Your OIDC Identity

The username used in the `matchCondition` must match the claim value from OIDC tokens. This is typically:

- **For Keycloak with client credentials flow:** The `email` claim set on the service account client (e.g., `breakglass-group-sync@service.local`)
- **For Azure AD:** The `preferred_username` or `email` claim

To find your OIDC identity, check the controller logs for messages like:

```text
Using cached token {"cluster": "spoke-cluster-a", "expiresAt": "..."}
```

Or decode a token manually:

```bash
# Get the access token from controller logs or OIDC provider
echo $ACCESS_TOKEN | cut -d. -f2 | base64 -d | jq '.email, .preferred_username'
```

### Symptoms of Recursive Webhook Calls

If you're experiencing this issue, you'll see:

1. **Timeout errors** in E2E tests or production:
   ```text
   context deadline exceeded (Client.Timeout exceeded while awaiting headers)
   ```

2. **Breakglass manager logs** showing namespace fetch failures:
   ```text
   Failed to fetch namespace labels for DenyPolicy evaluation
   error: "failed to get namespace default from cluster X: context canceled"
   ```
   When a matching DenyPolicy uses namespace `selectorTerms`, these failures
   cause the webhook to deny the request fail-closed because label-based policy
   evaluation cannot be completed safely.

3. **Webhook requests taking ~3 seconds** (the full timeout duration) even for simple operations

## Production Deployment Checklist

- [ ] TLS certificates configured and valid
- [ ] Strong authentication tokens generated
- [ ] Network policies restrict webhook access (see [Network flows](./network-flows.md))
- [ ] Token rotation scheduled
- [ ] Webhook timeout set (3-5s)
- [ ] Failure policy set to Deny
- [ ] Monitoring configured
- [ ] Health checks working
- [ ] Connectivity tested
- [ ] Authorization flow validated
- [ ] **Target API servers reject `escalatedGroup` and `system:` names from tokens** (see [Reject escalated groups from the identity provider](#reject-escalated-groups-from-the-identity-provider))
- [ ] **OIDC identity excluded from webhook matchConditions** (multi-cluster setups)
- [ ] **RBAC permissions granted to OIDC identity** (multi-cluster setups)

## Related Resources

- [ClusterConfig](./cluster-config.md) - Cluster configuration
- [Network flows](./network-flows.md) - Ports and peers for NetworkPolicies and firewalls
- [BreakglassSession](./breakglass-session.md) - Session management
- [DenyPolicy](./deny-policy.md) - Access restrictions
- [API Reference](./api-reference.md) - REST API documentation
