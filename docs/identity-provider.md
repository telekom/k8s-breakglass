# IdentityProvider Configuration

## Overview

The `IdentityProvider` is a **mandatory cluster-scoped Kubernetes custom resource** that configures user authentication and optional group synchronization for the Breakglass system.

**Key Features:**
- **Cluster-Scoped**: Single global identity provider configuration per cluster
- **OIDC-Based**: All providers use OpenID Connect (OIDC) for user authentication
- **Extensible**: Optional group synchronization providers (currently Keycloak)
- **Cross-Namespace Secrets**: Can reference secrets from any namespace
- **High Availability**: Multiple providers can be configured with primary/fallback selection

## Requirements

IdentityProvider is **MANDATORY** for Breakglass operation. The system will not start without at least one enabled IdentityProvider resource.

> **Development only:** The frontend supports mock authentication for local development. Mock tokens are blocked in production builds and must never be used outside non-production environments.

## OIDC Configuration

The OIDC configuration defines how users authenticate with the system. This is required for all providers.

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  primary: true
  oidc:
    authority: "https://auth.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
    # Optional: CA certificate for TLS validation
    certificateAuthority: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
```

### OIDC Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `authority` | string | ✅ Yes | OIDC provider authority endpoint (e.g., `https://auth.example.com`). The frontend redirects users to this endpoint for authentication. |
| `clientID` | string | ✅ Yes | OIDC client ID for the Breakglass UI (frontend). Configured in your OIDC provider. |
| `expectedAudience` | string | ✅ Yes | Expected JWT `aud` claim value. Tokens must contain this audience. Requires a matching audience protocol mapper in your IDP. |
| `jwksEndpoint` | string | ❌ No | JWKS endpoint for key sets. Defaults to `{authority}/.well-known/openid-configuration` |
| `insecureSkipVerify` | boolean | ❌ No | Deprecated for OIDC/JWKS authentication. Admission and runtime auth/OIDC proxy/group sync paths reject this setting. Leave unset/`false` and use `certificateAuthority` for private CAs. |
| `certificateAuthority` | string | ❌ No | PEM-encoded CA certificate for OIDC issuer TLS validation |

### Issuer Field (Critical for Multi-IDP)

**Required for multi-IDP mode. Optional but recommended for single-IDP setups.**

```yaml
spec:
  issuer: "https://auth.example.com"
```

The `issuer` field is the OIDC issuer URL that **must exactly match** the `iss` claim in JWT tokens issued by your OIDC provider. This field is critical because:

- **JWT Validation**: The system uses the issuer to validate that tokens come from the expected provider
- **Multi-IDP Identification**: When multiple IdentityProviders are configured, the issuer identifies which provider authenticated a user
- **SAR Webhook Matching**: The authorization webhook uses the token's issuer claim to match against configured IdentityProviders and provide helpful error messages with IDP hints
- **Unique Per Provider**: Each IdentityProvider must have a **unique issuer URL**

**Examples:**
- Generic OIDC: `https://auth.example.com` (usually same as authority)
- Keycloak: `https://keycloak.example.com/realms/master`
- Azure AD: `https://login.microsoftonline.com/{tenant-id}/v2.0`
- Auth0: `https://your-domain.auth0.com/`

**Multi-IDP Configuration Best Practice:**

```yaml
---
# Provider 1: Corporate OIDC
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: corp-oidc
spec:
  oidc:
    authority: "https://auth-corp.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
  issuer: "https://auth-corp.example.com"  # ← Unique issuer
  displayName: "Corporate OIDC"

---
# Provider 2: Keycloak Instance
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: keycloak-idp
spec:
  oidc:
    authority: "https://keycloak.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
  issuer: "https://keycloak.example.com/realms/master"  # ← Different issuer
  displayName: "Keycloak Provider"
```

When a user authenticates, their JWT token will contain one of these issuer URLs in the `iss` claim. The system uses this to verify the user's identity provider and provide appropriate access decisions.

## Group Synchronization (Optional)

You can optionally configure group synchronization using Keycloak. This allows the system to fetch user group memberships from Keycloak for advanced authorization.

### Keycloak Group Sync

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  primary: true
  oidc:
    authority: "https://auth.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
  
  # Enable Keycloak group synchronization
  groupSyncProvider: Keycloak
  keycloak:
    baseURL: "https://keycloak.example.com"
    realm: "master"
    clientID: "breakglass-admin"
    clientSecretRef:
      name: keycloak-client-secret
      namespace: default
      key: clientSecret
    
    # Optional performance tuning
    cacheTTL: "10m"
    requestTimeout: "10s"
```

### Keycloak Credentials

The Keycloak client secret must be stored in a Kubernetes Secret:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: keycloak-client-secret
  namespace: default
type: Opaque
data:
  clientSecret: <base64-encoded-secret>
```

### Keycloak Service Account Requirements

The Keycloak service account (client) used for group synchronization should have **minimal permissions**:
- ✅ `view-users`
- ✅ `view-groups`
- ❌ **NOT** admin permissions
- ❌ **NOT** write permissions

### Keycloak Fields

When `groupSyncProvider: Keycloak` is set, the `keycloak` section configures how the backend fetches group/user information from Keycloak.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `baseURL` | string | ✅ Yes | Keycloak server URL (e.g., `https://keycloak.example.com`) |
| `realm` | string | ✅ Yes | Keycloak realm name where users/groups are stored |
| `clientID` | string | ✅ Yes | Service account client ID for API queries (should have view-users/view-groups permissions only) |
| `clientSecretRef` | SecretKeyReference | ✅ Yes | Reference to secret containing admin client secret |
| `cacheTTL` | string | ❌ No | Cache duration for group memberships (default: `10m`). Format: `5m`, `1h`, etc. |
| `requestTimeout` | string | ❌ No | API request timeout (default: `10s`). Format: `10s`, `5m`, etc. |
| `insecureSkipVerify` | boolean | ❌ No | Deprecated for Keycloak group synchronization. Admission and runtime JWKS auth/OIDC proxy/group sync paths reject IdentityProviders with this enabled. |
| `certificateAuthority` | string | ❌ No | PEM-encoded CA certificate for Keycloak TLS validation |

**Important:** The Keycloak `clientID` in this section is the **admin/service account** client used for API queries (to fetch user groups). This is different from the OIDC `clientID` which is the user-facing client in the `oidc` section above.

> **JWKS Endpoint Auto-Discovery:** When a Keycloak provider is configured, the JWKS endpoint for JWT validation is automatically derived as `{baseURL}/realms/{realm}/protocol/openid-connect/certs`. You do not need to set `oidc.jwksEndpoint` separately for Keycloak providers.

> **Keycloak URL Alignment:** When using Keycloak as both the OIDC provider and group sync source, note the relationship between fields:
> - `spec.oidc.authority` — The OIDC authority URL (usually `https://keycloak.example.com/realms/{realm}`)
> - `spec.keycloak.baseURL` — The Keycloak server root URL (e.g., `https://keycloak.example.com`)
> - `spec.issuer` — Must match the `iss` claim in JWT tokens (for Keycloak: `https://keycloak.example.com/realms/{realm}`)

## Rotating Client Secrets

Breakglass holds two kinds of confidential OIDC client secrets. The user login
client (`spec.oidc.clientID`) is a public client and has no secret.

| Secret | Referenced by |
|--------|---------------|
| Keycloak group-sync client secret | `IdentityProvider` `spec.keycloak.clientSecretRef` |
| Cluster OIDC client secret | `ClusterConfig` `spec.oidcAuth.clientSecretRef` or `spec.oidcFromIdentityProvider.clientSecretRef`; without either, `oidcFromIdentityProvider` falls back to the IdentityProvider's `spec.keycloak.clientSecretRef` |

Update the referenced Secret **in place** (same name and key). No restart is
needed when the manager runs with `--enable-controllers=true` (the default).
The new value is used:

| Consumer | When the new value is used |
|----------|---------------------------|
| Cluster clients (`ClusterConfig` OIDC) | Right away: the Secret update evicts the cached client and token of every ClusterConfig that uses the Secret, and the next client requests a token with the new value. |
| Escalation approver group sync (`ApprovalGroupMembersResolved`) | Next escalation status update run, every `--escalation-status-update-interval` (default `10m`). |
| `GroupSyncHealthy` condition, approver expansion for session notifications | Next IdentityProvider reconcile. The reconciler watches IdentityProviders, not Secrets, so a Secret-only change is picked up by the periodic resync, at most 10 minutes later. |
| Approver group checks in the authorization webhook | Next check: the IdentityProvider and its Secret are re-read on each check. |

With `--enable-controllers=false`, the IdentityProvider reconciler and the
escalation status updater do not run. **API and authorization webhook replicas**
(`--enable-api=true`) still watch Secret metadata and invalidate affected
cluster clients and tokens on rotation. Keep `get`, `list` and `watch` on
hub Secrets for these replicas. No restart is needed for cluster client
rotation or the webhook's per-check credential reads. In a
[split deployment](./scaling-and-leader-election.md#pattern-2-dedicated-authorization-replicas),
route login and session requests to controller-enabled pods. The authorization
pool lacks the multi-provider and escalation mappings and does not refresh
the startup resolver for notifications. With both API and controllers disabled, cluster cache
invalidation handlers do not run.

### Procedure

1. **Add a new secret at the IdP and keep the old one valid.** Keycloak's
   client secret rotation client policy keeps the previous secret valid as the
   "rotated secret" for a configured period. For an IdP that cannot keep two
   secrets valid, create a second client instead and switch `clientID` together
   with the Secret reference.
2. **Update the Secret in place:**

   ```bash
   kubectl -n <namespace> create secret generic <secret-name> \
     --from-literal=<key>=<new-secret> --dry-run=client -o yaml \
     | kubectl apply -f -
   ```

3. **Verify** (see below). Wait at least one IdentityProvider resync (10 minutes)
   and one `--escalation-status-update-interval`, or restart the manager.
4. **Revoke the old secret** at the IdP.

Revoking the old secret before the Secret is updated breaks every new token
request until the update lands: cluster connections fail once their cached
token expires, and group sync reports `GroupSyncFailed` on escalations and
`GroupSyncHealthy=False` with reason `KeycloakAuthenticationFailed` on the
IdentityProvider. Tokens issued before the switch stay valid until they expire.

### Verification

```bash
# Group-sync client secret: must be True with reason GroupSyncOperational after the next resync
kubectl get identityprovider <name> \
  -o jsonpath='{.status.conditions[?(@.type=="GroupSyncHealthy")]}'

# Approver group sync on escalations
kubectl get breakglassescalation -A \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.conditions[?(@.type=="ApprovalGroupMembersResolved")].reason}{"\n"}{end}'

# Cluster OIDC client secret: the Secret update invalidates the cluster cache
kubectl logs -n <breakglass-namespace> deploy/<manager> | grep 'Invalidated cluster caches due to OIDC secret change'
```

The metric `breakglass_cluster_cache_invalidations_total{reason="oidc_secret_update"}`
counts the cluster cache evictions caused by OIDC Secret updates. Failed
group-sync health checks emit the `GroupSyncKeycloakHealthCheckFailed` event
on the IdentityProvider.

## Cross-Namespace Secrets

IdentityProvider is cluster-scoped, meaning it can reference secrets in any namespace. Specify the namespace in `SecretKeyReference`:

```yaml
keycloak:
  baseURL: "https://keycloak.example.com"
  realm: "master"
  clientID: "breakglass-admin"
  clientSecretRef:
    name: keycloak-secret
    namespace: secrets  # Secret is in 'secrets' namespace
    key: adminSecret
```

## Primary and Fallback Providers

You can configure multiple IdentityProviders for redundancy:

```yaml
---
# Primary provider
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: prod-primary
spec:
  primary: true
  oidc:
    authority: "https://auth-primary.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"

---
# Fallback provider
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: prod-fallback
spec:
  primary: false
  oidc:
    authority: "https://auth-secondary.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
```

**Load Priority:**
1. Primary provider (if enabled and not disabled)
2. First enabled non-primary provider
3. Error if none available

## Disabling Providers Temporarily

You can temporarily disable a provider without deleting it:

```yaml
spec:
  disabled: true
```

The controller still reloads its runtime configuration so that every replica excludes the
provider. The disabled resource reports `Ready=True` with reason `Disabled` after
successful reconciliation, removes any previous `GroupSyncHealthy` condition,
and emits an `IdentityProviderDisabled` event; it does not emit a
`ConfigReloadSuccess` event or become available for authentication. Readiness
describes reconciliation of the desired disabled state, not authentication
availability. Disabling a provider does not bypass structural validation:
invalid configuration still reports `Ready=False` with `ValidationFailed`.
Enable it again by setting `disabled: false`.

## Session Limits

You can configure session limits at the IdentityProvider level to control how many concurrent sessions users can have. These limits apply to all users authenticating through this IDP, with optional group-based overrides for more flexibility.

### Default Session Limits

Set default limits for all users authenticated by this IDP:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  oidc:
    authority: "https://auth.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
  
  # Session limits for users from this IDP
  sessionLimits:
    maxActiveSessionsPerUser: 3  # Example: limit to 3 active sessions per user
```

### Group-Based Overrides

You can override session limits for specific user groups. This is useful for platform teams or other privileged groups that need more concurrent sessions:

```yaml
spec:
  sessionLimits:
    maxActiveSessionsPerUser: 3  # Default for all users
    
    # Group-specific overrides (first match wins)
    groupOverrides:
      - group: "platform-team"
        maxActiveSessionsPerUser: 10  # Platform team gets 10 sessions
        
      - group: "sre-oncall"
        unlimited: true  # SRE oncall has no session limit
        
      - group: "external-contractors"
        maxActiveSessionsPerUser: 1  # Contractors limited to 1 session
```

### Session Limits Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `sessionLimits.maxActiveSessionsPerUser` | int32 | ❌ No | Default maximum concurrent sessions per user. Nil means no limit. |
| `sessionLimits.groupOverrides` | []GroupOverride | ❌ No | List of group-specific overrides. First matching group wins. |

**GroupOverride Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `group` | string | ✅ Yes | Group name pattern (glob supported, e.g., `platform-*`). First match wins. |
| `unlimited` | bool | ❌ No | If true, no session limit applies for users in this group. |
| `maxActiveSessionsPerUser` | int32 | ❌ No | Override limit for users in this group. |

> **Note:** If a group override matches but has neither `unlimited: true` nor `maxActiveSessionsPerUser` set, the limit falls through to the IDP default limit, not "no limit".

### Limit Resolution Order

Session limits are resolved in the following order of precedence:

**Per-User Limits:**
1. **Escalation override** - If the `BreakglassEscalation` has `sessionLimitsOverride.unlimited: true` or `sessionLimitsOverride.maxActiveSessionsPerUser` set, those values take precedence.

2. **IDP group override** - If the user belongs to a group in `sessionLimits.groupOverrides`, the first matching override is used.

3. **IDP default** - The default `sessionLimits.maxActiveSessionsPerUser` from the IDP.

4. **No limit** - If no limits are configured at any level, users can have unlimited sessions.

**Total Session Limits:**

`sessionLimitsOverride.maxActiveSessionsTotal` is an escalation-level only limit that caps the total number of active sessions for an escalation across all users. This limit is independent of per-user limits and is only configurable in `BreakglassEscalation`, not at the IDP level.

> **Important:** Per-user session limits are counted **globally across all escalations**, not per-escalation. For example, if a user has 2 approved sessions via escalation A, and the IDP limit is 3, they can only create 1 more session via any escalation (not 3 more via a different escalation). This prevents users from bypassing limits by using multiple escalations.

### Escalation-Level Overrides

Individual `BreakglassEscalation` resources can override IDP session limits. This allows specific escalations (e.g., for platform operations) to bypass normal limits:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: platform-emergency-access
spec:
  escalatedGroup: "cluster-admin"
  # ... other fields ...
  
  # Override IDP session limits for this escalation
  sessionLimitsOverride:
    unlimited: true  # No session limit for this escalation
```

Or set a specific limit different from the IDP:

```yaml
spec:
  sessionLimitsOverride:
    maxActiveSessionsPerUser: 10  # Override IDP limit to 10
```

### Example: Enterprise Configuration

A typical enterprise configuration might look like:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: enterprise-idp
spec:
  oidc:
    authority: "https://auth.enterprise.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
  
  sessionLimits:
    # Most users: 2 concurrent sessions
    maxActiveSessionsPerUser: 2
    
    groupOverrides:
      # Platform team: higher limits for operational work
      - group: "platform-engineers"
        maxActiveSessionsPerUser: 5
        
      # SRE oncall: unlimited for incident response
      - group: "sre-oncall"
        unlimited: true
        
      # Service accounts: single session only
      - group: "service-accounts"
        maxActiveSessionsPerUser: 1
```

## Integration with ClusterConfig

IdentityProviders can be linked to specific clusters using `ClusterConfig.spec.identityProviderRefs`:

```yaml
# ClusterConfig restricting access to specific IDPs
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: production-cluster
spec:
  identityProviderRefs:
    - prod-primary      # Only users from these IDPs
    - prod-fallback     # can access this cluster
  # ... other config
```

**Behavior:**
- If `identityProviderRefs` is empty/omitted → All enabled IDPs are accepted
- If `identityProviderRefs` has values → Only users authenticated via listed IDPs can access

**Use Cases:**
- Restrict production clusters to corporate IDP only
- Allow different tenants to use different IDPs
- Enforce compliance requirements for specific clusters

See [ClusterConfig](./cluster-config.md#identity-provider-restrictions) for more details.

## Configuration Integration

The IdentityProvider CRD is the **sole source** of OIDC/IDP configuration. No additional config.yaml settings are required.

**Legacy config.yaml fields removed:**
- `authorizationserver.url` - Now in `spec.oidc.authority`
- `authorizationserver.jwksEndpoint` - Auto-discovered from authority
- `frontend.identityProviderName` - No longer needed, all IDPs auto-discovered
- `frontend.oidcAuthority` - Now in `spec.oidc.authority`
- `frontend.oidcClientID` - Now in `spec.oidc.clientID`

The system automatically discovers and uses all enabled IdentityProvider CRDs in the cluster.

## RBAC Permissions

The Breakglass controller requires the following permissions for IdentityProvider:

```yaml
- apiGroups:
  - breakglass.t-caas.telekom.com
  resources:
  - identityproviders
  verbs:
  - get
  - list
  - watch
- apiGroups:
  - breakglass.t-caas.telekom.com
  resources:
  - identityproviders/status
  verbs:
  - get
  - patch
  - update
- apiGroups:
  - ""
  resources:
  - secrets
  verbs:
  - get
```

## Migration from Legacy Configuration

**Note:** As of this version, migration is complete. The following legacy fields have been **removed** from config.yaml:

### Removed (No Longer Supported)

```yaml
# These fields are NO LONGER supported in config.yaml:
authorizationServer:
  url: "https://auth.example.com"
  jwksEndpoint: "https://auth.example.com/.well-known/openid-configuration"

frontend:
  oidcAuthority: "https://auth.example.com"
  oidcClientID: "breakglass-ui"
  identityProviderName: "production-idp"  # REMOVED

keycloak:
  baseURL: "https://keycloak.example.com"
  realm: "master"
  clientID: "breakglass-admin"
  clientSecret: "secret"
```

### Current (CRD-Only)

```yaml
# config.yaml - No IDP configuration needed
frontend:
  baseURL: "https://breakglass.example.com"
```

```yaml
# IdentityProvider CRD
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: production-idp
spec:
  primary: true
  oidc:
    authority: "https://auth.example.com"
    clientID: "breakglass-ui"
    expectedAudience: "breakglass-ui"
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

## SubjectAccessReview (SAR) Webhook and Issuer Matching

The Breakglass authorization system includes a webhook that intercepts Kubernetes SubjectAccessReview (SAR) requests. This webhook:

1. **Extracts the user's JWT token** from the Kubernetes authentication context
2. **Validates the token** using the configured IdentityProvider's JWKS endpoint
3. **Matches the token's issuer claim** (`iss`) against configured IdentityProviders to determine which provider authenticated the user
4. **Makes authorization decisions** and provides helpful error messages when access is denied

### How Issuer Matching Works

When a user makes a request to the Kubernetes API:

```
User Request
    ↓
JWT Token (contains iss claim)
    ↓
SAR Webhook receives request
    ↓
Extracts and validates JWT token
    ↓
Reads token.iss claim (e.g., "https://keycloak.example.com/realms/master")
    ↓
Searches for IdentityProvider with matching issuer
    ↓
Uses that provider's OIDC config to validate the token
    ↓
Makes authorization decision
```

### Issuer Claim Importance

Each JWT token contains an `iss` (issuer) claim. This claim identifies which OIDC provider created the token. The Breakglass system uses this to:

- **Identify the provider**: Know which IdentityProvider to use for validation
- **Validate the token**: Use the correct JWKS endpoint for verification
- **Multi-IDP support**: Enable users to authenticate with different providers
- **Audit and logging**: Track which provider issued each authorization request

**Example JWT header and payload:**

```json
{
  "header": {
    "alg": "RS256",
    "kid": "key-id-123"
  },
  "payload": {
    "iss": "https://auth.example.com",  // ← Must match IdentityProvider.spec.issuer
    "sub": "user@example.com",
    "aud": "kubernetes",
    "iat": 1699000000,
    "exp": 1699003600
  }
}
```

### Multi-IDP Issuer Resolution

In multi-IDP mode, when a request arrives:

```
Request with JWT token
    ↓
Extract iss claim: "https://auth.example.com"
    ↓
Search all IdentityProviders for matching issuer
    ↓
Found: IdentityProvider "corporate-oidc" (issuer: "https://auth.example.com")
    ↓
Use "corporate-oidc" OIDC config to validate token
    ↓
Success! Token is valid from this provider
```

If the issuer doesn't match any configured IdentityProvider:

```
Request with JWT token
    ↓
Extract iss claim: "https://unknown-provider.com"
    ↓
Search all IdentityProviders for matching issuer
    ↓
NOT FOUND - No IdentityProvider has this issuer
    ↓
Return error: "Token issued by unknown-provider.com, please authenticate using one of the configured identity providers"
```

### Error Messages with IDP Hints

When access is denied, users see helpful error messages that include the identity provider information:

**Example: Token from unknown issuer**
```
Error: User token issued by https://unknown-auth.example.com, 
       please authenticate using one of these identity providers:
       - Corporate OIDC (issuer: https://auth.example.com)
       - Backup OIDC (issuer: https://backup-auth.example.com)
```

This helps users understand which provider authenticated their token and, if necessary, which provider they should use instead.

### Troubleshooting Issuer Mismatches

**Symptom:** User gets "unknown issuer" error despite having a valid token

**Possible causes:**
1. The IdentityProvider's `issuer` field doesn't match the token's `iss` claim
2. The token was issued by a different OIDC provider than expected
3. The issuer URL has trailing slashes or protocol differences (e.g., `http://` vs `https://`)

**Solution:**
1. Check your OIDC provider's configuration for its issuer URL
2. Update the IdentityProvider's `issuer` field to match exactly
3. Verify no trailing slashes or protocol mismatches:
   - ✅ `https://auth.example.com`
   - ❌ `https://auth.example.com/` (trailing slash)
   - ❌ `http://auth.example.com` (different protocol)

## Status and Monitoring

The IdentityProvider status shows validation and connectivity information:

```yaml
status:
  phase: "Ready"
  message: "Provider is accessible and configured correctly"
  lastValidation: "2024-11-11T12:00:00Z"
  connected: true
  configHash: "sha256:abc123..."
```

**Phase Values:**
- `Ready` - Provider is operational
- `Validating` - Provider configuration is being validated
- `Error` - Provider encountered an error

## Troubleshooting

### No IdentityProvider Found

```
Error: no IdentityProvider resources found; IdentityProvider is MANDATORY for operation
```

**Solution:** Create at least one IdentityProvider resource:
```bash
kubectl apply -f identity-provider.yaml
```

### All Providers Disabled

```
Error: no enabled IdentityProvider resources found; at least one enabled provider is required
```

**Solution:** Enable at least one provider by setting `disabled: false` or removing the field:
```yaml
spec:
  disabled: false
```

### Keycloak Secret Not Found

```
Error: failed to load Keycloak client secret: failed to get secret keycloak-secret/default
```

**Solution:** Ensure the secret exists in the specified namespace:
```bash
kubectl get secret keycloak-secret -n default
```

### TLS Certificate Validation Failed

```
Error: x509: certificate signed by unknown authority
```

**Solution:** Add the CA certificate to the IdentityProvider:
```yaml
oidc:
  certificateAuthority: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

Do not use `spec.oidc.insecureSkipVerify` or `spec.keycloak.insecureSkipVerify`
as a workaround. Admission, JWT/JWKS validation, the OIDC proxy, and Keycloak
group sync fail closed when IdentityProvider TLS verification is disabled.

## Multi-IDP Support (New in v0.2.0)

Breakglass now supports **multiple identity providers** allowing users to authenticate with different OIDC providers. This enables:

- **Flexible Authentication**: Users can choose their preferred identity provider
- **Gradual Migration**: Transition users from one provider to another
- **Multi-Tenant Support**: Different escalations can require different IDPs
- **Backward Compatible**: Single-IDP mode continues to work unchanged

### Multi-IDP Architecture

In multi-IDP mode:

1. **IdentityProvider CRs**: Multiple IdentityProvider resources, each with a unique issuer URL
2. **JWT Validation**: Each user token is validated against the issuer's JWKS endpoint
3. **Per-Escalation Control**: Optional `allowedIdentityProviders` field in BreakglassEscalation restricts which IDPs can access each escalation
4. **Frontend Support**: UI automatically detects multiple IDPs and provides a selection screen

### Enabling Multi-IDP

Create multiple IdentityProvider resources with different issuers:

```yaml
---
# Corporate OIDC Provider
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: corporate-oidc
spec:
  issuer: "https://auth.corp.example.com"
  clientID: "breakglass-prod"
  clientSecret:
    secretRef:
      name: corporate-secret
      namespace: breakglass-system
  disabled: false

---
# External Keycloak Instance
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: external-keycloak
spec:
  issuer: "https://keycloak.external.example.com/realms/breakglass"
  clientID: "breakglass-external"
  clientSecret:
    secretRef:
      name: keycloak-secret
      namespace: breakglass-system
  disabled: false
```

### Per-Escalation IDP Restrictions

Optionally restrict escalations to specific IDPs:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: prod-access
spec:
  escalatedGroup: prod-admins
  allowedIdentityProviders:
    - corporate-oidc  # Only corporate IDP can use this escalation
  approvers:
    groups:
      - senior-ops

---
# Escalation accessible by any IDP (or empty list = all IDPs)
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: dev-access
spec:
  escalatedGroup: dev-admins
  allowedIdentityProviders: []  # Empty = all IDPs allowed
  approvers:
    groups:
      - dev-leads
```

### Frontend IDP Selection

When multiple IDPs are available, the frontend displays:

- **IDP Selection Screen**: Users select their identity provider before login
- **Single IDP Mode**: If only one IDP is configured, the selection screen is skipped
- **IDP Status**: Disabled IDPs are shown as unavailable

### JWKS Caching

For performance, Breakglass caches JWT Key Sets (JWKS) from each provider:

- **Cache Duration**: 24 hours per key (or discovery document TTL)
- **Automatic Refresh**: Expired keys are fetched on-demand
- **Per-Issuer Caching**: Each issuer maintains independent cache

### Migration Path: Single → Multi-IDP

If you currently have a single IdentityProvider and want to add another:

1. **Existing Single IDP** (continues working):

   ```yaml
   apiVersion: breakglass.t-caas.telekom.com/v1alpha1
   kind: IdentityProvider
   metadata:
     name: primary-idp
   spec:
     issuer: "https://existing.example.com"
     # ... existing configuration
   ```

2. **Add New IDP** (users can now choose):

   ```yaml
   apiVersion: breakglass.t-caas.telekom.com/v1alpha1
   kind: IdentityProvider
   metadata:
     name: new-idp
   spec:
     issuer: "https://new.example.com"
     # ... new provider configuration
   ```

3. **No escalation changes needed** - all escalations accessible by both IDPs by default

4. **Optionally restrict** - add `allowedIdentityProviders` to specific escalations

### Multi-IDP Best Practices

1. **Unique Issuer URLs**: Each IdentityProvider must have a unique `issuer` field
2. **Naming Convention**: Use descriptive names (e.g., `corporate-oidc`, `external-keycloak`)
3. **Secret Management**: Store credentials in separate secrets per provider
4. **Test Coverage**: Verify each IDP with test escalations before production
5. **Documentation**: Document which IDPs are used for which purposes
6. **Monitoring**: Track successful/failed logins per IDP

### Troubleshooting Multi-IDP

**"Unknown issuer" error**:

- Verify JWT token's `iss` claim matches an IdentityProvider's `issuer` field
- Check JWKS endpoint accessibility from pod

**IDP selection screen not appearing**:

- System detects multi-IDP only if 2+ enabled IdentityProviders exist
- Verify both providers are `disabled: false`

**Escalation restricted but user still gets "Access Denied"**:

- User's IDP must be in `allowedIdentityProviders` list
- Check escalation configuration with: `kubectl get breakglassescalation -o yaml`

## Examples

See `/config/samples/` for complete examples:

- `breakglass_v1alpha1_identityprovider_oidc.yaml` - OIDC-only configuration
- `breakglass_v1alpha1_identityprovider_keycloak.yaml` - OIDC with Keycloak group sync
- `breakglass_v1alpha1_breakglass_escalation_multiidp.yaml` - Multi-IDP escalation configuration

## See Also

- [Installation Guide](installation.md) - How to deploy Breakglass
- [API Reference](api-reference.md) - Full API documentation
- [Advanced Features](advanced-features.md) - Group synchronization and RBAC

### Kubernetes username prefix

`spec.userIdentifierPrefix` optionally sets the literal default prefix for
Kubernetes usernames authenticated by this provider, for example
`"tdi_security_oidc:"`. The provider can also set `spec.userIdentifierClaim` to
any string-valued JWT claim. Cluster overrides take precedence over these provider
defaults, followed by the global `userIdentifierClaim` setting when no provider
mapping exists. It does not modify email addresses, JWT claims,
or group prefixes. A ClusterConfig can override it, including with an explicit
empty string to disable it; see [username prefixes](cluster-config.md#kubernetes-username-prefixes).

This prefix changes the Kubernetes authorization principal and the authenticated
API principal recorded for session ownership. Breakglass continues to read
requester email from the standard `email` claim in the verified bearer JWT; it
does not derive email from the prefixed username or fetch UserInfo. See
[OIDC identity mapping](oidc-compatibility.md#email-is-independent-from-the-kubernetes-principal).
