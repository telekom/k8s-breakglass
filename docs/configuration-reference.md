# Configuration Reference

Complete reference for the breakglass configuration file (`config.yaml`).

**Default Path**: `./config.yaml`  
**Environment Override**: `BREAKGLASS_CONFIG_PATH=/path/to/config.yaml`

## Overview

The breakglass configuration file controls:

- Server and TLS settings
- Frontend UI behavior
- Kubernetes cluster settings
- Opt-in diagnostic artifact storage and transport

**Note:** The following are **NOT** configured in config.yaml:

- **OIDC/IDP authentication** - Configured via **IdentityProvider CRDs**. See [Identity Provider documentation](identity-provider.md).
- **Email notifications** - Configured via **MailProvider CRDs**. See [Mail Provider documentation](mail-provider.md).
- **Deployment roles** - [Authorization replicas](scaling-and-leader-election.md#pattern-2-dedicated-authorization-replicas) still watch ClusterConfigs, Secret metadata and [AuditConfigs](audit-config.md) with controllers disabled. Keep browser and REST traffic on controller-enabled pods for provider discovery and mail reload.

For the ports these settings open and the peers the manager connects to, see
[Network flows](network-flows.md).

## Configuration File Format

```yaml
server:
  listenAddress: :8080

frontend:
  baseURL: https://breakglass.example.com
  brandingName: "Platform Breakglass"  # optional
  uiFlavour: "oss"  # optional

kubernetes:
  context: ""
  oidcPrefixes:
    - "oidc:"
```

**Notes:**

- Email configuration has been moved to **MailProvider CRDs** - see [Mail Provider documentation](mail-provider.md)
- OIDC/IDP configuration has been moved to **IdentityProvider CRDs** - see [Identity Provider documentation](identity-provider.md)

## Section Reference

### `artifacts` (Optional)

Disabled by default. Enabling this section requires `--enable-controllers=true`
on the process; startup rejects artifact admission without its collection and
cleanup controller. `--enable-api=false` remains valid for a controller-only
worker. Storage and signing configuration is read at startup; restart after
changing these settings or Secrets.

```yaml
artifacts:
  enabled: true
  backend: s3
  stagingDir: /var/lib/breakglass/upload-staging
  collectorImage: registry.example/breakglass/diagnostic-artifact-collector@sha256:<64-hex-digest>
  collectorImagePullSecrets: # optional, for authenticated collector registries
    - name: collector-registry
  controllerURL: https://breakglass.example.com
  uploadMaxBytes: 67108864
  # terminalRecordingMaxBytes: 67108864    # optional, 1..uploadMaxBytes
  # terminalRecordingMaxConcurrent: 2       # optional, 1..32
  # terminalRecordingSegmentBytes: 4194304 # optional: flush terminal recordings incrementally
  # terminalRecordingStrictAuthorization: true # optional: live authority check before every terminal read/write
  tokenSecretName: artifact-signing
  tokenSignerKeyID: active
  credentialRotationGrace: 30s # optional, default 0s (abort running terminal streams on rotation)
  s3:
    region: eu-central-1
    bucket: breakglass-artifacts
    prefix: evidence
    instanceID: artifact-instance-0123456789
    requireVersioned: true
    credentialsSecretName: artifact-s3
    # endpoint: https://s3.example.com  # optional S3-compatible HTTPS origin
    # usePathStyle: true
```

Replace the image placeholder with an actually published immutable digest.
`collectorImagePullSecrets` sets the collector Job Pod's `imagePullSecrets`,
covering both the collector init container and uploader. Each `name` must be
a valid Kubernetes Secret name. Administrators must provision those Secrets
in **each target debug namespace on each spoke**, using namespace-scoped
registry credentials and protecting them from requester/tenant writes. A
Secret in the controller's namespace alone is insufficient. The controller
only references the Secrets; it does not read, copy, create, or delete them.
This setting is separate from controller and debug-template image pull Secrets,
and requests cannot override it. Omit it when the registry permits anonymous
pulls or the target nodes already have registry credentials. Missing or invalid
registry credentials result in Kubernetes image pull errors.
Invalid reference names are rejected at startup before artifact dependencies
are initialized, and again before any collector resources are provisioned.
`credentialRotationGrace` (maximum `15m`, default `0s`) enables blue/green rotation of the
target credential for terminal recording: after a rotation new streams bind to the new
generation immediately, while already-running streams keep working until the grace deadline
(counted from when the controller observes the change, never beyond the session expiry), then are
revoked and closed. Only one previous generation is kept. The grace covers only credential and
trust inputs (the credential Secrets and IdentityProvider); a replaced ClusterConfig, a revoked
session, a changed target or a deleted or unreadable Secret still ends streams at once, and a stream
never starts on a credential that changed before its command ran. Use the same value on every replica: a
replica without grace ends draining streams at once. With the default, running streams are
aborted at rotation. The value is read at startup; changing it requires a controller restart.

`stagingDir` must be a writable private staging directory. Use an HTTPS origin for `controllerURL`, reachable by collector Jobs; userinfo, non-root paths, query,
and fragment components are rejected. Do not put credentials in this URL. `uploadMaxBytes` is required and must be between 1 and 536870912
bytes; recipes impose additional limits. Requests cannot override the image,
provider, signing key, target identity or these limits.
The configured controller origin is normalized before creating upload URLs.
`terminalRecordingMaxBytes` (optional) caps one terminal recording, framing
included; unset keeps the historic behaviour of allowing up to `uploadMaxBytes`.
Each frame carries a 50-byte header, so very small values abort every recorded
stream at its first frame. `terminalRecordingMaxConcurrent` (optional, default
2, maximum 32) caps live recording streams per controller replica. Each stream
buffers up to one recording in memory, so budget memory as
`terminalRecordingMaxConcurrent` times the effective byte limit
(`terminalRecordingMaxBytes`, else `uploadMaxBytes`), with about 2x headroom for
buffer growth (with `terminalRecordingSegmentBytes` set, a stream buffers only
about one segment). Zero is the "unset" value; with artifacts enabled, negative
values, a byte limit above `uploadMaxBytes` and a concurrency above 32 are
rejected at startup.
Requests exceeding the HTTP upload body limit return HTTP 413, not a retryable
storage-provider error.

`tokenSecretName` and `s3.credentialsSecretName` refer to existing Secrets in the
configured Breakglass namespace. The signing Secret contains 1–32 data keys;
each key name is its key ID and each value is at least 32 bytes. `tokenSignerKeyID`
selects one existing key; retained keys permit verification during rotation.
The S3 Secret uses `accessKeyID`, `secretAccessKey`, and optional `sessionToken`.
These credentials are not sent to collector Jobs. The administrator must grant
the controller access to those exact Secrets and provision the storage sentinel.

Choose exactly one backend subsection. S3 requires `region`, a valid general
purpose `bucket`, a 16–128 character non-whitespace `instanceID`, versioning and
matching instance sentinel. Optional `prefix` is at most 256 characters and
cannot contain NUL or line breaks. An explicit `endpoint` must be an HTTPS
origin without userinfo, non-root paths, query or fragment components.
Credentials belong only in the configured Secret. `usePathStyle` selects
path-style addressing for compatible providers.
Startup verifies the bucket/versioning/sentinel contract before exposing routes.

For `backend: local`, replace `s3` with `local`:

| Setting | Required contract |
| --- | --- |
| `privateRootAcknowledged` | `true`; storage is private to the serving process |
| `artifactRoot`, `stagingRoot` | Preprovisioned, distinct, unnested clean absolute directories, not `/` |
| `instanceID` | Stable instance identity matching both preprovisioned sentinels |
| `expectedUID`, `expectedGID` | Nonnegative numeric owner IDs matching the process and roots |
| `servingReplicas` | `1` |
| `accessMode` | `ReadWriteOnce` |
| `deploymentStrategy` | `Recreate` |
| `encryptionAcknowledged` | `true`; storage encryption is administrator-managed |
| `snapshotPolicy` | `prohibited` or `outside-breakglass-deletion-boundary` |
| `maximumObjectBytes` | 1–536870912 bytes; zero defaults to 536870912 |
| `minimumFreeBytes` | Nonnegative free-space reserve, bounded against object/header size overflow |

Local storage never substitutes for unavailable S3 and does not provision its
own directories or sentinels at startup. Provision an empty volume once with
`breakglass artifacts provision` or the opt-in
`config/components/artifact-local-provision` Job. For this backend,
`stagingDir` must be on the artifact volume; see
[local volume provisioning](diagnostic-artifacts.md#local-volume-provisioning). Configure the separate top-level
`stagingDir` as well. See [diagnostic artifacts](diagnostic-artifacts.md) for
reservation, publication, replay and cleanup behavior, and
[terminal recording](terminal-recording.md) for its additional fail-closed
generation readiness requirement. `terminalRecordingSegmentBytes` (default
off, 65536 to 67108864 when set, and at least the recording byte limit / 4096) enables
[incremental recording flush](terminal-recording.md#incremental-flush-opt-in).
`terminalRecordingStrictAuthorization` (default `false`) re-checks a recorded
stream's authority with live API reads before every terminal read and write.
By default a live check is reused for at most one second, so revocation stops
recorded terminal I/O within one second; see
[revocation and in-flight output](terminal-recording.md#revocation-and-in-flight-output).

### `stepUp` (Optional)

Draft, disabled by default. Requires a fresh (and optionally stronger)
authentication plus a single-use server challenge for critical API mutations
(PSA PSM-14.47). See the [step-up design](design/step-up-authentication.md);
the action list is pending confirmation by Platform IAM.

```yaml
stepUp:
  enabled: true
  maxAuthAge: 5m          # max age of the token's auth_time claim
  requiredACR: ["gold"]   # optional: accepted acr claim values
  actions: []             # empty = session.request, session.approve,
                          # session.cancel, debugSession.create, debugSession.approve
```

| Field | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Turns step-up on. When off, nothing changes. |
| `maxAuthAge` | unset | Go duration, at least `1s`. Tokens with an older or missing `auth_time` get `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="..."` (RFC 9470). |
| `requiredACR` | unset | Accepted `acr` values; others get the same `401` with `acr_values`. On its own it does not check how old the authentication is. |
| `actions` | proposed list | Action names from the catalogue in the design doc. Unknown names stop startup. |

`enabled: true` needs `maxAuthAge` or `requiredACR`. `requiredACR` without
`maxAuthAge` accepts an authentication of any age, so it does not meet the
PSM-14.47 freshness requirement; the controller logs a warning at startup. A request that passes the
check gets `428` with an `X-Breakglass-Step-Up-Challenge` header and must be
repeated unchanged (same path, query and body) with that header. A user can have
100 pending challenges; above that the API answers `429` with `Retry-After` until they expire
after two minutes. At 10,000 pending challenges of all users it answers `503`. Challenges live in memory per replica: use session affinity when
several API replicas run.

### `server`

HTTP server configuration.

#### `listenAddress`

The address and port the HTTP server binds to.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `:8080` |
| **Example** | `:8080`, `0.0.0.0:8080`, `127.0.0.1:3000` |

```yaml
server:
  listenAddress: :8080
```

#### `tlsCertFile` (Optional)

Path to TLS certificate file for HTTPS.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (HTTP only) |
| **Example** | `/etc/breakglass/tls.crt`, `/var/secrets/cert.pem` |

```yaml
server:
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key
```

**Note**: Both `tlsCertFile` and `tlsKeyFile` must be set for HTTPS to work.

#### `tlsKeyFile` (Optional)

Path to TLS private key file for HTTPS.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (HTTP only) |
| **Example** | `/etc/breakglass/tls.key`, `/var/secrets/key.pem` |

#### `clientAuth` (Optional)

TLS client-certificate (mutual TLS) policy for the HTTPS server. Only valid
when `tlsCertFile` and `tlsKeyFile` are set.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `none` (today's behaviour: no client certificate is requested) |
| **Values** | `none`, `request`, `verifyIfGiven`, `require` |

| Mode | Go `tls.ClientAuthType` | Behaviour |
|------|-------------------------|-----------|
| `none` | `NoClientCert` | No client certificate is requested. |
| `request` | `RequestClientCert` | A certificate is requested but neither required nor verified. Informational only; not an access control. |
| `verifyIfGiven` | `VerifyClientCertIfGiven` | Clients without a certificate are accepted; a presented certificate must chain to `clientCAFile`. Use it to roll out mTLS before switching to `require`. |
| `require` | `RequireAndVerifyClientCert` | Every TLS connection must present a certificate that chains to `clientCAFile`. |

mTLS is enforced at the TLS handshake and applies to every route on
`listenAddress`, including the frontend, the REST API and the SAR
authorization webhook. Under `require`:

- browsers need a client certificate, or a TLS-terminating ingress or proxy
  must present one to the backend (re-encrypt with a client certificate);
- the kube-apiserver authorization webhook kubeconfig of **every** spoke
  cluster needs `client-certificate`/`client-key` (or the `-data` variants)
  signed by `clientCAFile`. Without it the apiserver cannot reach the webhook,
  and requests that depend on breakglass are denied or fall through to the
  next authorizer, depending on the apiserver's webhook failure policy;
- `bgctl` cannot present a client certificate today, so it cannot reach a
  server running `require`. Use `verifyIfGiven`, or put a proxy in front
  that presents a certificate. Other API clients need a client certificate.

Only the `listenAddress` server is affected. These listeners keep their own
TLS settings and ignore `clientAuth`: health probes
(`--health-probe-bind-address`, default `:8082`), controller metrics
(`--metrics-bind-address`, default `:8081`), webhook metrics
(`--webhooks-metrics-bind-address`) and the CRD validating webhook server
(`--webhook-bind-address`, default `:9443`).

mTLS here is transport-only. The server never reads the subject, SANs or any
other field of the client certificate: any certificate that chains to
`clientCAFile` is admitted, and it grants no identity, groups or permissions.
OIDC authentication and authorization are unchanged. Use a dedicated client
CA that signs only the intended clients, not a cluster CA that also signs
kubelet or user certificates. The dedicated webhook listener
([`webhook`](#webhook-optional)) has its own `clientAuth` and does check the
client certificate against the cluster name.

#### `clientCAFile` (Optional)

Path to a PEM bundle of CA certificates that sign accepted client
certificates. Required for `clientAuth: verifyIfGiven` and `require`; rejected
for `none` and `request`, so a CA is never configured without being enforced.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (no client CA) |
| **Example** | `/etc/breakglass/client-ca/ca.crt` |

```yaml
server:
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key
  clientAuth: require
  clientCAFile: /etc/breakglass/client-ca/ca.crt
```

When the frontend or API is enabled, the controller validates `clientAuth`
and `clientCAFile` at startup and refuses to start on an unknown mode, a
missing or empty CA bundle, or a mode/CA mismatch. Cleanup-only and
webhook-only deployments (`--enable-frontend=false --enable-api=false`) do not
start this listener and skip the check, so they can share the config without
mounting the client CA. The server re-reads the file while it runs (see
[`tlsReloadDisabled`](#tlsreloaddisabled-optional)). During a rotation, put the
old and the new CA in the same bundle until every client has a certificate from
the new CA.

#### `tlsReloadDisabled` (Optional)

By default the HTTPS server reloads `tlsCertFile`/`tlsKeyFile` and
`clientCAFile` when they change, so a renewed certificate (for example from
cert-manager into a mounted Secret) is served without a pod restart.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` (reload) |

- The certificate and key are watched with controller-runtime's
  `certwatcher` (file events, plus a poll every 10 seconds). The client CA
  bundle is re-read every 10 seconds.
- A change applies to new TLS connections. Established keep-alive
  connections keep the certificate they were opened with.
- A Secret volume update reaches the pod after the kubelet sync (up to about
  a minute), then within 10 seconds of that.
- A file that cannot be read or parsed (for example a key that does not match
  the certificate, or a CA bundle with a truncated certificate, during a
  partial write) is logged and the previous certificate or CA bundle stays in
  use. A CA bundle is published only when every certificate in it parses.
- A resumed TLS session is verified against the current client CA bundle, so a
  client of a removed CA cannot resume a session either.
- Startup validation is unchanged: missing or invalid files at startup still
  stop the server.

`tlsReloadDisabled: true` restores the previous behaviour: the files are read
once at startup and the pods must be restarted after a rotation. This is a
transitional opt-out and will be removed in a future release.

```yaml
server:
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key
  tlsReloadDisabled: true # transitional: read the files once at startup
```

#### `tlsAcceptPlainHTTP` (Optional)

Serves plain HTTP on the HTTPS listener as well, for the move of a proxy (for
example an ingress controller) from HTTP to HTTPS without failed requests.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` (HTTPS only) |

- The listener reads the first byte of each connection. A TLS handshake
  record (`0x16`) starts TLS with the normal server policy (certificate,
  reload, TLS 1.2 minimum, HTTP/2 and HTTP/1.1). Any other byte is served as
  plain HTTP. A connection that sends nothing for 10 seconds is closed.
- Needs `tlsCertFile` and `tlsKeyFile`. It cannot be combined with
  `clientAuth` (other than `none`): a plain HTTP connection carries no client
  certificate. The controller does not start with such a configuration.
- The dedicated [`webhook`](#webhook-optional) listener never accepts plain
  HTTP.
- The startup log names it: `Starting HTTPS server ... "acceptPlainHTTP": true`
  and a warning.

Plain HTTP exposes tokens on the network. Use the option only for the
migration, and in this order, so that no request fails:

1. Roll out the server with `tlsCertFile`, `tlsKeyFile` and
   `tlsAcceptPlainHTTP: true`. The proxy still uses HTTP.
2. Switch the proxy to HTTPS (with certificate verification).
3. Roll out the server without `tlsAcceptPlainHTTP`.

To go back, reverse the steps.

```yaml
server:
  listenAddress: 0.0.0.0:8080
  tlsCertFile: /etc/breakglass/tls/tls.crt
  tlsKeyFile: /etc/breakglass/tls/tls.key
  tlsAcceptPlainHTTP: true # migration only: remove when the proxy uses HTTPS
```

#### `webhook` (Optional)

A dedicated HTTPS listener for the SubjectAccessReview authorization webhook,
with its own client-certificate policy and a per-cluster identity check.
Unset (empty `listenAddress`) keeps today's behaviour: the webhook is served
only on `listenAddress`. See
[Dedicated mTLS listener](webhook-setup.md#dedicated-mtls-listener) for the
kube-apiserver side.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `listenAddress` | `string` | `` (off) | Address of the webhook listener, for example `:8443`. Needs `tlsCertFile`/`tlsKeyFile` (the listener serves the same certificate, reloaded like the main listener) and must differ from `server.listenAddress`. |
| `clientAuth` | `string` | `none` | Client-certificate policy of this listener, with the values of [`clientAuth`](#clientauth-optional). Independent of `server.clientAuth`. |
| `clientCAFile` | `string` | `` | PEM bundle of the CAs that sign kube-apiserver client certificates. Required for `verifyIfGiven` and `require`; reloaded like [`clientCAFile`](#clientcafile-optional). |
| `requireCommonNameMatch` | `bool` | `true` when `clientAuth: require`, else `false` | Reject (HTTP 403) a verified client certificate that does not name the cluster in the request path. Needs `clientAuth: verifyIfGiven` or `require`. `false` is a transitional escape and will be removed in a future release. |
| `disableOnMainListener` | `bool` | `false` | Remove the webhook routes from `server.listenAddress`; they answer 404 there. |

The listener serves only `/api/breakglass/webhook/authorize/{cluster-name}` and
the legacy `/breakglass/webhook/authorize/{cluster-name}`, with the SAR rate
limiter but without the frontend, the REST API, CORS or the OIDC proxy.

**Cluster identity.** With `requireCommonNameMatch` in effect, a verified
client certificate must name `{cluster-name}`:

- if the certificate has DNS subject alternative names, one of them must equal
  `{cluster-name}` exactly; the common name is ignored;
- if it has no DNS SANs but other SANs of any type (IP, URI, email, or types
  such as `otherName` or `registeredID`), it never matches; the common name
  is ignored;
- only a certificate without a subjectAltName extension is matched by its
  subject common name, which must equal `{cluster-name}` exactly.

Matching is an exact, case-sensitive string comparison, without wildcards.
Because the common name counts only when there are no SANs at all, a
certificate cannot claim a second cluster through its CN. Issue each
kube-apiserver a certificate whose DNS SAN is its `ClusterConfig` name (or,
for a certificate without SANs, whose CN is). Under `verifyIfGiven`, a request
without a client certificate is not checked; use `require` to make the
identity mandatory.

```yaml
server:
  listenAddress: :8080
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key
  webhook:
    listenAddress: :8443
    clientAuth: require
    clientCAFile: /etc/breakglass/apiserver-ca/ca.crt
    # requireCommonNameMatch: true # default under require
    disableOnMainListener: true
```

The controller validates `server.webhook` at startup together with
`clientAuth`, and refuses to start on an invalid combination. The listener
uses [`timeouts`](#timeouts-optional). If either listener cannot bind its
address, the controller shuts down instead of running without it, and on
shutdown both listeners drain concurrently within `shutdownTimeout`.

---

#### `allowedOrigins`

Explicit list of browser origins allowed to make credentialed API requests (CORS).

| Property | Value |
|----------|-------|
| **Type** | `[]string` |
| **Default** | Empty (no origins allowed). When `BREAKGLASS_ALLOW_DEFAULT_ORIGINS=true` is set **and** no custom origins are configured, falls back to local development origins: `https://localhost:8443`, `http://localhost:28081`, `http://localhost:28080`, `http://localhost:5173` |
| **Example** | `https://breakglass.example.com`, `https://admin.example.net` |

```yaml
server:
  allowedOrigins:
    - https://breakglass.example.com
    - https://admin.example.net
```

**Notes:**

- These origins must include scheme + host (and optional port); paths are ignored.
- Requests whose `Origin` header is not on this list are rejected before hitting any handler—even if the CORS middleware is bypassed.
- When left empty, the server falls back to a safe set of localhost origins plus the configured `frontend.baseURL` for developer convenience.
- **Important:** If you specify custom `allowedOrigins`, the frontend base URL is *not* auto-included. Add the UI origin explicitly whenever you override this list.

**Operational Guidance - CORS Origins:**

| Scenario | Recommended Configuration |
|----------|---------------------------|
| Single domain deployment | Add only `https://breakglass.yourdomain.com` |
| Multi-region with CDN | Add each CDN endpoint origin (e.g., `https://breakglass-us.example.com`, `https://breakglass-eu.example.com`) |
| Development + Production | Use separate config files; never include `localhost` origins in production |
| Behind reverse proxy | Use the external-facing origin, not internal service names |

**Security Best Practices:**

1. **Never use wildcard origins** (`*`) - Breakglass explicitly rejects wildcard CORS.
2. **Audit origins regularly** - Remove stale or decommissioned frontend URLs.
3. **Use HTTPS only** in production - HTTP origins should only appear in development configs.
4. **Match exactly** - `https://breakglass.example.com` and `https://breakglass.example.com:443` are treated as different origins.

**Troubleshooting CORS Issues:**

```bash
# Check if origin is allowed (look for blocked_request_origin in logs)
kubectl logs -n breakglass-system -l app=breakglass | grep blocked_request_origin

# Verify CORS headers in response
curl -v -H "Origin: https://breakglass.example.com" https://api.breakglass.example.com/api/config
```

---

#### `trustedProxies` (Optional)

List of CIDR ranges or IP addresses of trusted reverse proxies for `X-Forwarded-For` header processing.

| Property | Value |
|----------|-------|
| **Type** | `[]string` |
| **Default** | `[]` (trust no proxies - safe default) |
| **Example** | `["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]` |

```yaml
server:
  trustedProxies:
    - 10.0.0.0/8      # Private networks
    - 172.16.0.0/12   # Private networks
    - 127.0.0.1       # Loopback
```

**Notes:**

- When set, Gin uses `X-Forwarded-For` headers from these proxies to determine client IP.
- When empty (default), the server uses the direct connection IP for rate limiting and logging.
- **Security Warning:** Only trust proxies you control. Untrusted proxies can spoof client IPs.

> **⚠️ Important:** Misconfiguring trusted proxies can allow attackers to bypass rate limiting by
> spoofing the `X-Forwarded-For` header. See [Security Best Practices: Rate Limiting](./security-best-practices.md#rate-limiting)
> for detailed guidance and best practices.

**Operational Guidance - Trusted Proxies:**

| Deployment | Recommended Configuration |
|------------|---------------------------|
| Direct (no proxy) | Leave empty `[]` |
| Kubernetes Ingress (NGINX) | Add pod network CIDR (e.g., `10.244.0.0/16`) |
| Cloud Load Balancer | Add LB IP ranges (check cloud provider docs) |
| Multiple proxy layers | Add all proxy layer CIDRs |

---

#### `hardenedIDPHints` (Optional)

Controls whether identity provider names are exposed in authorization error messages.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Secure Setting** | `true` |

```yaml
server:
  hardenedIDPHints: true
```

**Behavior:**

- `false` (default): When authentication fails due to an unknown token issuer, the error message lists available identity providers to help users identify which IDP to use.
  - Example: `"Your token issuer 'https://wrong.issuer.com' is not configured. Available providers: keycloak, azure-ad"`

- `true` (hardened): Error messages do not expose configured identity provider names, preventing reconnaissance attacks.
  - Example: `"Your token issuer is not configured for this cluster"`

**Security Considerations:**

- In high-security environments, set `hardenedIDPHints: true` to prevent attackers from discovering which identity providers are configured.
- In user-friendly environments (e.g., internal platforms), leave as `false` to help users troubleshoot authentication issues.

---

#### `allowOIDCProxyRedirects` (Optional)

Controls whether the unauthenticated OIDC proxy (`/api/oidc/authority/*`) follows upstream `30x` responses.

| Property | Value |
|----------|-------|
| **Type** | `*bool` |
| **Default** | unset (equivalent to `false` — redirects are refused) |
| **Secure Setting** | unset / `false` |

```yaml
server:
  # Leave unset. Only enable for a non-conforming identity provider.
  allowOIDCProxyRedirects: true
```

**Behavior:**

- unset or `false` (default, secure): The proxy never follows redirects. The upstream `30x` status is relayed to the caller with `Location` and `Set-Cookie` stripped by the response-header allowlist.
- `true`: Go's default redirect handling is restored (up to 10 hops) and a warning is logged at startup.

**Security Considerations:**

- The OIDC proxy validates only the **first** hop against the configured-authority allowlist. Redirect targets are never re-checked, so enabling this lets a trusted-but-redirecting identity provider drive server-side requests to arbitrary hosts — server-side request forgery (CWE-918).
- The endpoints the proxy is permitted to reach (discovery, JWKS, token, userinfo, introspection, revocation) are specified to be served directly and have no legitimate need to redirect. Keycloak, Entra ID, and Okta all serve discovery and JWKS without redirecting.
- Existing deployments are unaffected by the default: the field is optional and its zero value reproduces the secure behaviour.

See [OIDC Proxy Egress Controls](security-best-practices.md#oidc-proxy-egress-controls) for the full defence-in-depth description.

---

#### `timeouts` (Optional)

HTTP server timeout configuration. All duration values are Go duration strings (e.g. `"30s"`, `"2m"`, `"1h"`). When omitted, sensible production defaults are applied automatically.

```yaml
server:
  timeouts:
    readTimeout: "30s"
    readHeaderTimeout: "10s"
    writeTimeout: "60s"
    idleTimeout: "120s"
    maxHeaderBytes: 1048576
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `readTimeout` | `string` | `"30s"` | Maximum duration for reading the entire request, including the body |
| `readHeaderTimeout` | `string` | `"10s"` | Maximum duration for reading request headers only |
| `writeTimeout` | `string` | `"60s"` | Maximum duration before timing out writes of the response |
| `idleTimeout` | `string` | `"120s"` | Maximum duration an idle (keep-alive) connection remains open |
| `maxHeaderBytes` | `int` | `1048576` | Maximum size of request headers in bytes (1 MB) |

**Notes:**

- `writeTimeout` controls the maximum duration for writing a response. Note that for streaming/SSE endpoints, a short `writeTimeout` will terminate long-lived connections; increase it accordingly.
- Invalid, empty, or non-positive duration strings silently fall back to the default value.
- These defaults are suitable for most production deployments. Only override them if you have specific requirements (e.g., large file uploads, long-running SSE connections).

**Tuning guidance:**

| Scenario | Recommended Change |
|----------|--------------------|
| High-latency networks | Increase `readTimeout` to `"60s"` |
| Large request headers/cookies | Increase `maxHeaderBytes` |
| Streaming/SSE endpoints | Increase `writeTimeout` to `"300s"` or more |
| Aggressive idle cleanup | Decrease `idleTimeout` to `"30s"` |

---

#### `shutdownTimeout` (Optional)

Controls how long the server waits for in-flight requests to complete during graceful shutdown.

| Property | Value |
|----------|-------|
| **Type** | `string` (Go duration) |
| **Default** | `"30s"` |
| **Example** | `"60s"`, `"2m"` |

```yaml
server:
  shutdownTimeout: "60s"
```

**Notes:**

- During shutdown, the server stops accepting new connections and waits for existing requests to complete.
- If in-flight requests don't finish within this timeout, they are forcibly terminated.
- Increase this value if your deployment handles long-running operations (e.g., large escalation approvals with external webhooks).

---

#### `enableActivityTracking` (Optional)

Enables buffered session activity tracking. When true, the webhook records per-session `lastActivity` timestamps and request counts via a background flush goroutine. When false (default), only Prometheus counters are incremented — no status writes occur.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |
| **Example** | `true` |

```yaml
server:
  enableActivityTracking: true
```

**Notes:**

- Enabling this introduces periodic status subresource writes to the API server for each active session.
- Useful for idle timeout detection and usage analytics dashboards.
- When disabled, activity metrics are still available via Prometheus counters (`breakglass_session_activity_requests_total`).

---

### `frontend`

Frontend UI configuration.

#### `baseURL`

Base URL of the breakglass frontend (for redirects and links).

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Required** | Recommended |
| **Example** | `https://breakglass.example.com`, `http://localhost:5173` |

```yaml
frontend:
  baseURL: https://breakglass.example.com
```

Used for:

- OIDC redirect URIs
- Links in email notifications
- Frontend JavaScript API calls
- **Webhook authorization messages** - When access is denied, the webhook response includes a link to this URL so users can request access via the UI

**Important**: This URL must be resolvable by users' browsers. In production deployments, always set this to the externally accessible URL of your breakglass frontend. Using `localhost` URLs in production will result in confusing error messages for users. If omitted, OIDC redirects, email links, and webhook denial messages will lack a usable frontend URL.

#### `brandingName` (Optional)

Custom product name displayed in UI header and page title.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (neutral placeholder) |
| **Example** | `Example Breakglass`, `Platform Breakglass` |

```yaml
frontend:
  brandingName: "Platform Breakglass"
```

When set, displayed in:

- Page title (`<title>`)
- Header/navbar
- Email subjects
- Notifications

#### `uiFlavour` (Optional)

UI theme/appearance at runtime.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `oss` |
| **Valid Values** | `oss`, `telekom`, `neutral` |
| **Example** | `telekom` |

```yaml
frontend:
  uiFlavour: "telekom"
```

**Options:**

- `oss` - OSS neutral theme (default, suitable for all organizations)
- `telekom` - Deutsche Telekom branded theme
- `neutral` - Neutral theme (equivalent to `oss`)

**Note**: This controls the Scale UI components appearance (colors, styles). The actual theme must be built into the container image.

#### `monitorSession` (Optional)

End the UI session when the identity provider session ends.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `true` |
| **Example** | `false` |

```yaml
frontend:
  monitorSession: false  # transitional opt-out
```

The UI uses OIDC Session Management: it loads the `check_session_iframe` that
the identity provider publishes in its discovery document in a hidden iframe and
polls it every 2 seconds. When the user signs out at the identity provider (for
example at the SSO portal or in another tab), the UI removes its tokens and
shows the login page. With multiple identity providers the UI watches the one
the user signed in with. The Content Security Policy already allows the
identity provider origins in `frame-src`.

Requirements and limits:

- The identity provider must publish `check_session_iframe`. Keycloak does.
  Without it the UI logs one warning and the session ends when the access token
  expires.
- The UI origin must be a Web Origin of the client. Keycloak answers the
  iframe's `init` request with 403 otherwise.
- The `check_session_iframe` origin must be in `frame-src`, which lists the
  origins of the configured authorities (for Keycloak, `baseURL`). If the
  identity provider publishes a different public hostname in its discovery
  document, the browser blocks the iframe and the session ends at token expiry.
- The iframe reads the identity provider's session cookie in a third-party
  context. Browsers that block or partition third-party cookies hide it:
  Safari and Firefox by default, Chrome when the user blocks them. The UI detects this, logs one warning, stops
  monitoring and keeps today's behaviour: the session ends when the access token
  expires. The access token lifetime of the identity provider is then the upper
  bound of the UI session. The UI counts the iframe as working once it has
  confirmed the session in the browser tab; a logout within the first poll
  (about 2 seconds) after the first login in a tab is noticed at token expiry.
- The iframe sees the session cookie, not the server-side session. When an
  administrator ends a session in the identity provider without the browser
  being involved, the UI notices at token expiry.
- The API is stateless. An access token that was issued before the logout stays
  valid until it expires.

`false` restores the previous behaviour, in which the UI session lasts until the
access token expires. This is a transitional escape hatch and may be removed in
a later release.

---

### `mail` (DEPRECATED - REMOVED)

⚠️ **DEPRECATED**: The `mail` configuration section has been **removed** in favor of **MailProvider CRDs**.

**Migration Required**: Email configuration is now managed via Kubernetes Custom Resources. This provides:

- Multiple SMTP provider support
- Per-escalation provider selection
- Dynamic reconfiguration without restarts
- Secret-based credential management
- Built-in health checking and status reporting
- Provider-specific metrics

**New Approach**: Create a **MailProvider** resource:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: MailProvider
metadata:
  name: production-smtp
spec:
  displayName: "Production SMTP"
  default: true
  smtp:
    host: smtp.example.com
    port: 587
    username: breakglass@example.com
    passwordRef:
      name: smtp-credentials
      namespace: breakglass-system
      key: password
  sender:
    address: noreply@example.com
    name: "Breakglass System"
  retry:
    count: 3
    initialBackoffMs: 100
    queueSize: 1000
```

See [Mail Provider Documentation](./mail-provider.md) for complete configuration options, validation rules, and examples.

---

### `kubernetes`

Kubernetes cluster access configuration.

#### `context` (Optional)

kubectl context to use for cluster access.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `` (current context) |
| **Example** | `kubernetes-admin@kubernetes` |

```yaml
kubernetes:
  context: ""
```

If empty, uses the current context from `~/.kube/config`.

#### `oidcPrefixes`

List of prefixes to strip from OIDC user group names for cluster matching.

| Property | Value |
|----------|-------|
| **Type** | `[]string` |
| **Default** | `[]` (empty, no prefix is stripped; the sample `config/default/config.yaml` sets `["oidc:"]`) |
| **Example** | `["oidc:", "keycloak:", "adfs/"]` |

```yaml
kubernetes:
  oidcPrefixes:
    - "oidc:"
    - "keycloak:"
```

**Purpose**: Normalizes group names across different OIDC providers.

**Example**:

- OIDC provider returns: `oidc:site-reliability-engineers`
- After prefix stripping: `site-reliability-engineers`
- Matched against: BreakglassEscalation `allowed.groups: ["site-reliability-engineers"]`

#### `approverGroupCaseInsensitiveFallback` (Optional, transitional)

Keycloak approver group sync resolves a configured approver group only by its
exact, case-sensitive name (Keycloak exact search). Group names such as ZAM
roles (`dttcaas-<tenant>_<scope>_<privilege>`) are distinct identities when
they differ only in case.

| Property | Value |
|----------|-------|
| **Type** | `bool` |
| **Default** | `false` |

Setting it to `true` is a transitional opt-out for deployments whose escalations
spell a group in a different case than Keycloak: group sync then searches
case-insensitively and accepts a case-insensitive match when no exact match
exists and exactly one group matches. It never restores "first match wins":
two or more candidates always fail closed with the `ApproverGroupAmbiguous`
event. Token-group approval (the approver's own `groups` claim) stays exact in
both modes. Read at startup; restart the controller after changing it. Fix the
escalation spelling and remove the setting; it will be removed in a future
release.

```yaml
kubernetes:
  approverGroupCaseInsensitiveFallback: false
```

#### `clusterConfigCheckInterval` (Optional)

Interval for checking ClusterConfig resource validity.

| Property | Value |
|----------|-------|
| **Type** | `duration string` |
| **Default** | `10m` |
| **Example** | `5m`, `30m`, `1h` |

```yaml
kubernetes:
  clusterConfigCheckInterval: "10m"
```

Valid formats: `30s`, `5m`, `1h`

**Note**: Can also be set via CLI flag `--cluster-config-check-interval` (takes precedence).

#### `userIdentifierPrefix` (Optional)

`IdentityProvider.spec.userIdentifierPrefix` supplies a literal username prefix.
`ClusterConfig.spec.userIdentifierPrefix` overrides it; an explicit empty string
disables it. See [cluster username prefixes](cluster-config.md#kubernetes-username-prefixes).

#### `userIdentifierClaim` (Optional)

Specifies which OIDC claim to use as the user identifier for session matching. This is a global default that can be overridden per-cluster in ClusterConfig.

| Property | Value |
|----------|-------|
| **Type** | `string` |
| **Default** | `email` |
| **Valid Values** | Any non-empty JWT claim name, such as `email`, `preferred_username`, `sub`, `upn`, or `employee_id` |

```yaml
kubernetes:
  userIdentifierClaim: "email"
```

**Purpose**: Controls which JWT claim is used to identify users when creating sessions. This value is stored in `spec.user` of BreakglassSession and must match the claim configured in spoke clusters' OIDC `claimMappings.username.claim`.

**Priority**: ClusterConfig setting > IdentityProvider default > Global config > Default (email)

For Kubernetes structured authentication, configure `kubernetesIdentity` instead;
it supports the API server's claim mappings, CEL validation rules, and user
validation rules. The shorthand claim and prefix fields cannot be combined with
that structured policy.

**Example**:

If your spoke clusters are configured with OIDC like:
```yaml
# kube-apiserver OIDC flags on spoke cluster
--oidc-username-claim=preferred_username
```

Then set:
```yaml
kubernetes:
  userIdentifierClaim: "preferred_username"
```

This ensures that when the spoke cluster sends SubjectAccessReview requests to the hub, the username in the SAR matches the user identifier stored in the session.

---

## Complete Example

```yaml
# Server configuration
server:
  listenAddress: :8080
  tlsCertFile: /etc/breakglass/tls.crt
  tlsKeyFile: /etc/breakglass/tls.key

# Frontend UI configuration
frontend:
  baseURL: https://breakglass.example.com
  brandingName: "Platform Breakglass"
  uiFlavour: "telekom"

# Kubernetes cluster settings
kubernetes:
  context: ""
  clusterConfigCheckInterval: "10m"
  userIdentifierClaim: "email"  # Which OIDC claim to use for user matching
  oidcPrefixes:
    - "oidc:"
    - "keycloak:"
```

**Notes:**

- **OIDC/IDP configuration** (authority, clientID, JWKS, etc.) is now managed via **IdentityProvider CRDs**. See [Identity Provider documentation](identity-provider.md).
- **Email notifications** are now managed via **MailProvider CRDs**. See [Mail Provider documentation](mail-provider.md).

## Environment Variables

Some settings can be overridden via environment variables:

| Setting | Environment Variable | Priority |
|---------|----------------------|----------|
| Config file path | `BREAKGLASS_CONFIG_PATH` | 1 (highest) |
| Disable email | `BREAKGLASS_DISABLE_EMAIL` | 1 (highest) |
| Enable default CORS origins | `BREAKGLASS_ALLOW_DEFAULT_ORIGINS` | 1 (highest) |

```bash
# Use custom config file
export BREAKGLASS_CONFIG_PATH=/etc/breakglass/production.yaml
breakglass-controller

# Disable email notifications
export BREAKGLASS_DISABLE_EMAIL=true
breakglass-controller

# Enable default localhost CORS origins (useful for local development)
# When set to "true" and no custom origins are configured, falls back to
# http://localhost:5173, http://localhost:28080, http://localhost:28081,
# and https://localhost:8443 as the CORS allow-list.
# Has no effect when custom origins are explicitly configured.
export BREAKGLASS_ALLOW_DEFAULT_ORIGINS=true
breakglass-controller
```

#### `BREAKGLASS_ALLOW_DEFAULT_ORIGINS`

When `server.allowedOrigins` is empty and this variable is set to `true`, `1`, or `yes`, the API server includes a set of default localhost-based origins in the CORS allowlist:

- `https://localhost:8443`
- `http://localhost:28081`
- `http://localhost:28080`
- `http://localhost:5173` (Vite dev server)

**⚠️ Warning:** This is intended for local development only. Never set this in production — always configure explicit `server.allowedOrigins` instead.

## Configuration Loading

Breakglass loads configuration in this order:

1. **Read config file** from `--config-path` (or `BREAKGLASS_CONFIG_PATH`)
2. **Apply environment variable overrides** (for specific settings)
3. **Apply CLI flag overrides** (for flags)
4. **Use defaults** for unset values

**Priority** (highest to lowest):

1. CLI flags
2. Environment variables
3. Config file
4. Default values

## Validation

Breakglass checks configuration on startup:

- **REQUIRED**: `frontend.baseURL`
- **RECOMMENDED**: At least one IdentityProvider CRD should exist in the cluster
- **RECOMMENDED**: At least one MailProvider CRD (unless `--disable-email` flag set)

**If IdentityProvider is missing**: The controller logs a warning and continues with limited functionality (API authentication will not work until an IdentityProvider is created). Mail sending is also best-effort.

```text
WARN: No IdentityProvider resources found - session/escalation features will be limited until one is created
```

## Secrets and Sensitive Data

For sensitive data in configuration files:

1. **Use Kubernetes Secrets** to store the config file
2. **Mount as volume** in pod
3. **Reference via `--config-path` flag**

**Example:**

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: breakglass-config
  namespace: breakglass-system
type: Opaque
data:
  config.yaml: |
    YXV0aG9yaXphdGlvbnNlcnZlcjoKICB... # Base64 encoded
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: breakglass-manager
spec:
  template:
    spec:
      containers:
      - name: breakglass
        args:
          - --config-path=/etc/breakglass/config.yaml
        volumeMounts:
        - name: config
          mountPath: /etc/breakglass
          readOnly: true
      volumes:
      - name: config
        secret:
          secretName: breakglass-config
```

## Timeouts and Rate Limiting

### HTTP Server Timeouts

The breakglass API server applies sensible defaults for HTTP timeouts. These are not configurable via config.yaml but can be tuned via environment variables or by modifying the deployment.

| Timeout | Default | Purpose |
|---------|---------|---------|
| Read Timeout | 30s | Maximum time to read request body |
| Write Timeout | 30s | Maximum time to write response |
| Idle Timeout | 120s | Keep-alive connection timeout |
| Shutdown Timeout | 30s | Grace period for in-flight requests during shutdown |

**Operational Guidance - Timeouts:**

```yaml
# Kubernetes deployment with custom timeouts
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
      - name: controller
        # Configure terminationGracePeriodSeconds to allow graceful shutdown
        # Should be >= server shutdown timeout (30s) + buffer
        terminationGracePeriodSeconds: 45
        livenessProbe:
          httpGet:
            path: /healthz
            port: 8082
          timeoutSeconds: 5
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /readyz
            port: 8082
          timeoutSeconds: 5
          periodSeconds: 5
```

### Rate Limiting

Breakglass implements multi-tier rate limiting to protect against DoS attacks while allowing legitimate traffic. See [Rate Limiting](./rate-limiting.md) for the full reference including architecture, debugging guidance, and tuning options.

| Tier | Limit | Burst | Scope | Applied To |
|------|-------|-------|-------|------------|
| Main API (before auth) | 20 req/s | 50 | Per IP | Except static assets and the registered SAR POSTs |
| Authenticated (unauthenticated path) | 10 req/s | 20 | Per IP | Public API endpoints without valid JWT |
| Authenticated (with valid JWT) | 50 req/s | 100 | Per user | Public API endpoints with valid JWT |
| SAR Webhook | 1000 req/s | 5000 | Per IP | SubjectAccessReview POSTs, shared across both aliases and listeners in one pod |
| Session creation | 10 req/min | 1 | Per user | `POST /api/breakglassSessions` in addition to ordinary API limits |

> **Note:** The session-creation-specific rate limiter for `POST /api/breakglassSessions` emits a `Retry-After` header (integer seconds) on `429` responses. Other rate limiters (global per-IP, authenticated per-user middleware) do not emit `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, or `X-RateLimit-Reset` headers. Clients should implement exponential backoff for `429` responses without these headers.

**Operational Guidance - Rate Limiting:**

1. **Static asset exclusions:** Requests to `/assets/` and `/favicon` paths bypass the public rate limiter.

2. **Dual-layer limiting:** Requests to authentication-optional endpoints (e.g., `/api/config`) hit the main per-IP limiter first, then the authenticated limiter. The per-IP ceiling still applies to valid users. SAR POSTs use the separate SAR limiter instead.

3. **IP-based vs User-based limiting:**
   - Unauthenticated requests are limited by source IP
   - On auth-required endpoints, authenticated requests are limited by the JWT `email` claim; if `email` is missing, the rate limiter internally keys by client IP but the handler rejects the request (a valid email identity is required)
   - On auth-optional endpoints (e.g., `/api/config`), the middleware extracts user identity from the JWT `email` claim with fallback to `sub` (subject)
   - Behind proxies, ensure `trustedProxies` is configured correctly for accurate IP detection

4. **Inbound and outbound limits are independent.** `pkg/ratelimit/ratelimit.go` defines HTTP admission per source IP. `pkg/cluster/cache.go` defines separate webhook client defaults per spoke. Both start at 1,000/s with burst 5,000 for authorization. `ClusterConfig.spec.qps` and `spec.burst` control outbound spoke clients, not HTTP admission. See [hub and spoke budgets](./performance.md#understand-overload).

5. **Memory management:** Rate limiter entries are automatically cleaned up. Unused per-IP entries expire after 5 minutes; per-user entries expire after 10 minutes. Cleanup runs every 60 seconds.

### Approver Resolution Limits

When a `BreakglassSession` is created, the controller resolves all potential approvers from configured `BreakglassEscalation` resources. To prevent resource exhaustion from extremely large groups (e.g., misconfigured LDAP groups containing thousands of members), the controller enforces hard limits on approver resolution:

| Limit | Value | Purpose |
|-------|-------|---------|
| MaxApproverGroupMembers | 1,000 | Maximum members resolved per individual approver group |
| MaxTotalApprovers | 5,000 | Maximum total approvers across all matched escalations |

**Behavior when limits are exceeded:**

1. **Per-group limit (MaxApproverGroupMembers):** If a single approver group contains more than 1,000 members, only the first 1,000 are added. A warning is logged:
   ```
   Approver group has too many members, truncating
   ```

2. **Total limit (MaxTotalApprovers):** If the total approvers would exceed 5,000, resolution stops early. Groups are skipped entirely when no capacity remains. Warnings are logged:
   ```
   No remaining capacity for approvers, skipping group
   ```
   Or when truncating to fit:
   ```
   Truncating members to fit within total approvers limit
   ```
   And when the limit is reached:
   ```
   Maximum total approvers limit reached, stopping escalation processing
   ```

3. **Matched escalation preserved:** Even when limits cause truncation, the matched `BreakglassEscalation` is still recorded. This ensures escalation matching logic works correctly regardless of approver count limits.

**Operational Guidance - Approver Limits:**

1. **Monitor warning logs:** Watch for truncation warnings in controller logs:
   ```bash
   kubectl logs -n breakglass-system -l app=breakglass | grep -i "truncat\|too many members\|no remaining capacity"
   ```

2. **Check approver counts:** Sessions with truncated approvers will still work correctly, but some potential approvers may not be notified.

3. **Review large groups:** If warnings appear frequently, review your `BreakglassEscalation` configurations. Consider:
   - Using more specific/smaller approver groups
   - Breaking large escalations into multiple targeted ones
   - Ensuring LDAP/AD groups are scoped appropriately

4. **These limits are hardcoded:** Currently, these values cannot be configured. They are designed to handle worst-case scenarios while allowing legitimate large deployments. If you need different limits, modify the constants in `pkg/breakglass/session_controller.go` and rebuild.

## Troubleshooting

### "Configuration file not found"

```text
Error loading config: open config.yaml: no such file or directory
```

**Solutions**:

1. Check file exists: `ls -la config.yaml`
2. Use absolute path: `--config-path=/etc/breakglass/config.yaml`
3. Set environment variable: `export BREAKGLASS_CONFIG_PATH=/etc/breakglass/config.yaml`

### "No IdentityProvider found" warning

```text
WARN: IdentityProvider not found - controller will start with limited functionality
```

The controller starts but API authentication will not work until an IdentityProvider exists.

**Solutions**:

1. Create an IdentityProvider CRD in the cluster
2. Verify the IdentityProvider resource exists: `kubectl get identityproviders`
3. Check field name spelling (case-sensitive)

### "OIDC provider unreachable"

```text
Error validating OIDC configuration: context deadline exceeded
```

**Solutions**:

1. Verify the IdentityProvider's OIDC authority URL is correct and reachable
2. Check network connectivity to OIDC provider
3. Verify TLS certificates if using HTTPS

### "Email sending fails"

```text
Error sending email: connection refused
```

**Solutions**:

1. Verify the MailProvider SMTP `host` and `port` are correct: `kubectl get mailproviders -o yaml`
2. Check firewall allows outbound SMTP
3. Test with `telnet <host> <port>`
4. For development, use MailHog with `insecureSkipVerify: true` (development only!)

---

## Related Documentation

- [Installation Guide](./installation.md) - Step-by-step setup
- [CLI Flags Reference](./cli-flags-reference.md) - Controller flags
- [Identity Provider](./identity-provider.md) - IdentityProvider configuration
- [BreakglassEscalation](./breakglass-escalation.md) - Escalation policies
- [Advanced Features](./advanced-features.md) - Domain restrictions, request reasons
