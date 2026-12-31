# ClusterConfig Custom Resource

The `ClusterConfig` custom resource enables the breakglass hub cluster to manage and connect to tenant clusters.

**Type Definition:** [`ClusterConfig`](../api/v1alpha1/cluster_config_types.go)

## Overview

`ClusterConfig` enables the breakglass controller to:

- Connect to managed tenant clusters
- Perform authorization checks (Subject Access Reviews)
- Validate breakglass session permissions

## Cluster scale and memory

The base Deployment requests 256 MiB and limits each controller container to
512 MiB. The development overlay uses 512 MiB and 1 GiB respectively. These
are scheduling and enforcement settings, not a guarantee of fleet capacity.

Controller and API replicas watch ClusterConfigs and Secret metadata, even
on API/SAR replicas with `--enable-controllers=false`. Startup reports
invalidation disabled only when both `enable_api` and `enable_controllers`
are false. Disabling the CRD admission webhook manager does not disable SARs.
Keep hub `list` and `watch` permissions for both resources and `get` for
credential reads.
Handler registration errors stop startup rather than serving stale aliases.
Secret updates invalidate clients on rotation and deletion. First
observations also invalidate tracked clients: a direct read may have loaded
an earlier revision while the watch was disconnected. It drops
annotations (which may contain last-applied data) and managed fields from
the watch cache, not from the Secret stored by Kubernetes. It reads
Secret contents directly from the hub API when needed rather than keeping
all hub payloads in memory. This trades more API reads on cache misses and
readiness checks for less memory. A kubeconfig readiness sweep issues one
Secret GET per valid reference. For 900 kubeconfig clusters at the default
10-minute interval that is 900 GETs per sweep (1.5/s averaged over the
interval, not a rate limit) per active checker, separate from provider reads.
Leader election limits this to one checker; without it each controller
replica runs the sweep.

With `--webhook-cert-generation=true`, the certificate rotator runs a
separate typed Secret watch. Its namespace and `metadata.name` selector
limit that cache to the serving certificate Secret. This does not narrow
the reconciler's metadata watch or change the hub permissions it needs.

OIDC costs depend on the flow. For example, validating a client Secret
and a pinned CA Secret and reading both again for a successful OIDC
preflight takes four GETs per cluster (3,600 per 900-cluster sweep, or
6/s on average). Token refresh, fallback and rotation can add more.
Privileged kubeconfig operations build one client after input validation,
not a disposable client before it. They still compare provider and live
input versions and check the inputs again after construction. A forced
rebuild waits for another read of the same target instead of treating it
as a credential rotation: it drops the cached REST config and clientsets
but keeps the OIDC credential generation and its token once a privileged
operation has verified them, so clients already acquired for debug
deployments and terminal recordings keep working.
Secret and ClusterConfig changes still interrupt in-flight reads.

Concurrent kubeconfig misses for one target share a pending read, including
GET, missing-key and parse failures. Only callers already waiting see the
same error. A new request retries immediately. Canceling the reader does
not cancel other callers; they can start a fresh read. The provider
releases its lock for the Secret GET so unrelated warm lookups
can proceed. It tracks one count per referenced Secret, not its payload.
Unrelated updates need one map lookup for kubeconfig tracking; relevant
updates still scan registry dependencies. An invalidated in-flight read
fails rather than publishing stale credentials. OIDC preflight and client
construction still take the provider lock.

Bare cluster names use the `metadata.name` index across namespaces. A
namespaced cache hit alone does not prove uniqueness. A duplicate name
invalidates the bare alias when the informer observes it; explicit
`namespace/name` lookups remain available. Clientset lookups have one
retry in total if invalidation races with the Secret read or client
construction. They discard the stale result and resolve the current config
again. A second race fails the request. Direct REST config reads and
privileged operations do not use this retry.

The **Cluster scale** GitHub Actions workflow runs for backend (including
`internal/` provider validation), CRD, build and profiling changes.
On pull requests, the measured head is GitHub's test merge, not the branch
tip. CI uses its first parent as the baseline and checks its second parent
against the PR tip. GitHub's PR payload can name an older base. The reporter
checks the measured baseline against the live `main` ref before commenting.
This keeps unrelated `main` changes on both sides when the branch is behind.
Manual runs measure the selected revision against the default branch.
CI builds the head first and compares both revisions on the same runner
using the same workload. When the workload differs, CI
first compiles the original base package and tests so a broken baseline
cannot be mistaken for an incompatible workload. If the base lacks the
reconciler package or cannot compile the copied workload, CI still profiles the head
three times and records the skipped comparison in the summary. It leaves
any existing PR comment unchanged. Head failures and unrelated baseline
build errors still fail CI.

Three waves add 300 ClusterConfigs each (1-500 per wave
on manual dispatch), each with a synthetic kubeconfig and an unrelated 256 KiB
Secret. The real reconciler manager cache and client provider resolve all
targets after each wave against a disposable envtest hub. Before profiling,
CI checks a Secret with a last-applied annotation and managed fields at
initial informer sync and after a watch update. The metadata cache must
drop both fields while preserving the live UID and resource version.
Each revision
waits for its registered ClusterConfig and Secret informers to observe the
last objects in the wave before starting lookups. The lookup loop makes no
spoke requests. Both revisions also start the real certificate manager in
the same namespace as the wave Secrets. The profile includes certificate
generation and CA injection, then one leaf renewal after the last wave so
the independent watch must catch up. The fixture projects the generated
files in a temporary directory in place of a kubelet. The fixture generator,
API server and etcd run in separate processes excluded from the measurements.
Peak process RSS is not container memory or a full deployment sizing test.
The `cluster-profiles` artifact contains CPU and heap profiles, allocation
and retained-memory summaries and per-wave measurements for seven days.

CI reports the median of three runs for each revision. Peak RSS and live
heap are measured at the end of wave three, after GC; allocated bytes and CPU
time are cumulative since cache sync. The workflow also measures total wall
time and direct hub Secret GET attempts during the three serial lookup loops
(300 + 600 + 900 = 1,800 lookups by default). Those two counters exclude
fixture setup, readiness polls and list/watch traffic. The test uses a
loopback hub with client QPS 200 and burst 400; remote latency and production
throttling can make direct reads slower.

After the profiles close, each trial logs the GET count and time for 100
warm Keycloak approver configuration loads. For pod-security override
group checks, the webhook reloads credentials even on a membership cache
hit. Warm reads run in parallel. Cold loads run under the publication lock.
If a warm read sees different credentials or overlaps a resolver replacement
or eviction, the webhook reloads under that lock. This prevents a delayed
read from undoing a rollback even when the cached resolver never changed.
Failed reads still fail closed, but do not evict a resolver another request
successfully revalidated or replaced while the failed read was in progress.
Each distinct Keycloak provider reached
per decision adds one direct Secret GET; explicit user matches need none
if they short-circuit before group resolution. At 20 such single-provider
decisions/s that is 20 GETs/s in steady state. A change or race can add one GET per lookup.
This preserves rotation and deletion checks. The timing excludes external
Keycloak calls, mutex queueing and other authorization work.

### Authorization request latency

After the wave profiles and isolated configuration loads, CI sends Kubernetes
SubjectAccessReviews (SARs) through the registered Gin authorization route.
It seeds one approved session per target plus one Keycloak-backed session
on the first target. It measures 100 requests per single-target case:
a warm approved session, no-session denial,
an approved session after evicting the target client before each request,
and a session with a Keycloak group-based override approval at one and four
workers. Two further passes send one allow request per cluster each with
up to 16 concurrent workers, exercising initial RBAC capability detection
and then reuse. A 1,800-request no-session burst targets one cluster with
16 workers. It reuses one user/cluster pair: concurrent misses share a
session LIST and a negative result suppresses live retries for one second.
Six more fleet passes measure no session across distinct targets, an approved
session without the requested permission and two namespaced DenyPolicy
rejections, each with auditing disabled and enabled. Two mixed passes use
the main HTTP server middleware with
32 workers and one simulated API server address per active cluster. On up to
400 targets, each sees five users (one approved), five Kubernetes service
account identities and one operator approved only on another target. These
are SAR subjects, not accounts provisioned in an external identity service.
The first pass uses the fixture's 200 QPS / 400 burst hub reader. The second
reuses the warm spoke clients but starts a fresh session manager with the
default controller-runtime live hub reader budget (QPS `-1`, no client-side
throttle). CI requires zero kubeconfig Secret GETs during the repeat fleet,
same-key burst and both mixed passes. Default: 16 scenarios, 18,300 timed
decisions per trial, 109,800 per paired comparison.
Separate `sar-*.pprof` CPU profiles and cumulative call tables cover each
fleet pass and the burst. They exclude warmup and the inter-batch wait.
All targets have individual ClusterConfigs and Secrets but point to the same
disposable loopback API server, not 900 independent network endpoints.
The handler performs real Kubernetes RBAC probes and live session and cluster
checks. A loopback TLS fixture serves Keycloak; membership is warmed before
timing, but resolver locking and credential reads are included. Most requests
get the `default` namespace. The RBAC denial requests `kube-system` instead
and verifies a negative session SAR, not a skipped or failed probe. The
policy denials request a ConfigMap (namespace name pattern) and a Service
(`kubernetes.io/metadata.name` selector) in `default`. None measures pod exec.
CI runs the selector first so both revisions build namespace clients before
the pattern pass, rather than moving that cost into the selector measurement.

The production audit service is attached to both handlers throughout. CI
loads no enabled AuditConfigs except when replaying the two policy passes
with an asynchronous log sink. That sink accepts only `access.denied.policy`
events matching the `default` namespace label. CI verifies one JSON log write
per denial after filtering, discards the bytes and waits for the last writes
outside the timed window. This measures enrichment and enqueueing, not disk,
Kafka or webhook delivery latency.

The webhook caches a shared HTTP transport and [rate budget](#client-configuration)
per canonical target. It builds an authorization/v1 and core/v1 client pair
on first use of each name form (bare or namespace-qualified), not per caller.
A general clientset can coexist with those clients. All expire with the
underlying REST configuration. Readiness updates refresh the ClusterConfig without
resetting clients, including when first resolving a bare name after a
qualified lookup. The webhook checks the original name and client after
rate limiting and, for OIDC, again after token acquisition. An observed
duplicate blocks a queued bare-name request, but a qualified request for
the same target can still proceed. An OIDC grant that finishes after
credential invalidation cannot refill the replacement client's cache.
If the issuer consumed a one-use refresh token, the controller still attempts
[conditional persistence](#automatic-refresh-token-rotation) of its replacement.
A functional probe, session SAR, pod GET or namespace
GET can retry that operation once with fresh credentials while the request
is active and the ClusterConfig UID, generation and spec are unchanged.
A Secret can change the endpoint or server trust without changing the
ClusterConfig. A different server URL, gateway path, TLS server name,
verification mode or CA bundle stops the retry. CA bytes must match
exactly; even reordering the same certificates requires a new request.
Earlier successful session probes are not repeated. Functional probes set
impersonation headers on individual requests, not on the cached client.
The UID-bearing capability check stays separate but shares the same budget.
A superseded version or UID probe cannot publish a verdict for a replacement. Neither
authorization decisions nor namespace labels are cached across requests.
For a single granted group the same successful probe also identifies the
session; combined grants still require individual checks for attribution.
The webhook still probes RBAC with no granted groups. It skips the second
REST configuration lookup when there are no session SARs to perform.
DenyPolicy evaluation reads namespace labels once per decision only if
a matching rule needs a selector. Lookup errors still fail closed. Explicitly
disabled auditing skips audit-only label reads. Enabled audit enrichment
is independent (one more GET with a 500 ms timeout), as are the final
live cluster and session checks. An unavailable audit configuration is not
treated as intentionally disabled.

CI rejects unexpected HTTP or authorization outcomes. It times the handler
from dispatch through response generation, excluding request setup, response
validation, cache eviction and inbound network/TLS. Each trial records
nearest-rank p50 and p95 latency, elapsed batch time, process CPU and
allocated bytes during the batch, hub Secret GET attempts,
live session LIST attempts (excluding watches), client-go Namespace GETs
and delivered audit events in the final wave's `authorization` object in
`samples.json`. The summary and PR comment compare medians across three
trials, not pooled percentiles. Namespace counts use client-go's request
latency hook on SAR contexts, counting logical GETs, not transport retries. Batch
throughput includes request setup, eviction, validation and client throttling.
These are **burst rates**, not sustained capacity: the per-IP webhook
limit is 1,000/s with a 5,000-request burst shared across both listeners,
independent of the ordinary API limit. A separate 64-request concurrency
limit applies across all sources per pod. When both listeners serve SARs,
the main listener is capped at 56 to leave eight slots for the dedicated
listener. The 32-worker tests below exercise the token buckets, not these
ceilings. At 200 hub QPS with a fresh
400-token burst, 900 live LISTs alone take at least 2.5 seconds. For fleet
passes with at least 256 requests, CI also reports throughput and p50/p95
for the first 256 completions. They can exhaust the initial budget when a
decision requires multiple live reads.
This subset excludes requests still in flight at that point. Full-pass
p50 and p95 include client throttling: faster early completions can exhaust
the burst earlier, putting more requests into the queue and increasing
the median even as initial throughput improves. The
process counters include profiling, background goroutines and the HTTP
fixture, not the API server or etcd.
Real network latency, API throttling and external identity-provider misses
can change the result.

Separately, one simulated API server sends 1,024 valid SARs across the two
main-listener routes (256 allows, 768 denials). The head must serve all
of them beyond the former 20/s, burst-50 ceiling; CI reports 429s separately
on an older base. Three overload cases send 1,024 public configuration
reads, 8,192 main-listener SARs (256 valid, 7,936 malformed) and 8,000
malformed requests through the isolated webhook controller. Each must
throttle within its token budget, serve a second source during throttling
and recover for the original source within two seconds. These 18,240
requests per trial, plus control probes, are outside the timed scenarios.
The second RSS peak includes all phases through these bursts. CI also
records the live heap after GC with the provider still reachable
(`afterSARHeapBytes` and `heap-after-sar.pprof`). The increase over
onboarding includes session, routing and metric state as well as clients.

The separate **Cluster scale comment**
workflow uses the default branch's reporting code to update one PR comment
for increases or decreases of at least 15% and at least 8 MiB RSS/live heap,
32 MiB manager allocations, 8 KiB allocated per SAR, 0.25 seconds of
CPU or lookup time, 0.5 ms of SAR
latency, 10 requests/s throughput, 50 Secret or Namespace GETs or 50 session LISTs.
Thresholds use raw integer samples before display conversion or rounding.
For a zero request-count baseline only the absolute threshold applies. Only a run
matching both the current PR head and the measured base SHA can change
the comment. It removes the
comment when a new successful comparison is within those thresholds. Only
flagged rows appear in the comment; the job summary includes all metrics.
These are noise filters,
not a statistical significance test or a merge gate.

## Lifecycle and Cleanup

### Finalizer-Based Session Cleanup

When a `ClusterConfig` is created, the controller automatically adds a finalizer (`breakglass.t-caas.telekom.com/cluster-cleanup`) to ensure proper cleanup when the cluster is deleted.

**What happens when a ClusterConfig is deleted:**

1. The finalizer prevents immediate deletion
2. All non-terminal `BreakglassSession` resources targeting this cluster through `spec.cluster` or `spec.clusterConfigRef` are marked as **Expired** and receive terminal retention. Each one writes a `session.expired` audit event with the actor `system` and `details.expirationReason: clusterDeleted`
3. All non-terminal `DebugSession` resources targeting this cluster are marked as **Terminated** so their controller cleanup removes debug pods and auxiliary resources
4. If any session status update fails, the finalizer remains and reconciliation retries
5. The finalizer is removed, allowing the `ClusterConfig` to be deleted

This ensures that:
- Users don't retain privileges to a cluster that no longer exists
- Debug pods are cleaned up properly
- Session state is accurately reflected in the UI

**Terminal states that are preserved:**
- BreakglassSessions in `Expired`, `Rejected`, `Withdrawn`, `IdleExpired`, or `ApprovalTimeout` states are not modified
- DebugSessions in `Rejected`, `Terminated`, `Expired`, or `Failed` states are not modified; their controller cleanup removes any remaining tracked debug resources.

### Metrics

The following Prometheus metrics are updated during cluster deletion:

- `breakglass_clusterconfigs_deleted_total{cluster}` - Counter for deleted ClusterConfigs
- `breakglass_session_expired_total{cluster}` - Incremented for each session expired due to cluster deletion
- `breakglass_debug_sessions_terminated_total{cluster,reason="cluster_deleted"}` - Incremented once for each debug session terminated due to cluster deletion, by the replica that ended it

## Authentication Methods

ClusterConfig supports two authentication methods for connecting to managed clusters:

1. **Kubeconfig-based authentication** (traditional) - Uses a kubeconfig file stored in a Secret
2. **OIDC-based authentication** - Uses OIDC tokens for cluster authentication

OIDC authentication supports multiple token acquisition strategies:
- **Client credentials flow** — dedicated client ID and secret (default)
- **Offline refresh token** — pre-provisioned long-lived refresh token exchanged for access tokens
- **Token exchange** — OAuth 2.0 Token Exchange (RFC 8693) to swap a subject token for a cluster token

Only one authentication method can be configured per ClusterConfig. The method is determined by either:
- The `authType` field (explicit)
- The presence of `kubeconfigSecretRef` or `oidcAuth` fields (implicit)

## Resource Definition

### Using Kubeconfig Authentication (Default)

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: <cluster-name>
spec:
  # Optional: Explicit auth type (defaults to Kubeconfig if kubeconfigSecretRef is present)
  authType: Kubeconfig
  
  # Required for kubeconfig auth: Reference to kubeconfig secret
  kubeconfigSecretRef:
    name: <secret-name>
    namespace: <secret-namespace>
    key: value  # Optional, defaults to "value" for Cluster API compatibility
  
  # Optional: Cluster identification
  clusterID: <canonical-cluster-id>  # Defaults to metadata.name
  tenant: <tenant-name>              # Can be parsed from clusterID
  environment: <env>                 # e.g., dev, staging, prod
  site: <site-name>
  location: <region>
  
  # Optional: Client configuration
  qps: 100      # Queries per second limit
  burst: 200    # Burst capacity
```

### Using OIDC Authentication

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: <cluster-name>
spec:
  # Required: Set auth type to OIDC
  authType: OIDC
  
  # Required for OIDC auth: OIDC configuration
  oidcAuth:
    # Required: OIDC issuer URL (must match cluster API server OIDC config)
    issuerURL: https://keycloak.example.com/realms/kubernetes
    
    # Required: OIDC client ID registered for the breakglass controller
    clientID: breakglass-controller
    
    # Required: Reference to secret containing client secret
    clientSecretRef:
      name: <secret-name>
      namespace: <secret-namespace>
      key: client-secret  # Optional, defaults to "client-secret"
    
    # Required: Target cluster's API server URL
    server: https://my-cluster.example.com:6443
    
    # Optional: CA certificate for the cluster API server
    caSecretRef:
      name: <ca-secret-name>
      namespace: <secret-namespace>
      key: ca.crt  # Optional, defaults to "ca.crt" (a CA found only under the legacy key "value" is still read and migrated)
    
    # Optional: Token audience (defaults to server URL)
    audience: https://my-cluster.example.com:6443
    
    # Optional: Additional OIDC scopes to request
    scopes:
      - groups
      - email
    
    # Optional: Enable token exchange flow (RFC 8693)
    # Use this when you need to exchange a service token for a cluster-scoped token
    tokenExchange:
      enabled: true
      subjectTokenSecretRef:
        name: service-account-token
        namespace: breakglass-system
        key: token
      resource: https://my-cluster.example.com:6443
  
  # Optional: Cluster identification (same as kubeconfig auth)
  clusterID: <canonical-cluster-id>
  
  # Optional: Restrict which IdentityProviders can authenticate users for this cluster
  identityProviderRefs:
    - my-keycloak-idp
  
  # Optional: Client configuration
  qps: 100
  burst: 200
```

## Understanding OIDC in Breakglass

Breakglass uses OIDC in **two distinct ways**:

1. **User Authentication (IdentityProvider)**: Users authenticate to the Breakglass UI/API via OIDC. This is configured through `IdentityProvider` resources.

2. **Cluster Authentication (ClusterConfig.oidcAuth)**: The breakglass controller authenticates to managed clusters via OIDC client credentials. This is configured in `ClusterConfig.spec.oidcAuth`.

These are independent configurations that can use the same or different OIDC providers.

```
┌─────────────────────────────────────────────────────────────────────┐
│                         User Authentication                          │
│  User → Keycloak → Breakglass UI/API (IdentityProvider)              │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                       Cluster Authentication                         │
│  Breakglass Controller → Keycloak → Target Cluster API (oidcAuth)    │
└─────────────────────────────────────────────────────────────────────┘
```

### Linking Clusters to Identity Providers

Use `identityProviderRefs` to restrict which IdentityProviders can authenticate users for a specific cluster:

```yaml
spec:
  # Only users authenticated via 'corp-keycloak' can access this cluster
  identityProviderRefs:
    - corp-keycloak
```

If `identityProviderRefs` is empty or omitted, all enabled IdentityProviders are accepted.

## Authentication Method Details

### Kubeconfig Authentication

The traditional method using a kubeconfig file stored in a Secret.

**kubeconfigSecretRef**

References a Kubernetes Secret containing an admin-level kubeconfig for the target cluster.

```yaml
kubeconfigSecretRef:
  name: tenant-cluster-admin      # Secret name
  namespace: default              # Secret namespace  
  key: value                      # Secret key (optional, defaults to "value")
```

**Requirements:**

- The referenced Secret MUST exist in the specified namespace
- The kubeconfig MUST provide admin-level access to the target cluster
- The kubeconfig should be valid and accessible from the hub cluster
- The kubeconfig MUST be self-contained: embed CA and client certificate/key
  data or a bearer token. Exec/auth-provider plugins, `tokenFile`, and filesystem
  CA/certificate/key references are rejected, even in unused cluster or user
  entries. A kubeconfig accepted by `kubectl` can therefore still be rejected.
  The periodic readiness checker applies the same restriction and sets
  `Ready=False` with reason `KubeconfigParseFailed` when it fails.
- `metadata.name` MUST be unique across **all namespaces**. The controller now enforces globally-unique names and will raise an error if two namespaces contain the same ClusterConfig name. Pick descriptive names that remain unique even when teams manage their own namespaces.

#### Migrating file/plugin-based kubeconfigs

For CA and client certificate/key files, select the target context and flatten
its data into a protected file before replacing the referenced Secret:

```bash
umask 077
kubectl --kubeconfig=source-kubeconfig.yaml --context=target-context config view --raw --flatten --minify > embedded-kubeconfig.yaml
```

The output contains credentials: do not log it, commit it, or paste it into
tickets. `--flatten` embeds certificate files but does not convert exec/auth
plugins or token files. Replace those with an embedded `user.token` or
`client-certificate-data`/`client-key-data` issued for the target service account;
use OIDC authentication below when dynamic token acquisition is required.
Ensure trust uses `certificate-authority-data`, remove forbidden fields from
every remaining entry, and update the Secret's configured data key (default:
`value`). Remove the protected local credential file after updating the Secret.

### OIDC Authentication

OIDC authentication allows the breakglass controller to obtain tokens from an OIDC provider (like Keycloak) instead of using static kubeconfig credentials. This is useful when:

- You want to avoid storing long-lived credentials
- The managed cluster's API server supports OIDC authentication
- You're using a centralized identity provider

**oidcAuth Configuration**

| Field | Required | Description |
|-------|----------|-------------|
| `issuerURL` | Yes | OIDC issuer URL (must match cluster API server config) |
| `clientID` | Yes | OIDC client ID for the breakglass controller |
| `clientSecretRef` | No* | Reference to secret containing client secret. *Required unless `refreshTokenSecretRef` is set. |
| `server` | Yes | URL of the target cluster's API server |
| `refreshTokenSecretRef` | No | Secret containing an offline refresh token (alternative to `clientSecretRef`) |
| `fallbackPolicy` | No | Behavior when refresh token expires: `None` (default), `Auto`, or `Warn` |
| `rotatedRefreshTokenKey` | No | Key in the same secret where rotated refresh tokens are persisted (see [Automatic Refresh Token Rotation](#automatic-refresh-token-rotation)) |
| `caSecretRef` | No | CA certificate for the cluster API server |
| `insecureSkipTLSVerify` | No | Skip TLS verification (NOT for production) |
| `audience` | No | Token audience (defaults to server) |
| `scopes` | No | Additional OIDC scopes to request |
| `tokenExchange` | No | Token exchange configuration |

**Prerequisites for OIDC:**

1. The target cluster's API server must be configured to accept OIDC tokens:
   ```yaml
   # kube-apiserver flags
   --oidc-issuer-url=https://keycloak.example.com/realms/kubernetes
   --oidc-client-id=kubernetes
   --oidc-username-claim=preferred_username
   --oidc-groups-claim=groups
   ```

2. A client must be registered in your OIDC provider for the breakglass controller
3. The client must have permissions to use the client credentials grant

### Keycloak Setup for Cluster OIDC Authentication

To use OIDC authentication with Keycloak, you need to configure a **service account client** that the breakglass controller uses to authenticate to managed clusters.

**Step 1: Create a Keycloak Client**

```
1. Go to Keycloak Admin Console → Your Realm → Clients → Create
2. Client ID: `breakglass-controller`
3. Client Protocol: `openid-connect`
4. Access Type: `confidential`
5. Service Accounts Enabled: `ON`
6. Direct Access Grants Enabled: `ON` (for client credentials flow)
```

**Step 2: Configure Client Credentials**

```
1. Go to Client → Credentials tab
2. Copy the Client Secret
3. Create a Kubernetes Secret:
```

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: oidc-client-secret
  namespace: breakglass-system
type: Opaque
stringData:
  client-secret: <your-client-secret>
```

**Step 3: Configure Token Mappers (Optional)**

If you need specific claims in the token:

```
1. Go to Client → Mappers → Add Builtin
2. Add: groups, preferred_username, email
3. Or create custom mappers for your use case
```

**Step 4: Configure the ClusterConfig**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: my-cluster
spec:
  authType: OIDC
  oidcAuth:
    issuerURL: https://keycloak.example.com/realms/kubernetes
    clientID: breakglass-controller
    clientSecretRef:
      name: oidc-client-secret
      namespace: breakglass-system
      key: client-secret
    server: https://my-cluster-api.example.com:6443
```

### Reusing OIDC Settings from IdentityProvider

If you have an `IdentityProvider` already configured for user authentication, you can reuse its OIDC settings for cluster authentication using `oidcFromIdentityProvider`. This avoids duplicating configuration and ensures consistency.

Issuer discovery and token requests inherit `IdentityProvider.spec.oidc.certificateAuthority`.
Set this PEM CA for private issuers; the separate `caSecretRef` below trusts the
target Kubernetes API server.

**oidcFromIdentityProvider Configuration**

| Field | Required | Description |
|-------|----------|-------------|
| `name` | Yes | Name of the IdentityProvider resource to inherit OIDC settings from |
| `server` | Yes | URL of the target cluster's API server (cluster-specific) |
| `clientID` | No | Override the client ID (defaults to IdentityProvider's clientID) |
| `clientSecretRef` | No | Override the client secret (falls back to Keycloak service account). Mutually exclusive with `refreshTokenSecretRef`. |
| `refreshTokenSecretRef` | No | Secret containing an offline refresh token. Mutually exclusive with `clientSecretRef`. |
| `tokenExchange` | No | Enable OAuth 2.0 Token Exchange (see [Token Exchange Mode](#token-exchange-mode)) |
| `audience` | No | Target audience for OIDC token requests |
| `scopes` | No | Additional OAuth scopes to request |
| `fallbackPolicy` | No | Behavior when refresh token expires: `None` (default), `Auto`, or `Warn` |
| `rotatedRefreshTokenKey` | No | Key in the same secret where rotated refresh tokens are persisted (see [Automatic Refresh Token Rotation](#automatic-refresh-token-rotation)) |
| `caSecretRef` | No | CA certificate for the cluster API server |
| `insecureSkipTLSVerify` | No | Skip TLS verification (NOT for production) |

**Example: Inheriting from IdentityProvider**

Given an IdentityProvider:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: IdentityProvider
metadata:
  name: corp-keycloak
spec:
  oidc:
    authority: https://keycloak.example.com/realms/kubernetes
    clientID: breakglass-ui
  keycloak:
    baseURL: https://keycloak.example.com
    realm: kubernetes
    clientID: breakglass-service
    clientSecretRef:
      name: keycloak-credentials
      namespace: breakglass-system
```

You can reference it in ClusterConfig:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: my-cluster
spec:
  authType: OIDC
  oidcFromIdentityProvider:
    name: corp-keycloak
    server: https://my-cluster-api.example.com:6443
    # Optional: Override client credentials for cluster auth
    # clientID: cluster-auth-client
    # clientSecretRef:
    #   name: cluster-oidc-secret
    #   namespace: breakglass-system
```

**How It Works:**

1. The controller looks up the referenced IdentityProvider
2. Inherits `issuerURL` from the IdentityProvider's `oidc.authority`
3. Uses `clientID` from:
   - `oidcFromIdentityProvider.clientID` (if specified)
   - Or falls back to IdentityProvider's `keycloak.clientID` or `oidc.clientID`
4. Uses client secret from:
   - `oidcFromIdentityProvider.clientSecretRef` (if specified)
   - Or falls back to IdentityProvider's `keycloak.clientSecretRef`
5. Combines with cluster-specific settings (`server`, `caSecretRef`)

**When to Use:**

- Use `oidcFromIdentityProvider` when:
  - You already have an IdentityProvider configured with Keycloak service account
  - You want to avoid duplicating OIDC issuer configuration
  - Multiple ClusterConfigs share the same identity provider

- Use direct `oidcAuth` when:
  - You need different OIDC settings than the IdentityProvider
  - You don't have an IdentityProvider configured
  - The cluster uses a different OIDC issuer than user authentication

**Note:** `oidcAuth` and `oidcFromIdentityProvider` are mutually exclusive. Configure one or the other, not both.

### Extended OIDC Authentication Modes

In addition to the standard client credentials flow, breakglass supports two additional OIDC authentication modes that provide flexibility for different deployment scenarios.

#### Offline Refresh Token Mode

Instead of using a dedicated `clientSecret`, you can provide an **offline refresh token** (obtained via Keycloak's `offline_access` scope). The controller uses this token to obtain fresh access tokens without requiring persistent client credentials.

**When to use:**
- You want to avoid sharing a service account client secret
- You have a long-lived refresh token provisioned by an admin
- You need token-level (per-user) isolation rather than shared client credentials

**Configuration:**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: my-cluster-refresh-token
spec:
  authType: OIDC
  oidcFromIdentityProvider:
    name: corp-keycloak
    server: https://my-cluster-api.example.com:6443
    refreshTokenSecretRef:
      name: offline-refresh-token
      namespace: breakglass-system
      key: refresh-token
```

On `oidcFromIdentityProvider`, `refreshTokenSecretRef` and `clientSecretRef` are **mutually exclusive** — configure one or the other.

On `oidcAuth` (direct OIDC), both can coexist: the refresh token is tried first, and `clientSecretRef` serves as a fallback (controlled by `fallbackPolicy`).

**Obtaining an offline refresh token:**

```bash
# Example: Obtain offline refresh token from Keycloak
# Use --cacert to verify the server's TLS certificate; avoid -k in production.
curl -s -X POST \
  --cacert /path/to/ca.crt \
  https://keycloak.example.com/realms/kubernetes/protocol/openid-connect/token \
  -d "grant_type=password" \
  -d "client_id=breakglass-service" \
  -d "client_secret=<secret>" \
  -d "username=breakglass-sa" \
  -d "password=<password>" \
  -d "scope=openid offline_access"

# Store the refresh_token from the response:
kubectl create secret generic offline-refresh-token \
  -n breakglass-system \
  --from-literal=refresh-token="<refresh_token_value>"
```

#### Automatic Refresh Token Rotation

When using offline refresh tokens, the controller can **persist the refresh token** returned by the OIDC provider to a dedicated key in the Kubernetes Secret. This ensures the token survives controller restarts and provides a "last known good" marker.

> **Keycloak behaviour:** By default, Keycloak returns the **same** offline refresh token on every exchange (`revokeRefreshToken: false`). With `revokeRefreshToken` enabled, Keycloak issues a **new** token on each use and revokes the previous one. See [Keycloak Configuration — Realm Settings](keycloak-configuration.md#realm-configuration).

**Configuration:**

Add `rotatedRefreshTokenKey` to your ClusterConfig:

```yaml
spec:
  oidcFromIdentityProvider:
    name: corp-keycloak
    server: https://my-cluster-api.example.com:6443
    refreshTokenSecretRef:
      name: offline-refresh-token
      namespace: breakglass-system
      key: refresh-token
    rotatedRefreshTokenKey: refresh-token-rotated  # opt-in
```

Or with `oidcAuth`:

```yaml
spec:
  oidcAuth:
    issuerURL: https://keycloak.example.com/realms/myrealm
    clientID: breakglass-cluster
    server: https://my-cluster-api.example.com:6443
    refreshTokenSecretRef:
      name: offline-refresh-token
      namespace: breakglass-system
      key: refresh-token
    rotatedRefreshTokenKey: refresh-token-rotated  # opt-in
    fallbackPolicy: None
```

**How it works:**

1. **Read order:** One Secret read selects the non-empty rotated key first, otherwise the original seed. A cached refresh token retains the source Secret UID.
2. **Conditional write:** After a successful exchange, re-read the Secret. Patch only the rotated key if the UID and effective token still match what this replica last read from or wrote to the Secret. The patch includes `resourceVersion`; conflicts repeat the comparison, not the grant. The first refresh populates the rotated key even if the issuer returns the seed unchanged. An identical stored value requires no write.
3. **Invalidation:** A late grant cannot repopulate a retired cache entry or authorize the stale request. If the issuer replaced a one-use token, still attempt the conditional write so a fresh client can use the replacement. Never recreate a deleted Secret, update its replacement, or overwrite a newer token.
4. **Best effort:** The patch leaves the seed, other keys and GitOps labels alone. Persistence failures are logged, and the next rotation writes its token instead. If the controller restarts or the credentials are invalidated before that, a one-use issuer can require a fresh offline token; do not assume the consumed seed is still usable. The write has five seconds and does not stop when the request is cancelled.
5. **Own writes:** A cluster's client in this replica recognizes the Secret versions it wrote itself, so they evict neither its warm token nor its clients. Writes for another ClusterConfig that shares the Secret, by another replica, or by a readiness check do invalidate it, because they consumed the token it holds. Give each ClusterConfig its own grant if the issuer accepts each refresh token once. No rotation changes the terminal-recording credential generation. The token identity covers the Secret UID and every data key except the rotated key, so a changed seed, client secret or CA, a Secret replacement, or any other external write still invalidates. Labels and annotations on this one Secret are not part of that identity.

**Requirements:**

- `rotatedRefreshTokenKey` must differ from the key in `refreshTokenSecretRef`. When `refreshTokenSecretRef.key` is omitted, the runtime resolves it to `token`, so admission rejects `rotatedRefreshTokenKey: token` (and `value`) in that case — otherwise the rotated token would overwrite the seed token in place and spoke access would be lost once it expires. Set `refreshTokenSecretRef.key` explicitly to reserve only that one key.
- The controller needs `get` and `patch` on the referenced Secret (already granted by default RBAC).

| Field | Required | Description |
|-------|----------|-------------|
| `rotatedRefreshTokenKey` | No | Key in the same secret where rotated refresh tokens are persisted. Must differ from `refreshTokenSecretRef.key`. |

> **Note:** If omitted, refresh token rotation is not persisted — rotated tokens are cached in-memory only and lost on controller restart.

#### Token Exchange Mode

Uses the [OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693) grant to exchange a subject token for an access token valid on the target cluster.

**When to use:**
- You need to exchange tokens between different OIDC audiences
- Your IDP supports token exchange (e.g., Keycloak with token exchange feature enabled)
- You want to delegate authentication to a separate service

**Configuration:**

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: my-cluster-token-exchange
spec:
  authType: OIDC
  oidcFromIdentityProvider:
    name: corp-keycloak
    server: https://my-cluster-api.example.com:6443
    tokenExchange:
      enabled: true
      subjectTokenSecretRef:
        name: subject-token
        namespace: breakglass-system
        key: token
    audience: kubernetes
```

| Field | Required | Description |
|-------|----------|-------------|
| `tokenExchange.enabled` | Yes | Must be `true` to activate token exchange |
| `tokenExchange.subjectTokenSecretRef` | Yes | Secret containing the subject token to exchange |
| `tokenExchange.actorTokenSecretRef` | No | Optional actor token for delegation |
| `tokenExchange.audience` | No | Target audience for the exchanged token |
| `tokenExchange.subjectTokenType` | No | Type of subject token (default: `urn:ietf:params:oauth:token-type:access_token`) |
| `tokenExchange.actorTokenType` | No | Type of actor token |

#### Audience and Scopes

Both `oidcAuth` and `oidcFromIdentityProvider` support explicit audience and scope configuration:

```yaml
spec:
  oidcFromIdentityProvider:
    name: corp-keycloak
    server: https://my-cluster-api.example.com:6443
    audience: kubernetes
    scopes:
      - openid
      - groups
      - email
```

| Field | Description |
|-------|-------------|
| `audience` | Sets the `audience` parameter in OIDC token requests |
| `scopes` | Additional OAuth scopes to request (deduplicated, must not be empty strings) |

#### Fallback Policy

When using `refreshTokenSecretRef`, you can configure a **fallback policy** that determines what happens when the refresh token expires or is revoked:

| Policy | Behavior |
|--------|----------|
| `None` (default) | Fail immediately — no fallback. A `RefreshTokenExpired` condition is set. |
| `Auto` | Silently fall back to client credentials (`clientSecretRef` or Keycloak SA). |
| `Warn` | Fall back to client credentials but set a `DegradedAuth` condition and emit a warning event. |

**Example with fallback:**

```yaml
# Direct oidcAuth — both refreshTokenSecretRef and clientSecretRef
spec:
  oidcAuth:
    issuerURL: https://keycloak.example.com/realms/kubernetes
    clientID: breakglass-service
    server: https://my-cluster-api.example.com:6443
    refreshTokenSecretRef:
      name: offline-rt
      namespace: breakglass-system
      key: refresh-token
    clientSecretRef:
      name: client-creds
      namespace: breakglass-system
      key: client-secret
    fallbackPolicy: Warn
```

With `Warn`, the controller will:
1. Try the refresh token first
2. If it fails (expired/revoked), fall back to `clientSecretRef`
3. Set a `DegradedAuth` condition on the ClusterConfig status
4. Emit a Kubernetes warning event

**Condition types** set by the fallback system:

| Condition | When set |
|-----------|----------|
| `RefreshTokenExpired` | Refresh token is expired/revoked and fallback is `None` |
| `DegradedAuth` | Fallback succeeded but operating with secondary credentials |

### Token Refresh and TOFU

**Automatic Token Refresh:**

The OIDC token provider automatically:
- Caches tokens until 30 seconds before expiry
- Uses refresh tokens when available
- Falls back to client credentials flow if refresh fails

**TOFU (Trust On First Use):**

If `caSecretRef` is not specified and `insecureSkipTLSVerify` is false, the controller performs TOFU:
1. Opens an HTTPS connection with a bounded TLS handshake deadline
2. Attempts normal TLS verification and hostname checks
3. If the only failure is an unknown/private CA, captures the presented unverified chain
4. Re-checks hostname and certificate validity before accepting the CA
5. Stores the captured CA certificate in a Secret for future connections
6. Logs the certificate fingerprint for security auditing

This approach is more secure than blanket `InsecureSkipVerify` as it:
- Accepts already-trusted certificates without requiring TOFU
- Rejects hostname, expiration, and non-trust-bootstrap TLS failures
- Maintains an audit trail of certificate acceptance decisions

**Token Exchange (RFC 8693):**

Token exchange enables the controller to exchange a subject token for a cluster-scoped token. This is useful for:
- Cross-realm authentication where tokens need to be exchanged for a different audience
- Delegation scenarios where the controller acts on behalf of a service account
- Advanced OIDC configurations that require token transformation

```yaml
tokenExchange:
  enabled: true
  # Required: Reference to secret containing the subject token to exchange
  subjectTokenSecretRef:
    name: service-account-token
    namespace: breakglass-system
    key: token
  # Optional: Token type identifiers (defaults shown)
  subjectTokenType: "urn:ietf:params:oauth:token-type:access_token"
  requestedTokenType: "urn:ietf:params:oauth:token-type:access_token"
  # Optional: Target resource for the exchanged token
  resource: "https://my-cluster.example.com:6443"
  # Optional: Actor token for delegation scenarios
  actorTokenSecretRef:
    name: controller-token
    namespace: breakglass-system
    key: token
  actorTokenType: "urn:ietf:params:oauth:token-type:access_token"
```

| Field | Required | Description |
|-------|----------|-------------|
| `enabled` | Yes | Set to `true` to enable token exchange |
| `subjectTokenSecretRef` | Yes | Reference to secret containing the subject token |
| `subjectTokenType` | No | Token type URI (default: access_token) |
| `requestedTokenType` | No | Requested token type URI (default: access_token) |
| `resource` | No | Target resource URI for the exchanged token |
| `actorTokenSecretRef` | No | Optional actor token for delegation |
| `actorTokenType` | No | Actor token type URI (default: access_token) |

## Optional Fields

### Cluster Identification

```yaml
clusterID: "t-caas-prod-eu-west-1"  # Canonical cluster identifier
tenant: "my-tenant"                  # Tenant name override
environment: "prod"                  # Environment classification
site: "eu-west"                     # Site/datacenter identifier
location: "eu-west-1"               # Region/location
```

### Client Configuration

```yaml
qps: 100    # Example sustained client rate to this spoke
burst: 200  # Example initial token capacity
```

Set both fields together. A positive `qps` without `burst` fails client
construction; `burst` alone keeps client-go's 5 QPS. With neither field
set, the webhook uses 1,000 QPS and a burst of 5,000 for the shared
authorization and core clients. A new probe no longer gets a fresh bucket.
One decision can spend several tokens. Low explicit limits can therefore
increase latency or exhaust the request deadline. General-purpose clients
keep separate limits (client-go defaults of 5 QPS / 10 burst when unset).
These fields do not configure inbound SARs or hub traffic, and do not
enforce an aggregate cluster quota across replicas.

### Identity Provider Restrictions

Use `identityProviderRefs` to restrict which IdentityProviders can authenticate users for this cluster:

```yaml
# Only users authenticated via specified IDPs can access this cluster
identityProviderRefs:
  - corp-keycloak
  - azure-ad
```

| Behavior | Configuration |
|----------|--------------|
| Accept all IDPs | Omit `identityProviderRefs` or set to `[]` |
| Restrict to specific IDPs | List IDP names in `identityProviderRefs` |

This is useful for:
- Multi-tenant environments where different clusters trust different IDPs
- Restricting production clusters to corporate-only authentication
- Compliance requirements mandating specific identity providers

**Note:** The IDP names must match the `metadata.name` of existing `IdentityProvider` resources.

### User Identifier Claim Configuration

When a spoke cluster performs OIDC authentication, it extracts the username from a specific JWT claim (configured via the cluster's API server `--oidc-username-claim` flag or `claimMappings.username.claim` in OIDC config). This username is then used in SubjectAccessReview (SAR) requests.

For the breakglass authorization webhook to correctly match sessions to SAR requests, the session's `spec.user` must contain the same identifier that the spoke cluster extracts from the JWT.

If an exact `spec.user` lookup returns no eligible session, the webhook may use
the email local-part as a compatibility alias. Alias matching remains scoped to
the SAR issuer; an eligible exact match takes precedence, expired or
issuer-ineligible exact matches do not suppress a valid alias, and aliases from
multiple issuers are rejected when the SAR does not provide an issuer.

Webhook local-part compatibility accepts only a nonempty local part and domain
separated by one `@`. Email addresses and Kubernetes service account identities
(`system:serviceaccount:` prefix) use exact identity matching and do not
trigger the local-part alias lookup. Service accounts still go through the
normal session, issuer, RBAC and policy checks.

Use `userIdentifierClaim` to specify any string-valued OIDC claim the spoke cluster uses. Common examples are:

```yaml
spec:
  # Match the OIDC claim used by the spoke cluster's API server
  userIdentifierClaim: email  # Default: use email claim
```

| Value | Description | When to Use |
|-------|-------------|-------------|
| `email` | Uses the `email` claim from the JWT (default) | Most common for production deployments |
| `preferred_username` | Uses the `preferred_username` claim | When clusters use username-based authentication |
| `sub` | Uses the `sub` (subject) claim | When using unique subject identifiers |

The value may also be a provider-specific claim such as `upn` or
`employee_id`. Custom claims require OIDC target-identity resolution; the
standard `email` claim remains the independent source for requester email,
notifications, and email-domain restrictions. See [Kubernetes OIDC identity
mapping](oidc-compatibility.md#email-is-independent-from-the-kubernetes-principal).

**Important:** The `userIdentifierClaim` value must match the spoke cluster's OIDC username claim configuration:

```yaml
# Spoke cluster API server config example (using email):
apiServer:
  extraArgs:
    oidc-username-claim: email
    # OR for structured config:
    # authentication.oidc.claimMappings.username.claim: email
```

If not specified in ClusterConfig, identity mapping inherits the authenticated IdentityProvider configuration. Without a provider mapping, `userIdentifierClaim` falls back to the global setting (`kubernetes.userIdentifierClaim` in `config.yaml`), then to `email`. Configure the same claim and prefix as the spoke API server; see [Kubernetes OIDC identity mapping](oidc-compatibility.md) for structured policies and override rules.

### Loopback kubeconfig rewrite

Some bootstrap kubeconfigs (especially from kind) still point to `https://127.0.0.1` or `https://localhost`. Breakglass automatically rewrites those hosts to the in-cluster DNS name `https://kubernetes.default.svc` so SubjectAccessReview calls succeed from the hub cluster. If you need to keep the original host—for example, when running through a proxy—set the environment variable:

```bash
export BREAKGLASS_DISABLE_LOOPBACK_REWRITE=true
```

The flag can be toggled per controller instance and takes effect immediately without a restart.

## Status and Conditions

The `ClusterConfig` status uses **Kubernetes conditions** to convey all state information. This provides a rich, standardized way to track cluster configuration and connectivity.

### Understanding Conditions

Each condition has:
- **Type**: The type of condition (e.g., `Ready`)
- **Status**: `True`, `False`, or `Unknown`
- **Reason**: A programmatic identifier for the state (e.g., `ConfigurationValid`, `ConnectionFailed`)
- **Message**: Human-readable explanation
- **LastTransitionTime**: When the condition last changed

### Standard Conditions

#### Ready
Indicates the ClusterConfig is fully operational with valid kubeconfig and established cluster connection.

```yaml
status:
  conditions:
  - type: Ready
    status: "True"
    reason: "ConfigurationValid"
    message: "ClusterConfig is valid and cluster connection verified"
    lastTransitionTime: "2024-01-15T10:30:00Z"
```

When `False`:
```yaml
  - type: Ready
    status: "False"
    reason: "KubeconfigValidationFailed"
    message: "Kubeconfig secret contains invalid data: invalid certificate"
    lastTransitionTime: "2024-01-15T10:30:00Z"
```

### Viewing Status

Check the status with `kubectl`:

```bash
# Quick status check
kubectl get clusterconfig
# Output columns: NAME | READY | AGE

# Detailed conditions
kubectl describe clusterconfig <name>

# View specific condition
kubectl get clusterconfig <name> -o jsonpath='{.status.conditions[?(@.type=="Ready")]}'
```

### Condition Reasons

**Kubeconfig Authentication Reasons:**

| Reason | Status | Description |
|--------|--------|-------------|
| `KubeconfigValidated` | True | Kubeconfig is valid and cluster connection verified |
| `SecretMissing` | False | Referenced kubeconfig secret doesn't exist |
| `SecretKeyMissing` | False | Secret exists but is missing the required key |
| `KubeconfigParseFailed` | False | Kubeconfig data is invalid or malformed |

**OIDC Authentication Reasons:**

| Reason | Status | Description |
|--------|--------|-------------|
| `OIDCValidated` | True | OIDC configuration is valid and token acquired |
| `OIDCConfigMissing` | False | authType=OIDC but no oidcAuth configuration |
| `OIDCDiscoveryFailed` | False | Cannot reach OIDC discovery endpoint |
| `OIDCTokenFetchFailed` | False | Failed to obtain OIDC token (client credentials) |
| `OIDCRefreshFailed` | False | Failed to refresh OIDC token |
| `OIDCCASecretMissing` | False | Referenced cluster CA secret doesn't exist |

**Common Reasons:**

| Reason | Status | Description |
|--------|--------|-------------|
| `ClusterUnreachable` | False | Cannot connect to target cluster API server |
| `TOFUFailed` | False | TOFU (Trust On First Use) certificate fetch failed |
| `ValidationFailed` | False | Generic validation failure |

### Example Status Output

```yaml
status:
  observedGeneration: 2
  conditions:
  - type: Ready
    status: "True"
    reason: "ConfigurationValid"
    message: "ClusterConfig verified and operational"
    observedGeneration: 2
    lastTransitionTime: "2024-01-15T10:30:00Z"
```

## Complete Example

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: tenant-prod-admin
  namespace: default
type: Opaque
data:
  kubeconfig: <base64-encoded-kubeconfig>
---
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: ClusterConfig
metadata:
  name: tenant-prod-cluster
spec:
  clusterID: "t-caas-prod-eu-west-1"
  tenant: "my-tenant"
  environment: "prod"
  site: "eu-west"
  location: "eu-west-1"
  kubeconfigSecretRef:
    name: tenant-prod-admin
    namespace: default
  qps: 100
  burst: 200
```

## Usage in Breakglass Sessions

When creating a `BreakglassSession`, the `cluster` field must reference an existing `ClusterConfig`:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassSession
metadata:
  name: emergency-access
spec:
  cluster: tenant-prod-cluster  # Must match ClusterConfig name
  user: user@example.com
  grantedGroup: cluster-admin
```

## Usage in Breakglass Escalations

`BreakglassEscalation` resources can reference clusters by their ClusterConfig names:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: BreakglassEscalation
metadata:
  name: prod-emergency-access
spec:
  escalatedGroup: "cluster-admin"
  allowed:
    clusters: ["tenant-prod-cluster"]  # ClusterConfig names
    groups: ["emergency-responders"]
  approvers:
    users: ["admin@example.com"]
```

## Webhook Integration

For clusters using the breakglass authorization webhook, configure the API
server with the Kubernetes 1.34+ structured configuration below. Positive
authorization caching must be disabled so expiry is enforced exactly:

```yaml
# authorization-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: Webhook
    name: breakglass
    webhook:
      timeout: 3s
      authorizedTTL: 5m
      cacheAuthorizedRequests: false
      cacheUnauthorizedRequests: false
      unauthorizedTTL: 30s
      subjectAccessReviewVersion: v1
      matchConditionSubjectAccessReviewVersion: v1
      failurePolicy: Deny
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/breakglass-webhook-kubeconfig.yaml
      matchConditions: 
        - expression: "'system:authenticated' in request.groups"
        - expression: "!request.user.startsWith('system:')"
```

For older Kubernetes versions, use legacy webhook mode with the webhook
kubeconfig and set `--authorization-webhook-cache-authorized-ttl=0s` and
`--authorization-webhook-cache-unauthorized-ttl=0s` instead of the structured
cache field.

The webhook kubeconfig should point to the breakglass service:

```yaml
# breakglass-webhook-kubeconfig.yaml
apiVersion: v1
kind: Config
clusters:
  - name: breakglass
    cluster:
      server: https://breakglass.example.com/api/breakglass/webhook/authorize/<cluster-name>
      certificate-authority-data: <ca-cert>
users:
  - name: kube-apiserver
    # Breakglass does not read a bearer token. Leave the user empty, or opt in
    # to mTLS with client-certificate-data/client-key-data (see clientAuth).
    user: {}
contexts:
  - name: webhook
    context:
      cluster: breakglass
      user: kube-apiserver
current-context: webhook
```

## Best Practices

### Security

- Use admin-level credentials only for the breakglass service account
- Rotate kubeconfig credentials regularly
- Store secrets securely with appropriate RBAC
- Use TLS for all communications

### Performance

- Set appropriate `qps` and `burst` based on cluster size
- Use close network proximity between hub and tenant clusters
- Monitor connectivity

### Management

- Use descriptive names reflecting purpose and environment
- Include metadata (`tenant`, `environment`, `location`)
- Monitor `ClusterConfig` status regularly

### Cache invalidation and secret tracking

- Breakglass registers controller-runtime informers for `ClusterConfig` objects and Secret metadata. Updates or deletions of referenced Secrets invalidate cached clients and REST configs, so you do not need to restart the controller after editing kubeconfigs.
- Secrets referenced by one or more ClusterConfigs are tracked. When a Secret changes, all dependent clusters are refreshed immediately.
- REST config secrets default to the `value` key; customize with `spec.kubeconfigSecretRef.key` when you store multiple kubeconfigs in one Secret.

## RBAC Requirements for OIDC Authentication

When using OIDC authentication (`authType: OIDC`) in a multi-cluster setup with authorization webhooks, the OIDC service account identity must have specific RBAC permissions on each spoke cluster. This is critical to prevent recursive webhook calls and authorization timeouts.

### Why RBAC Permissions Are Required

In a typical hub-spoke architecture:

1. Spoke clusters configure an authorization webhook pointing to the hub's breakglass manager
2. When the breakglass manager handles webhook requests, it needs to call back to spoke clusters to:
   - Fetch namespace labels for DenyPolicy evaluation
   - Deploy debug session workloads (pods, daemonsets, deployments)
   - Validate node labels for kubectl debug
   - Perform RBAC permission checks via impersonation

3. Without explicit RBAC permissions, these calls from the manager (using OIDC) would themselves trigger the authorization webhook, causing a recursive loop and timeout

4. By granting RBAC permissions, these operations are allowed directly by RBAC (which runs before the webhook), preventing recursion

### Required ClusterRoles

The OIDC identity (e.g., `breakglass-group-sync@service.local`) needs the following permissions on each spoke cluster:

#### 1. Impersonation (for RBAC checks)

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: breakglass-impersonator
rules:
# Impersonate system:auth-checker for RBAC permission checks
- apiGroups: [""]
  resources: ["users"]
  verbs: ["impersonate"]
  resourceNames: ["system:auth-checker"]
# Impersonate any group to check escalated group permissions
- apiGroups: [""]
  resources: ["groups"]
  verbs: ["impersonate"]
```

#### 2. Namespace Reader (for DenyPolicy evaluation)

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: breakglass-namespace-reader
rules:
- apiGroups: [""]
  resources: ["namespaces"]
  verbs: ["get", "list", "watch"]
```

#### 3. Workload Manager (for debug sessions)

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: breakglass-workload-manager
rules:
# Manage pods for debug sessions
- apiGroups: [""]
  resources: ["pods", "pods/exec", "pods/log", "pods/portforward"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
# Manage services and configs for debug sessions
- apiGroups: [""]
  resources: ["services", "configmaps", "secrets"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
# Read nodes for kubectl debug node functionality
- apiGroups: [""]
  resources: ["nodes"]
  verbs: ["get", "list", "watch"]
# Manage workloads (daemonsets, deployments, jobs) for debug sessions
- apiGroups: ["apps"]
  resources: ["deployments", "daemonsets", "replicasets"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
- apiGroups: ["batch"]
  resources: ["jobs"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
# Verify admission-derived scheduling fields for workload identity checks
- apiGroups: ["scheduling.k8s.io"]
  resources: ["priorityclasses"]
  verbs: ["get"]
# Create events for status reporting
- apiGroups: [""]
  resources: ["events"]
  verbs: ["create", "patch"]
```

### Binding the ClusterRoles

Create ClusterRoleBindings for the OIDC identity:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: breakglass-impersonator-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: breakglass-impersonator
subjects:
- kind: User
  name: "breakglass-group-sync@service.local"  # Your OIDC identity
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: breakglass-namespace-reader-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: breakglass-namespace-reader
subjects:
- kind: User
  name: "breakglass-group-sync@service.local"
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: breakglass-workload-manager-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: breakglass-workload-manager
subjects:
- kind: User
  name: "breakglass-group-sync@service.local"
  apiGroup: rbac.authorization.k8s.io
```

**Note:** Replace `breakglass-group-sync@service.local` with the actual username claim value from your OIDC tokens. This is typically the `email` or `preferred_username` claim configured in your OIDC provider.

### Webhook matchConditions Exclusion (Optional but Recommended)

For additional protection against recursive webhook calls, configure the spoke cluster's authorization webhook to skip requests from the breakglass manager's OIDC identity:

```yaml
# authorization-config.yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: RBAC
    name: rbac
  - type: Webhook
    name: breakglass
    webhook:
      timeout: 3s
      authorizedTTL: 5m
      cacheAuthorizedRequests: false
      cacheUnauthorizedRequests: false
      unauthorizedTTL: 30s
      subjectAccessReviewVersion: v1
      matchConditionSubjectAccessReviewVersion: v1
      failurePolicy: NoOpinion
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/breakglass-webhook.kubeconfig
      matchConditions:
        # Only call webhook for authenticated users
        - expression: "'system:authenticated' in request.groups"
        # Skip webhook for system users
        - expression: "!request.user.startsWith('system:')"
        # Skip webhook for system service accounts
        - expression: "!('system:serviceaccounts' in request.groups)"
        # Skip webhook for the breakglass manager's OIDC identity
        - expression: "request.user != 'breakglass-group-sync@service.local'"
```

This provides defense-in-depth: RBAC allows the operations directly, and the webhook exclusion ensures no recursion even if RBAC configuration is incomplete.

### Security Implications

**Permissions Granted:**

| Permission | Purpose | Security Note |
|------------|---------|---------------|
| Impersonate users/groups | RBAC permission checks | Limited to `system:auth-checker` user |
| Read namespaces | DenyPolicy evaluation | Read-only, cluster-wide |
| Manage pods | Debug session creation | Full pod lifecycle in any namespace |
| Manage deployments/daemonsets | Debug workload deployment | Full workload lifecycle |
| Read nodes | Node debug validation | Read-only |
| Manage secrets/configmaps | Debug session resources | Full access to secrets |

**Recommendations:**

1. **Restrict to specific namespaces** if possible: Use RoleBindings instead of ClusterRoleBindings if debug sessions are limited to specific namespaces
2. **Audit access**: Enable Kubernetes audit logging for the OIDC identity
3. **Rotate credentials**: Regularly rotate the OIDC client secret (see [Rotating Client Secrets](identity-provider.md#rotating-client-secrets))
4. **Monitor usage**: Set up alerts for unexpected resource creation by the OIDC identity

## Troubleshooting

### Checking Cluster Status

Always check the conditions first to diagnose issues:

```bash
# Get detailed status with conditions
kubectl describe clusterconfig <name>

# Export full status
kubectl get clusterconfig <name> -o yaml
```

### Common Issues

#### Ready Condition: False (SecretMissing)

**Cause:** The referenced kubeconfig Secret does not exist or cannot be read.

**Diagnosis:**
```bash
# Check if secret exists
kubectl get secret <secret-name> -n <namespace>

# Inspect data key names and sizes without printing credential values
kubectl describe secret <secret-name> -n <namespace>
```

**Solution:**
- Ensure the Secret exists in the specified namespace
- Check that the controller can read the Secret

#### Ready Condition: False (SecretKeyMissing)

**Cause:** The referenced Secret exists but lacks the configured kubeconfig data key.

**Solution:**
- Verify `spec.kubeconfigSecretRef.key` (defaults to `value`)
- Inspect the Secret's data-key names with `kubectl describe secret`

#### Ready Condition: False (KubeconfigParseFailed)

**Cause:** The referenced Secret contains invalid kubeconfig data or forbidden
file/plugin credential references, including unused entries.

**Solution:**
- Validate kubeconfig syntax with `kubectl config view`; native parsing alone
  does not verify the self-contained requirement
- Follow the [kubeconfig migration guidance](#migrating-fileplugin-based-kubeconfigs)
  above to embed credentials/trust and remove forbidden fields from active and
  unused entries

#### Ready Condition: False (ConnectionFailed)

**Cause:** Cannot establish connection to the target cluster.

**Diagnosis:**
```bash
# Test kubeconfig connectivity
# Use spec.kubeconfigSecretRef.key, or value when it is omitted.
umask 077
key=value  # Replace with the configured Secret data key, including any dots.
kubectl get secret <secret-name> -n <namespace> -o go-template="{{index .data \"$key\"}}" | base64 -d > test.kubeconfig
kubectl --kubeconfig=test.kubeconfig cluster-info
rm test.kubeconfig
```

**Solution:**
- Verify network connectivity between hub and tenant clusters
- Check DNS resolution for cluster endpoints
- Ensure firewall rules allow API server access
- Verify kubeconfig server URL is correct

#### Ready Condition: False (AuthorizationCheckFailed)

**Cause:** Kubeconfig has insufficient permissions.

**Diagnosis:**
```bash
# Test authorization on target cluster
kubectl --kubeconfig=/tmp/test.kubeconfig auth can-i '*' '*'
```

**Solution:**
- Ensure kubeconfig provides admin or cluster-admin permissions
- Verify RBAC roles/bindings are correctly configured
- Check if service account tokens have expired

#### Ready Condition: False (OIDCDiscoveryFailed)

**Cause:** Cannot reach OIDC issuer's discovery endpoint (`.well-known/openid-configuration`).

**Diagnosis:**
```bash
# Test OIDC discovery manually
ISSUER_URL="https://keycloak.example.com/realms/kubernetes"
curl -v "${ISSUER_URL}/.well-known/openid-configuration"
```

**Solution:**
- Verify `issuerURL` is correct and accessible from the controller pod
- Check network policies allow egress to OIDC issuer
- Ensure TLS certificate is valid (or use `certificateAuthority` field)
- Verify OIDC realm/tenant name in URL

#### Ready Condition: False (OIDCTokenFetchFailed)

**Cause:** OIDC token request failed (invalid credentials, wrong scope, etc.).

**Diagnosis:**
```bash
# Check client secret exists
kubectl get secret <client-secret-name> -n <namespace>

# Verify secret data
kubectl get secret <client-secret-name> -n <namespace> -o jsonpath='{.data.client-secret}' | base64 -d

# Test token request manually
curl -X POST "${ISSUER_URL}/protocol/openid-connect/token" \
  -d "grant_type=client_credentials" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}"
```

**Solution:**
- Verify client secret is correct and matches OIDC provider configuration
- Ensure client has correct grant types enabled (client_credentials)
- Check if client is enabled (not disabled/archived in OIDC provider)
- Verify scopes are valid for the client

#### Ready Condition: False (OIDCRefreshFailed)

**Cause:** Token refresh using refresh token failed.

**Diagnosis:**
```bash
# Check controller logs for refresh errors
kubectl logs -n breakglass-system -l app=breakglass | grep "refresh.*failed"
```

**Solution:**
- Refresh tokens expire - controller will automatically fall back to full auth
- Verify refresh token lifetime settings in OIDC provider
- If persistent, check if client_credentials flow still works (refresh is optional)
- This is usually transient and self-recovers on next token fetch

#### Ready Condition: False (TOFUFailed)

**Cause:** TOFU (Trust On First Use) CA certificate discovery failed.

**Diagnosis:**
```bash
# Test TLS connection to cluster API server
SERVER="https://api.cluster.example.com:6443"
openssl s_client -connect api.cluster.example.com:6443 -showcerts

# Check if controller can reach API server
kubectl exec -n breakglass-system -l app=breakglass -- curl -k -v ${SERVER}
```

**Solution:**
- Provide explicit `caSecretRef` instead of relying on TOFU
- Check network connectivity from controller to cluster API server
- Verify API server is serving TLS certificates
- Review TOFU logs for certificate fingerprint details

#### Ready Condition: False (ValidationFailed)

**Cause:** ClusterConfig validation failed (webhook or CRD validation).

**Diagnosis:**
```bash
# Get validation error details
kubectl get clusterconfig <name> -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}'
```

**Solution:**
- Check for missing required fields (issuerURL, clientID, server for OIDC)
- Verify mutual exclusion: only use `oidcAuth` OR `oidcFromIdentityProvider`, not both
- Ensure `authType` matches the configuration (OIDC when using oidcAuth)
- Validate secret references point to existing secrets

#### Token Exchange Issues

**Cause:** Token exchange (RFC 8693) is failing.

**Diagnosis:**
```bash
# Verify subject token secret exists
kubectl get secret <subject-token-secret> -n <namespace>

# Check if OIDC provider supports token exchange
curl -X POST "${ISSUER_URL}/protocol/openid-connect/token" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "subject_token=${SUBJECT_TOKEN}" \
  -d "subject_token_type=urn:ietf:params:oauth:token-type:access_token"
```

**Solution:**
- Verify OIDC provider supports RFC 8693 token exchange
- Ensure subject token secret exists and contains valid token
- Check token types match provider expectations
- Consider using client_credentials flow if token exchange isn't required

### Debugging Commands

```bash
# Show all ClusterConfigs with status
kubectl get clusterconfig -o wide

# Watch for status changes
kubectl get clusterconfig -w

# Export for analysis
kubectl get clusterconfig <name> -o json | jq '.status'

# Get only conditions
kubectl get clusterconfig <name> -o jsonpath='{.status.conditions}'

# Monitor events related to ClusterConfig
kubectl get events --field-selector involvedObject.name=<name>,involvedObject.kind=ClusterConfig
```

### Performance Tuning

If you notice slow API calls:

1. **Check QPS settings:**
   ```bash
   kubectl get clusterconfig <name> -o jsonpath='{.spec.qps}'
   ```

2. **Set both values based on measured outbound demand and spoke capacity:**
   ```yaml
   spec:
     qps: 200
     burst: 400
   ```

3. **Monitor actual usage:**
   - Watch for API rate limiting errors in ClusterConfig conditions
   - Adjust based on workload patterns

## Related Resources

- [BreakglassSession](./breakglass-session.md) - Session management
- [BreakglassEscalation](./breakglass-escalation.md) - Escalation policies  
- [DenyPolicy](./deny-policy.md) - Access restrictions
- [Webhook Setup](./webhook-setup.md) - Authorization webhook configuration
## OIDC refresh fallback cache dependencies

Keycloak service-account credentials are tracked as cache dependencies for
refresh-token configurations only when fallback policy is `Auto` or `Warn`.
Empty and `None` policies keep the refresh-only cache independent of the
unused service-account Secret; re-resolution clears prior fallback state.

### Kubernetes username prefixes

Set `spec.userIdentifierPrefix` to the exact prefix used by the target Kubernetes
API server, including its separator:

```yaml
spec:
  userIdentifierClaim: preferred_username
  userIdentifierPrefix: "tdi_security_oidc:"
```

For `preferred_username: k834798`, this stores the session user as
`tdi_security_oidc:k834798`. The same mapping applies to DebugSession Kubernetes
identities. The raw authentication claims remain unchanged.

Omitting the cluster prefix inherits `IdentityProvider.spec.userIdentifierPrefix`
from the authenticated provider. An explicit `userIdentifierPrefix: ""` on the
cluster disables that default. Prefixes are literal: no separator is inserted,
no existing prefix is detected, and `"-"` is not a special value.

BreakglassSessions persist requester provenance separately for ownership and
self-approval checks, so changing mappings does not change existing sessions. Recreate
sessions created with an incorrect Kubernetes identity. Update the CRDs and
controller together before using these fields.

For arbitrary claims, CEL expressions, group/UID/extra mappings and validation
rules, see [Kubernetes OIDC identity mapping](oidc-compatibility.md).
