# Performance and autoscaling

Size the hub for **resident objects** and the authorization service for
**requests that reach Breakglass**. Adding API pods can reduce CPU queueing.
It cannot split one pod's informer cache, increase the hub API server's
capacity or spread requests on an already open connection.

## Start with the workload

| Question | Measure | Action |
| --- | --- | --- |
| Is the pod running out of memory? | Per-container working set, RSS, limit, restarts and `OOMKilled` during onboarding, steady traffic and a rolling restart | Compare the largest replica with the limit. Leave room for resyncs, simultaneous misses and non-Go memory. Do not size from the post-GC heap alone. |
| Which requests cost the most? | Per-pod SAR rate, p95 by decision, session SAR errors, CPU throttling and HTTP 429/5xx at the listener | Separate repeated denials from distinct user/cluster misses, and slow live reads from handler CPU. Count 429s separately: they can precede SAR instrumentation. |
| Can another replica help? | Compare per-pod load, ready endpoints, hub throttling and spoke/identity-provider latency | Scale CPU-bound traffic. Resolve load imbalance, upstream saturation or an exhausted per-IP budget before assuming more pods will help. |

The base request/limit is 256/512 MiB per controller container; development
uses 512 MiB/1 GiB. A 512 MiB limit is not a capacity guarantee. Every API
replica watches ClusterConfigs and Secret metadata, maintains its own client
and session caches, and makes its own live checks. For example, three replicas
touching 400 cold kubeconfigs each can make 1,200 Secret GETs, before rotation,
readiness or identity checks. Self-managed webhook certificate generation
adds a separate cache for one serving Secret, not all Secrets in the
controller namespace. Budget for rolling-update surge too. See
[cluster costs and measured counters](./cluster-config.md#cluster-scale-and-memory).

Example PromQL (use your scrape target's pod label and filter by namespace):

```promql
sum by (pod) (rate(breakglass_webhook_sar_requests_total[5m]))
histogram_quantile(0.95, sum by (le, decision) (rate(breakglass_webhook_sar_duration_seconds_bucket[5m])))
sum(rate(breakglass_webhook_session_sar_errors_total[5m]))
```

## Size and scale the authorization pool

1. Keep browser, OIDC and all REST requests on controller-enabled pods for
   provider discovery and mail reload. Send **only SARs** to the
   [authorization pool](./scaling-and-leader-election.md#pattern-2-dedicated-authorization-replicas).
   Expose its dedicated mTLS listener through a separate Service with a
   selector unique to this pool. Give each replica the same identity trust
   and hub permissions. Keep `get`, `list`
   and `watch` on ClusterConfigs, Secrets and AuditConfigs. Route only to ready
   pods; the manager's `/readyz` checks informer sync and, on API-only pods,
   whether local audit configuration is available. Do not send CRD admission
   to this Service. `--enable-api=true` is required for SARs; bind this pool's
   shared listener to loopback. Leave `artifacts.enabled: false` here; it requires
   `--enable-controllers=true`.
2. Measure sustainable per-pod requests/s at your p95 objective with the
   expected identity mix. For example, at **measured** 100/s per pod, 240/s
   demand and one spare pod, start with `ceil(240/100) + 1 = 4`. This is an
   example, not a benchmark result. Check per-pod distribution: Kubernetes
   Service connections, HTTP/2 and upstream keep-alives can pin a busy spoke.
3. Set CPU requests on all containers. Install a trusted resource metrics
   provider (`kubectl top pods` must work). Apply an `autoscaling/v2` HPA
   to the **authorization Deployment only**. Example for a Deployment named
   `breakglass-api` with a total 250m CPU request per pod: 60% means 150m.
   Choose bounds from the measured baseline, failure budget and hub capacity.
   Do not let GitOps continually reset `spec.replicas`.

```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: breakglass-api
  namespace: breakglass-system
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: breakglass-api
  minReplicas: 2
  maxReplicas: 6
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 60
  behavior:
    scaleDown:
      stabilizationWindowSeconds: 300
```

4. Inspect `kubectl -n breakglass-system describe hpa breakglass-api` and
   ready EndpointSlices during load and cooldown. Verify an approved request,
   a denial and revocation on **each** backend. A Service port-forward tests
   only one pod. Keep enough warm replicas for sudden bursts: metrics collection,
   scheduling, cache sync and connection redistribution take time. If adding
   pods overloads the hub, stop expanding, reduce offered load and return to
   the last known healthy bounds. Never bypass a live authorization check.

## Understand overload

Count **SubjectAccessReviews (SARs) reaching the webhook**, not every request
to Kubernetes. The former main-listener ceiling of 20/s with a burst of 50
now applies only to ordinary API traffic. Changing the pod memory limit does
not change any of these independent budgets:

| Path | Default budget | Effect of saturation |
| --- | --- | --- |
| Incoming SAR POSTs | 1,000/s / 5,000 per source IP per pod, shared by both aliases and listeners | HTTP 429 before evaluating the SAR |
| Concurrent SARs | 64 per pod across all IPs, aliases and listeners, and 32 per cluster. When both listeners serve SARs, the main listener can use at most 56. | HTTP 429 without queuing, even with tokens remaining |
| Other main API requests, excluding static assets | 20/s / 50 per IP; `/api/config` without authentication also has 10/s / 20 | HTTP 429; authenticated and session creation limits still apply independently |
| Outgoing webhook calls to one spoke | 1,000/s / 5,000 per cached target per pod, shared by capability discovery, functional RBAC probes, fallback SARs, pod and namespace reads | client-go waits for tokens or fails against the request deadline. Set both [`spec.qps` and `spec.burst`](./cluster-config.md#client-configuration) to override. |
| Live reads on the hub | Without an explicit `kubernetes.context`, controller-runtime sets unset QPS to `-1` (no client throttle). Explicit context loading keeps client-go defaults of 5/s / 10 when unset. | Client-side waits when limited; Kubernetes API Priority and Fairness, network and server capacity still apply in either case. |

For example, 400 spokes sending two SARs/s each through one NAT address
use 800 of one pod's 1,000 incoming tokens/s. At three each, 1,200/s drains
a full bucket in about `5,000 / (1,200 - 1,000) = 25 s` if the pod keeps up.
Separate addresses have separate incoming buckets, **not** separate CPU or
hub capacity. Multiple API servers for one spoke share its outgoing bucket:
two spoke calls per decision would use 1,000 tokens/s at 500 decisions/s.
New replicas start with fresh buckets and cold caches. Two pods double
the theoretical admission budget only when traffic reaches both.

Raw bodies being uploaded cost at most 16 KiB per open request plus
`8 × 1 MiB` for larger ones, and requests being authorized have finished
uploading. Neither bounds total memory. Buffer growth, decoded requests, caches,
connections and HTTP/TLS overhead cost extra. The limits do not cover open sockets.
One cluster can use 32 of the 64 slots.
When both listeners serve SARs, eight slots are reserved for the dedicated
listener so main traffic cannot occupy all 64. The dedicated listener
can use all 64 slots when free, as can either listener if it serves SARs
alone. At 100 ms average handler time, that is at most about 640 SARs/s per
pod, or 560/s for main traffic in dual-listener mode. The reserve does not
isolate per-IP tokens, CPU or hub capacity. Limit connections and slow
uploads upstream and watch for 429s in listener logs.

These limits do not authenticate callers. Restrict both routes and prefer the
[dedicated mTLS listener](./webhook-setup.md#dedicated-mtls-listener).
It uses the TCP peer IP; the main listener honors only configured trusted
proxies. Size ingress limits independently. Bound retries and back off with
jitter. A 429, timeout or malformed response is **not** a denial decision;
check the spoke authorizer's timeout and failure policy.

## What stays warm

| Reused within one replica | What still costs a request |
| --- | --- |
| Indexed ClusterConfigs, session discovery, escalation and policy informer data | Live session refresh and final grant and cluster checks protect against expiration, revocation and replacement. No final decision is cached by Breakglass. |
| One webhook transport and typed clients per canonical target, not per identity. REST config lifetime: 15 min for kubeconfig, 5 min for OIDC, subject to invalidation. | Cold kubeconfig reads fetch the Secret. Rotation, deletion and ClusterConfig spec changes invalidate clients. Status writes refresh the cached object without resetting the budget. OIDC injects current credentials. |
| Conclusive impersonation capability results for up to 10 min | Auto-detection reads the spoke version and, on supported versions, makes a separate UID-bearing probe. On each API and controller replica, observing a ClusterConfig add, replacement, spec change or deletion clears both `name` and `namespace/name` verdicts. Status-only writes and other namespaces' qualified verdicts stay warm. |
| Concurrent misses for one user/cluster share work. A negative lookup suppresses repeat fallback LISTs for one second. | Distinct pairs typically need distinct live LISTs. Email addresses and `system:serviceaccount:` subjects match exactly; short human names may require additional alias searches. |
| Request-local impersonation headers and lazy namespace labels | Each functional RBAC probe is live. A required namespace selector reads labels once per decision, not once per pod lifetime. Matching Keycloak approver checks reread credentials even with warm membership. |

The [capability cache](./constrained-impersonation.md#how-detection-actually-works-and-why-the-obvious-approach-cannot)
is not shared between authorization and controller pods. On a cold `Auto`
lookup for a constrained debug deployment, budget one spoke version read
and, on eligible versions, one UID-bearing `SelfSubjectAccessReview` under
a shared two-second probe deadline. No fleet scan or extra hub Secret GET
is needed. A conclusive verdict avoids both calls on subsequent deployments
for the same name and generation until expiry or invalidation.

If 64 lookups overlap one cold kubeconfig GET on a replica, one failed GET
answers the whole group, including both name forms. There is no negative
credential cache: the next lookup can recover immediately. A stalled GET
can still occupy that cluster's 32 SAR slots until it finishes or callers time out.

For a namespaced policy denial, budget zero Namespace GETs for a name
pattern or one for a label selector when auditing is explicitly disabled.
With auditing enabled, add one independent live GET for audit filtering
(500 ms timeout). At 100 selector denials/s that is 200 Namespace GETs/s.
Startup or a failed configuration reload is not proof that auditing is disabled.
With `--enable-controllers=false`, each API pod still watches AuditConfigs
and maintains its own [audit pipeline](./audit-config.md#reload-failures).
Budget for connections and queues per replica, not per deployment. With one
default sink, three pods have three 100,000-event ingress queues and three
10,000-event sink queues. Those are capacities, not reserved event payloads.
Check actual delivery and drops per pod: controller status does not aggregate
API-only replicas.

Credential or target invalidation starts a new client budget and a new OIDC
credential generation. A privileged rebuild drops the cached REST config and
clientsets but keeps the OIDC generation and its token once a privileged
operation has verified them, so it does not
interrupt clients already acquired for debug deployments or terminal
recordings. Bare and namespace-qualified names get separate typed clients on
first use, but share the budget and connection pool. Each request checks
expiry and invalidation for its original name after rate limiting. OIDC
adds one more check after acquiring the bearer token, with no additional
Secret read on a warm hit. An in-flight refresh cannot repopulate an
invalidated token cache. A duplicate name blocks bare-name dispatch without
evicting qualified clients. A superseded half-open probe releases its slot
without counting as a spoke success or failure.

With [offline token persistence](./cluster-config.md#automatic-refresh-token-rotation),
a Secret-backed grant reads both token keys in one GET. A cached refresh
skips this first GET. Persistence costs one live GET and at most one
version-checked PATCH per attempt (zero writes for an unchanged value).
On conflict, client-go allows five attempts in total without repeating the
issuer grant. A replacement for a consumed one-use token can outlive the
request, but only if the Secret UID and effective token still match.

The dispatch check does not take the provider lock. Capability publication locks only
the affected client. A new client checks the cached verdict's ClusterConfig
UID and generation before reuse, even if the eviction callback is still pending.
This adds no hub read and stores no copy of the spec. Cold OIDC setup can
still delay **acquiring** a client, not dispatch on a client already acquired
for another spoke.

A superseded RBAC probe, session SAR, pod or namespace read can retry
once while the request is active. The ClusterConfig UID, generation and
spec, resolved API server URL (including any gateway path), TLS server
name, verification mode and CA trust must still match. Credential-only
rotation can retry; a changed endpoint or CA bundle requires a new request.
The CA comparison is byte-for-byte, even for formatting changes, and runs
only on supersession. Ordinary denials and network errors do
not trigger this retry. Required namespace selectors
deny access if the lookup still fails, including ServiceAccount impersonation.
An unlabeled namespace is different from a failed read. This
protects against **observed** rotation; it cannot eliminate watch lag or
recall a request already sent to the spoke.

The API server's own authorization cache is separate. Keep positive caching
off (`cacheAuthorizedRequests: false` or the [legacy zero TTLs](./webhook-setup.md))
so a revoked grant cannot remain usable there. Negative decision caching can
delay new approvals.

## CI evidence and limits

- **Cluster scale** compares three fresh processes per revision on one
  runner. Both sides run the certificate manager alongside the reconciler
  with 225 MiB of unrelated Secret payload in the same namespace at default
  scale. Bootstrap and one leaf renewal are included in CPU and memory,
  not timed credential lookups. Inspect the job summary and seven-day `cluster-profiles` artifact:
  manager CPU/heap, separate burst and fleet CPU profiles, allocation,
  latency and request counts. Compare the post-GC `heap-after-sar.pprof`
  with `heap.pprof` for retained growth including clients, sessions and
  metrics, not just the largest transient RSS. The default mixed batch uses 400 active
  clusters out of 900 configured, 2,000 distinct users and 2,000 service
  account subjects. It drives the main HTTP handler with 32 workers twice:
  first with a deliberately constrained hub client (200 QPS / 400 burst),
  then with fresh session discovery and the normal unlimited client-side
  rate for live reads. Both reuse warm spoke clients. At 200 QPS, 900 live
  LISTs alone take at least `(900 - 400) / 200 = 2.5 s`; 4,400 take 20 s.
  Compare the first 256 completions with the entire pass: faster early
  answers can mean more later requests wait. Neither is a sustained rate.
  Both namespace denial cases run with the production audit service
  disabled, then with a label-filtered local log sink. CI counts actual
  Namespace GETs and verifies delivery outside the timed handler. It
  excludes external sink I/O. This fixture loads the configurations directly.
  Separately, one source sends 1,024 valid SARs across both aliases,
  followed by [bounded overload and recovery checks](./cluster-config.md#authorization-request-latency).
  The HTTP tests run in-process, not against a deployed endpoint. One loopback API server
  represents the fleet; these are not 400 control planes, external logins or
  independent network paths.
- **E2E Bootstrap Smoke** uses a separate authorization Deployment on disposable
  kind, Metrics Server and the Kubernetes CPU HPA. Session requests, approval
  and revocation go to the main controller. The fixture sends SARs to port 8080
  to exercise the main-listener admission limit; `TestServerWebhookMTLS`
  separately verifies the dedicated listener excludes login and session routes.
  The HPA test waits for measured idle CPU, sends approved requests,
  observes 1 → 2 ready backends,
  checks decisions and revocation on both, then verifies 2 → 1 and denial
  on the survivor. The API-only pods load the cluster's AuditConfig. The
  webhook receiver must record a distinct service account denial from each
  scaled backend and another from the survivor. CI reads the receipts through
  the kind fixture's `breakglass-audit-webhook-receiver` Service port-forward,
  not the API pod logs. Pending and revoked sessions must produce an explicit
  denial, not a lookup failure, skipped check or evaluation error.
  The fixture requests 50m CPU, targets 30% (15m) and stabilizes scale-in
  for 60 seconds. During scale-out one client attempts two concurrent SARs
  every 40 ms (nominally 50/s); approvals must exceed `50 + 20 * elapsed_seconds`, the
  former burst plus refill. CI logs the actual rate and transition times.
  These are not production defaults. This test verifies scaling and consistency, not
  linear throughput or a production latency objective.
