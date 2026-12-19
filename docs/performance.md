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
readiness or identity checks. Budget for rolling-update surge too. See
[cluster costs and measured counters](./cluster-config.md#cluster-scale-and-memory).

Example PromQL (use your scrape target's pod label and filter by namespace):

```promql
sum by (pod) (rate(breakglass_webhook_sar_requests_total[5m]))
histogram_quantile(0.95, sum by (le, decision) (rate(breakglass_webhook_sar_duration_seconds_bucket[5m])))
sum(rate(breakglass_webhook_session_sar_errors_total[5m]))
```

## Size and scale the authorization pool

1. Keep a controller deployment for reconciliation, cleanup and admission.
   Put [API-only replicas](./scaling-and-leader-election.md#pattern-2-multiple-replicas---api-only-currently-safe)
   behind a separate Service with a selector unique to this pool. Use the
   same config, identity trust and hub permissions on each. Keep `get`, `list`
   and `watch` on ClusterConfigs and Secrets. Route only to ready pods; the
   manager's `/readyz` checks informer sync. Do not send CRD admission to
   this Service. Keep features requiring controllers on the controller pool.
2. Measure sustainable per-pod requests/s at your p95 objective with the
   expected identity mix. For example, at **measured** 100/s per pod, 240/s
   demand and one spare pod, start with `ceil(240/100) + 1 = 4`. This is an
   example, not a benchmark result. Check per-pod distribution: Kubernetes
   Service connections, HTTP/2 and upstream keep-alives can pin a busy spoke.
3. Set CPU requests on all containers. Install a trusted resource metrics
   provider (`kubectl top pods` must work). Apply an `autoscaling/v2` HPA
   to the **API Deployment only**. Example for a Deployment named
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

The main HTTP listener applies 20 requests/s per source IP (burst 50),
including SARs. Unauthenticated `/api/config` also has 10/s (burst 20).
The SAR controller applies 1,000/s (burst 5,000). A
[dedicated webhook listener](./webhook-setup.md) avoids the browser/API
middleware; secure it with client authentication and restrict network access.
Limits are per process, not a fleet-wide quota. Check NAT and proxy settings.
Back off with jitter on 429s and bound retries. A 429, timeout or malformed
response is not a denial decision; check the spoke authorizer's failure policy.

One repeated missing user/cluster pair can share one live LIST during the
one-second negative cache interval. Distinct pairs normally require a LIST
each. Email addresses and `system:serviceaccount:` identities use exact
session matching. Short human usernames may need additional cluster-wide
LISTs to find email aliases. At the CI hub client's 200 QPS with 400 initial tokens, 900 such reads
alone take at least `(900 - 400) / 200 = 2.5 s`. Compare the first 256
completions with the entire pass: faster early answers can mean more later
requests wait in the limiter. A short peak is not sustainable throughput.

## CI evidence and limits

- **Cluster scale** compares three fresh processes per revision on one
  runner. Inspect the job summary and seven-day `cluster-profiles` artifact:
  manager CPU/heap, separate burst and fleet CPU profiles, allocation,
  latency and request counts. The default mixed batch uses 400 active
  clusters out of 900 configured, 2,000 distinct users and 2,000 service
  account subjects. It drives the main HTTP handler with 32 workers. The
  other scenarios isolate the SAR controller. The overload checks run
  in-process, not against a deployed endpoint. One loopback API server
  represents the fleet; these are not 400 control planes, external logins or
  independent network paths.
- **E2E Bootstrap Smoke** uses a separate API-only Deployment on disposable
  kind, Metrics Server and the Kubernetes CPU HPA. It waits for measured
  idle CPU, sends approved requests, observes 1 → 2 ready backends,
  checks decisions and revocation on both, then verifies 2 → 1 and denial
  on the survivor. Pending and revoked sessions must produce an explicit
  denial, not a lookup failure, skipped check or evaluation error.
  The fixture uses 50m requested CPU, a 30% target and
  60 seconds of downscale stabilization to keep CI bounded. These are not
  production defaults. This test verifies scaling and consistency, not
  linear throughput or a production latency objective.
