# Rate Limiting

Comprehensive reference for the breakglass built-in rate limiting system.

## Overview

Breakglass implements multi-tier, in-process rate limiting using the [token bucket algorithm](https://en.wikipedia.org/wiki/Token_bucket) via Go's `golang.org/x/time/rate` package. Each tracked key (IP address or user identity) gets its own bucket that refills at a constant rate and allows short bursts up to a configured maximum.

Rate limiting operates at three tiers:

1. **Global per-IP** — applied before authentication on the main listener except static assets and registered SAR POSTs
2. **Authenticated per-user** — applied to both authentication-optional public endpoints and authentication-required API routes (e.g., escalation management), with separate limits for authenticated vs unauthenticated callers
3. **SAR webhook per-IP** — applied to SubjectAccessReview endpoints used by spoke clusters

## Architecture

```text
Main listener
  Static assets                         -> no API limiter
  Other API requests                    -> 20/s per IP -> endpoint-specific limits
  Registered SAR POSTs                  --+
Dedicated webhook listener                +-> 1,000 SARs/s per IP -> 64 in flight per pod
  Registered SAR POSTs                  --+
```

### Dual-Layer Behavior

Ordinary API requests must pass both the **global per-IP limiter** (20 req/s, burst 50) and any endpoint-specific limit:

- **Auth-optional endpoints** (e.g., `/api/config`, `/api/identity-provider`): Global limiter → Authenticated limiter (10 req/s unauthenticated, 50 req/s authenticated)
- **Auth-required API routes** (e.g., `/api/sessions`): Global limiter → Authenticated limiter (50 req/s per user)

SAR POSTs use the SAR token bucket and a separate concurrency limit, not the ordinary API budget.
The exception matches the registered method and Gin route template, not a URL prefix.
Other methods, lookalike paths and the disabled-on-main 404 routes retain the global limit.

## Rate Limit Tiers

### Global Per-IP Limiter

Applied as Gin middleware on the main listener.

| Parameter | Value |
|-----------|-------|
| Rate | 20 requests/second |
| Burst | 50 |
| Tracking Key | `ClientIP()` |
| Cleanup Interval | 60 seconds |
| Entry MaxAge | 5 minutes |
| Excluded Paths | `/assets/`, `/favicon` prefixes and the two registered SAR POST routes below |

**Source:** `ratelimit.DefaultAPIConfig()`

### Authenticated Limiter

Applied to public API endpoints that accept optional authentication and to authentication-required API routes (e.g., the escalation controller via `MiddlewareWithRateLimiting`). The limiter inspects the Gin context for a user identity (the `email` key set by the authentication middleware).

**Identity extraction differs by authentication mode:**

- **Auth-required endpoints** (`Middleware()`): The `email` context key is set directly from the JWT `email` claim. If the `email` claim is missing or empty, the rate limiter internally uses client IP as the limiter key, but the downstream handler rejects the request (a valid email identity is required for session creation).
- **Auth-optional endpoints** (`OptionalAuthRateLimitMiddleware`): The middleware uses `tryExtractUserIdentity()`, which prefers the JWT `email` claim and falls back to `sub` (subject) when email is unavailable.

#### Unauthenticated Path

| Parameter | Value |
|-----------|-------|
| Rate | 10 requests/second |
| Burst | 20 |
| Tracking Key | `ClientIP()` |
| Cleanup Interval | 60 seconds |
| Entry MaxAge | 5 minutes |

#### Authenticated Path (valid JWT present)

| Parameter | Value |
|-----------|-------|
| Rate | 50 requests/second |
| Burst | 100 |
| Tracking Key | User identity (`email` claim; `sub` fallback on optional-auth endpoints only) |
| Cleanup Interval | 60 seconds |
| Entry MaxAge | 10 minutes |

**Source:** `ratelimit.DefaultAuthenticatedAPIConfig()`

### SAR Webhook Limiter

Applied to the SubjectAccessReview authorization webhook endpoint. This endpoint is registered at two paths for backwards compatibility:

- `/api/breakglass/webhook/authorize/:cluster_name` (canonical)
- `/breakglass/webhook/authorize/:cluster_name` (legacy)

Both POST routes on both listeners share one bucket per client IP within
the same process. The cluster name does not partition this bucket. Invalid
bodies and requests rejected by the dedicated listener's cluster identity
check also spend tokens. Each replica starts with independent buckets.
See [Performance and autoscaling](./performance.md#understand-overload)
for outbound client budgets, shared source IPs and scaling limits.

| Parameter | Value |
|-----------|-------|
| Rate | 1000 requests/second |
| Burst | 5000 |
| Tracking Key | `ClientIP()` |
| Cleanup Interval | 60 seconds |
| Entry MaxAge | 5 minutes |

**Source:** `ratelimit.DefaultSARConfig()`

Each webhook controller also admits **64 concurrent SARs total** across
both listeners, both aliases, all clusters and all IPs. One cluster can use
at most **32** of them, so an unresponsive spoke cannot block the others. A
slot covers the whole authorization call, not the upload.

The body must arrive within **five seconds**. Up to 16 KiB needs no slot, so
stalled uploads do not block authorization. Larger bodies (up to 1 MiB) are
limited to **eight** uploads at a time per pod.

When both listeners serve SARs, the two main aliases together can use at
most **56 slots**, leaving eight reserved for the dedicated listener.
Main traffic cannot borrow idle reserved slots. The dedicated listener
can use all 64 when available. If only one listener serves SARs, it gets
all 64. The reservation does not split the per-IP token bucket.

At any of these limits the handler returns `429 Too Many Requests` without
queuing, even for an IP with tokens remaining. This request still spends a
token. The error message is `Too many concurrent SubjectAccessReviews, please
try again later`. When a large upload is rejected, its HTTP/1 connection is
closed so the rest of the body cannot delay the response.

## Response Format

When a request is rate limited, the server returns HTTP `429 Too Many Requests` with a JSON body:

**Global limiter response:**
```json
{
  "error": "Rate limit exceeded, please try again later",
  "code": "TOO_MANY_REQUESTS",
  "cid": "6f1c2a4e-1d1b-4c69-9a7a-0c4b8c3f9e21"
}
```

**Authenticated limiter response (unauthenticated caller):**
```json
{
  "error": "Rate limit exceeded. Please authenticate for higher limits.",
  "code": "TOO_MANY_REQUESTS",
  "cid": "6f1c2a4e-1d1b-4c69-9a7a-0c4b8c3f9e21",
  "authenticated": false
}
```

**Authenticated limiter response (authenticated caller):**
```json
{
  "error": "Rate limit exceeded, please try again later",
  "code": "TOO_MANY_REQUESTS",
  "cid": "6f1c2a4e-1d1b-4c69-9a7a-0c4b8c3f9e21",
  "authenticated": true
}
```

> **Note:** When the **session-creation-specific limiter** triggers for `POST /api/breakglassSessions`, the server emits a `Retry-After` header (integer seconds) on the resulting `429` response. If that same request is rate-limited earlier by the global per-IP limiter or the authenticated per-user middleware limiter, no `Retry-After` header is emitted. For all other rate-limited endpoints, no `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, or `X-RateLimit-Reset` headers are emitted. Clients should implement exponential backoff when receiving `429` responses that do not include those headers.

## Memory Management

Each rate limiter runs a background goroutine that periodically cleans up stale entries:

- **Cleanup interval:** Every 60 seconds, the limiter scans all tracked entries
- **Eviction policy:** Entries not accessed within `MaxAge` (5 or 10 minutes depending on tier) are removed
- **Shutdown:** `Server.Close()` stops the main server's public and authenticated limiters. The webhook controller owns its SAR limiter for the process lifetime.

Memory usage is proportional to the number of unique IPs/users that have made requests within the MaxAge window. For typical deployments, this is negligible.

## Client IP Detection

Rate limiting uses Gin's `ClientIP()` function to identify clients. The
dedicated webhook listener always uses the direct peer. On the main listener:

- **Without `trustedProxies`** configured: Uses the direct TCP connection IP. This is secure but may rate-limit your ingress controller/proxy instead of individual clients.
- **With `trustedProxies`** configured: Parses `X-Forwarded-For` headers from trusted proxies to determine the real client IP.

> **⚠️ Security Warning:** Only trust proxies you control. Misconfigured `trustedProxies` allows attackers to spoof `X-Forwarded-For` headers and bypass per-IP rate limiting. See [Security Best Practices](./security-best-practices.md#rate-limiting) for detailed configuration guidance.

## Customization

### Runtime Configuration

Most rate limits are defined as compile-time defaults in `pkg/ratelimit/ratelimit.go` and are not configurable at runtime via `config.yaml`.

**Exception — session creation rate limit:** The per-user session creation rate limiter can be disabled at runtime using the `--disable-session-rate-limit` flag (or `BREAKGLASS_DISABLE_SESSION_RATE_LIMIT=true` environment variable). This replaces the default restrictive limiter (10 req/min, burst 1) with a permissive limiter (1000 req/s, burst 10000).

> **⚠️ Warning:** Only disable session rate limiting in test and development environments. In production, always keep the rate limiter enabled to protect against session flooding.

### Modifying Limits

To change rate limits, modify the default configuration functions and rebuild:

```go
// pkg/ratelimit/ratelimit.go

func DefaultAPIConfig() Config {
    return Config{
        Rate:            20,                  // Change this for global limit (float64)
        Burst:           50,                  // Change this for burst allowance
        CleanupInterval: time.Minute,
        MaxAge:          5 * time.Minute,
    }
}
```

### Ingress-Level Rate Limiting

For production deployments, consider adding rate limiting at the ingress controller level as defense in depth. This protects the breakglass service before requests reach the application:

- **NGINX Ingress:** Use `nginx.ingress.kubernetes.io/limit-rps` annotation
- **Traefik:** Use `RateLimit` middleware
- **Istio:** Use `EnvoyFilter` with `local_ratelimit`

See [Security Best Practices](./security-best-practices.md#rate-limiting) for complete ingress rate limiting examples.

## Troubleshooting

### "Rate limit exceeded" for legitimate users

**Symptoms:** Users receive `429` responses during normal usage.

**Common causes:**

1. **Missing `trustedProxies`:** All requests appear to come from the ingress controller IP, consuming the single-IP rate limit for all users.
   ```yaml
   server:
     trustedProxies:
       - 10.0.0.0/8  # Your pod network CIDR
   ```

2. **Shared NAT/proxy:** Multiple users behind the same NAT share a single rate limit bucket. Consider configuring `trustedProxies` and ensuring your proxy forwards `X-Forwarded-For`.

3. **Automated tooling:** Scripts or CI/CD pipelines making rapid API calls. Consider adding delays between requests or authenticating for higher limits.

4. **Concurrent SARs:** A delayed spoke can exhaust its cluster's 32 slots. A delayed hub can exhaust the main listener's 56 slots in dual-listener mode or the pod's 64 slots. Compare listener 429s, live-read latency and traffic distribution across replicas. A different IP does not bypass the concurrency limit.

### Verifying rate limiter behavior

```bash
# Quick burst test against local server
for i in $(seq 1 60); do
  curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8080/api/config
done | sort | uniq -c
# With a full bucket: 20 unauthenticated successes plus up to 10/s of refill, then 429s

# Check logs for rate limiting (if using structured logging)
kubectl logs -n breakglass-system -l app=breakglass | grep -i "rate"
```

### Memory usage concerns

Each active IP or user adds one entry per applicable limiter per pod.
At 400 source IPs across three replicas, all IPs reaching all replicas
can create 1,200 SAR buckets. Idle IP entries expire after five minutes
and are removed on the next minute's cleanup pass.

For extremely high-traffic deployments, prefer ingress-level rate limiting to reduce the number of requests reaching the application.
