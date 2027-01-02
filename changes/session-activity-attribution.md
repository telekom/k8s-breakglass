---
section: Behaviour changes
---

- With `server.enableActivityTracking: true`, idle expiry now also works for
  sessions whose granted group is bound directly in the target cluster. Before,
  no activity was recorded for them, so `idleTimeout` had no effect. An open
  `exec`, `port-forward` or watch makes no new request: a user who works in one
  long shell counts as idle and needs a new approval after the session ends.
  Check your `idleTimeout` values before the upgrade (#1943).
- The counter `breakglass_session_activity_requests_total` now also counts
  requests for these sessions, and once for every session that allows the
  request. It rises after the upgrade, also when activity tracking is off. Check
  alerts that use it (#1943).
