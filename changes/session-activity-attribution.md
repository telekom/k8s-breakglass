---
section: Behaviour changes
---

- With `server.enableActivityTracking: true`, idle expiry now also works for
  sessions whose granted group is bound directly in the target cluster. Before,
  no activity was recorded for them, so `idleTimeout` had no effect. An open
  `exec`, `port-forward` or watch makes no new request: a user who works in one
  long shell counts as idle and needs a new approval after the session ends.
  Check your `idleTimeout` values before the upgrade (#PRNUM).
