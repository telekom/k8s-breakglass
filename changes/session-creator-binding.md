---
section: Security
---

- Admission now rejects `BreakglassSession` and `DebugSession` creation by any
  identity other than the breakglass service account or `system:masters`.
  Before, a principal with direct create permission on these resources could
  submit a forged requester identity (GHSA-g98p-3vfv-7jvg). Split API and
  webhook deployments must run as the same service account; automation that
  created sessions directly must use the REST API instead (#1809).
