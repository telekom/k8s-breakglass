---
section: Security
---

- Admission now rejects `BreakglassSession` and `DebugSession` creation by
  callers with only ordinary `create` permission. Creation also requires the
  custom `set-requester` RBAC verb, checked with a `SubjectAccessReview`;
  `cluster-admin` qualifies through its wildcard. Before, a principal with
  direct create permission could submit a forged requester identity
  (GHSA-g98p-3vfv-7jvg). The generated controller role grants this verb. Split
  API and webhook deployments with different service accounts must grant the
  API's service account `set-requester`; other automation that created
  sessions directly must use the REST API or receive the explicit verb (#1809).
