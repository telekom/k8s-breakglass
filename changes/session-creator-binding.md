---
section: Security
---

- Admission now rejects `BreakglassSession` and `DebugSession` creation by any
  identity other than the breakglass service account, `system:masters`, or a
  principal granted the custom `set-requester` RBAC verb on the session
  resource (`cluster-admin` qualifies). Before, a principal with direct create
  permission on these resources could submit a forged requester identity
  (GHSA-g98p-3vfv-7jvg). The controller now needs `create` on
  `subjectaccessreviews`, which the generated role includes. Split API and
  webhook deployments with different service accounts must grant the API's
  service account `set-requester`; other automation that created sessions
  directly must use the REST API or be granted the verb (#1809).
