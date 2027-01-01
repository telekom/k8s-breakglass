---
section: Behaviour changes
---

- `debug_session.binding_unresolved` no longer repeats with every retry. Each
  controller replica sends it at most once per hour for a session and reason, and
  again after a restart. Alerts that count these events should use
  `breakglass_debug_session_binding_unresolved_total`, which still counts every
  reconcile (#1937).
