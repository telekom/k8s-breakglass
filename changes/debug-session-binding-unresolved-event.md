---
section: Behaviour changes
---

- `debug_session.binding_unresolved` is now emitted once per outage and reason.
  Before, every replica emitted it on every retry. A `DebugSession` has the new
  condition `BindingResolved` that records the outage. Alerts that count these
  events, or expect them to repeat, should use the condition or
  `breakglass_debug_session_binding_unresolved_total`, which still counts every
  reconcile (#1937).
