---
section: Behaviour changes
---

- `debug_session.binding_unresolved` is now emitted at most once per outage and reason.
  Before, every replica emitted it on every retry. A `DebugSession` has the new
  condition `BindingResolved` that records the outage. Alerts that count these
  events, or expect them to repeat, should use
  `breakglass_debug_session_binding_unresolved_total`, which still counts every
  reconcile, or the condition. A session that ends during an outage keeps
  `BindingResolved=False`, so check also that `status.state` is empty, `Pending`
  or `PendingApproval` (#1937).
