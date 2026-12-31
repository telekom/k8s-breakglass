---
section: Behaviour changes
---

- The periodic cleanup now writes a `session.expired` audit event when a session
  expires, a request reaches the approval timeout, a session is idle for too
  long, or a scheduled session ends before its activation. Before, it changed the
  session state without an audit event. Sinks and alerts that select
  `session.expired` receive more events (#1934).
