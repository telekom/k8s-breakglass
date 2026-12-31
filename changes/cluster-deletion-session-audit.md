---
section: Behaviour changes
---

- Deleting a `ClusterConfig` now writes a `session.expired` audit event with the
  reason `clusterDeleted` for each session that it ends. Before, the session
  state changed without an audit event. Sinks and alerts that select
  `session.expired` receive more events (#1935).
