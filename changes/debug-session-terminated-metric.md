---
section: Behaviour changes
---

- `breakglass_debug_sessions_terminated_total{reason="cluster_deleted"}` now
  counts each debug session once when its `ClusterConfig` is deleted. Before,
  several replicas could count the same session, and a session whose resources
  still had to be cleaned up was not counted. Check alerts and dashboards that
  use this value (#1936).
