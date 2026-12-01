---
section: Security
---

- DenyPolicy rules now cover collection requests when the collection could
  include a restricted resource name or namespace. Scope namespace-filtered
  rules to the resource kinds they protect to avoid blocking unrelated
  cluster-scoped collections (#1806).
