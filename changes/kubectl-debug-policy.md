---
section: Breaking changes
---

- Pod copies now require the configured target namespace to equal the source
  namespace. The unchanged `debug-copies` default no longer permits copying
  pods from other namespaces; configure templates for the intended source
  namespaces before upgrading.
- Non-privileged ephemeral containers now default omitted
  `allowPrivilegeEscalation` to `false`; image allowlist glob suffixes are
  enforced for digest references (#1803).
