---
section: Upgrade notes
---

- Mounted-volume storage diagnostics now require a writable filesystem with
  Linux `O_TMPFILE` support. The checks use an anonymous scratch file and
  leave no named scratch entries. `--dry-run` still works on unsupported
  filesystems (#1808).
