---
section: Behaviour changes
---

- Auxiliary resources with a persisted create intent but no recorded UID are
  no longer adopted or recreated on retry. After an interrupted create, an
  operator must investigate and resolve the residual before using the cleanup
  acknowledgement procedure; see `docs/debug-session-cleanup.md` (#1805).
