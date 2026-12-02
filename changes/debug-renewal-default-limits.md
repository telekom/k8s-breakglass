---
section: Behaviour changes
---

- DebugSession renewal now enforces the activation defaults when the resolved
  template has no `constraints` block or leaves `maxDuration`/`maxRenewals`
  unset: at most 3 renewals and a total lifetime of `4h` from
  `status.startsAt`. Previously such sessions, including those created from the
  debug-session catalogue chart, could be renewed without limit. Set explicit
  template constraints if longer sessions are needed.
