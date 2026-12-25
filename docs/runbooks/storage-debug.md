<!-- SPDX-FileCopyrightText: 2026 Deutsche Telekom AG -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Storage-debug runbook

Mount only the approved test path and a writable report directory. Run the
bounded `storage-report` command, retain its report with the incident, and
remove the session after collection. A real run needs a writable Linux
filesystem with `O_TMPFILE` support, `openat2`, and `/proc/self/fd`; it
leaves no named scratch files. Use `--dry-run` on unsupported mounts.
