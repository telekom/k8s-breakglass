#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
workload=pkg/reconciler/cluster_scale_linux_test.go
if [[ -d baseline/pkg/reconciler ]]; then
  if cmp -s "$workload" "baseline/$workload"; then
    exec go -C baseline test -c -o "$RUNNER_TEMP/base.test" ./pkg/reconciler
  fi

  # Prove the original tests build before attributing errors to the new workload.
  go -C baseline test -c -o /dev/null ./pkg/reconciler
  cp "$workload" "baseline/$workload"
  if go -C baseline test -c -o "$RUNNER_TEMP/base.test" ./pkg/reconciler 2>&1 | tee "$RUNNER_TEMP/base-build.log"; then
    exit 0
  fi
  grep -Eq '(^|/)cluster_scale_linux_test\.go:[0-9]+:' "$RUNNER_TEMP/base-build.log" || exit 1
fi
echo 'Baseline incompatible with the head workload; profiling head only. No comparison or PR comment update.' \
  | tee profiles/base-incompatible >> "$GITHUB_STEP_SUMMARY"
