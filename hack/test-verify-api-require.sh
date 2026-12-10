#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# Behavioral tests for `make verify-api-require`, the release gate that
# requires go.mod to pin the api module at the release tag: each go.mod
# fixture must pass or fail as expected.

set -Eeuo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "${tmp}"' EXIT
cp "${root}/Makefile" "${root}"/*.env "${tmp}/"
mod=github.com/telekom/k8s-breakglass/api
failures=0

check() { # check <want pass|fail> <tag|-> <description> <go.mod require section>
  local want=$1 tag=$2 desc=$3 got
  printf 'module github.com/telekom/k8s-breakglass\n\ngo 1.26\n\n%s\n' "$4" > "${tmp}/go.mod"
  local args=(-s -C "${tmp}" verify-api-require)
  [[ ${tag} == - ]] || args+=("RELEASE_TAG=${tag}")
  if make "${args[@]}" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [[ ${got} != "${want}" ]]; then
    echo "FAIL: ${desc}: want ${want}, got ${got}" >&2
    failures=$((failures + 1))
  fi
}

check pass v1.2.3 "single-line require" "require ${mod} v1.2.3"
check pass v1.2.3 "require block entry with comment" "require (
	example.com/other v1.0.0
	${mod} v1.2.3 // indirect
)
replace ${mod} => ./api"
check pass v1.2.3-rc.1 "pre-release pin" "require ${mod} v1.2.3-rc.1"
check fail v1.2.4 "different version" "require ${mod} v1.2.3"
check fail v1.2.3 "placeholder pin" "require ${mod} v0.0.0"
check fail v1.2.3 "pre-release pin for final tag" "require ${mod} v1.2.3-rc.1"
check fail - "missing RELEASE_TAG" "require ${mod} v1.2.3"
check fail "v1.2.3'x" "non-SemVer tag" "require ${mod} v1.2.3"
check fail v1.2.3 "exclude block" "require ${mod} v0.0.0
exclude (
	${mod} v1.2.3
)"
check fail v1.2.3 "single-line exclude" "require ${mod} v0.0.0
exclude ${mod} v1.2.3"
check fail v1.2.3 "versioned replace" "require ${mod} v0.0.0
replace ${mod} v1.2.3 => ./api"
check fail v1.2.3 "replace block" "require ${mod} v0.0.0
replace (
	${mod} v1.2.3 => ./api
)"

if ((failures)); then exit 1; fi
echo "verify-api-require: all cases behave as expected"
