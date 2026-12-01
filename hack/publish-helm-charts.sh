#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
#
# SPDX-License-Identifier: Apache-2.0

set -Eeuo pipefail

chart_dir="${1:?chart package directory is required}"
chart_repo="${2:?OCI chart repository is required}"
release_tag="${3:?release tag is required}"
subjects_file="${4:?chart subject output file is required}"

package_digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

shopt -s nullglob
chart_packages=("${chart_dir}"/*.tgz)
[ "${#chart_packages[@]}" -gt 0 ] || {
  echo "No chart packages found in ${chart_dir}" >&2
  exit 1
}

work_dir="$(mktemp -d)"
trap 'rm -rf -- "${work_dir}"' EXIT
: >"${subjects_file}"

for chart_package in "${chart_packages[@]}"; do
  chart_metadata="$(helm show chart "${chart_package}")"
  chart_name="$(printf '%s\n' "${chart_metadata}" | awk '/^name:/ {print $2}')"
  chart_version="$(printf '%s\n' "${chart_metadata}" | awk '/^version:/ {print $2}')"
  chart_app_version="$(printf '%s\n' "${chart_metadata}" | awk '/^appVersion:/ {print $2}' | tr -d '"')"
  if [ -z "${chart_name}" ] || [ -z "${chart_version}" ] || [ -z "${chart_app_version}" ]; then
    echo "Invalid chart metadata: ${chart_package}" >&2
    exit 1
  fi
  [ "${chart_app_version}" = "${release_tag}" ] || {
    echo "${chart_name}:${chart_version} appVersion ${chart_app_version} does not match ${release_tag}" >&2
    exit 1
  }

  remote="${chart_repo}/${chart_name}"
  docker_remote="${remote#oci://}"
  set +e
  remote_output="$(helm show chart "${remote}" --version "${chart_version}" 2>&1)"
  remote_status=$?
  set -e
  if [ "${remote_status}" -eq 0 ]; then
    remote_app_version="$(printf '%s\n' "${remote_output}" | awk '/^appVersion:/ {print $2}' | tr -d '"')"
    [ -n "${remote_app_version}" ] || {
      echo "Remote ${chart_name}:${chart_version} has no appVersion" >&2
      exit 1
    }
    [ "${remote_app_version}" = "${chart_app_version}" ] || {
      echo "${chart_name}:${chart_version} exists with appVersion ${remote_app_version}; bump chart version" >&2
      exit 1
    }

    digest="$(docker buildx imagetools inspect "${docker_remote}:${chart_version//+/_}" |
      awk '/^Digest:[[:space:]]+sha256:[0-9a-f]{64}$/ {print $2; exit}')"
  else
    if ! printf '%s\n' "${remote_output}" | grep -Eiq '(^Error: .*(not found|manifest unknown)|(^|[[:space:]])manifest unknown([[:space:][:punct:]]|$))'; then
      echo "Failed to inspect ${remote}" >&2
      printf '%s\n' "${remote_output}" >&2
      exit "${remote_status}"
    fi
    push_output="$(helm push "${chart_package}" "${chart_repo}" 2>&1)"
    printf '%s\n' "${push_output}"
    digest="$(printf '%s\n' "${push_output}" | awk '/^Digest:[[:space:]]+sha256:[0-9a-f]{64}$/ {print $2}')"
  fi
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "Missing or ambiguous immutable digest for ${remote}:${chart_version}" >&2
    exit 1
  }

  # Authenticate the manifest and the actual chart layer before carrying its
  # digest forward to the signing step.
  rm -f -- "${work_dir}/manifest.json" "${work_dir}/chart.tgz"
  oras manifest fetch --output "${work_dir}/manifest.json" "${docker_remote}@${digest}"
  [ "sha256:$(package_digest "${work_dir}/manifest.json")" = "${digest}" ] || {
    echo "Chart manifest digest differs from the publication digest" >&2
    exit 1
  }
  layer_digest="$(jq -er '
    [.layers[] | select(.mediaType == "application/vnd.cncf.helm.chart.content.v1.tar+gzip") | .digest] |
    if length == 1 then .[0] else error("missing or duplicate chart layers") end
  ' "${work_dir}/manifest.json")"
  [[ "${layer_digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "Invalid chart layer digest" >&2
    exit 1
  }
  [ "${layer_digest}" = "sha256:$(package_digest "${chart_package}")" ] || {
    echo "${chart_name}:${chart_version} exists but its package bytes differ; refusing to sign or replace it" >&2
    exit 1
  }
  oras blob fetch --output "${work_dir}/chart.tgz" "${docker_remote}@${layer_digest}"
  cmp -s "${chart_package}" "${work_dir}/chart.tgz" || {
    echo "${chart_name}:${chart_version} chart layer bytes differ from the local package" >&2
    exit 1
  }

  jq -cn --arg name "${chart_name}" --arg version "${chart_version}" --arg digest "${digest}" \
    '{name:$name,version:$version,digest:$digest}' >>"${subjects_file}"
  echo "Verified ${chart_name}:${chart_version} at ${digest}"
done
