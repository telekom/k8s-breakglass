#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
#
# SPDX-License-Identifier: Apache-2.0

# Verify the signed build digests and check that the corresponding tags match.

set -Eeuo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${script_dir}/validate-release-tag.sh"

values_file="${1:?catalogue values file is required}"
output_dir="${2:?release reference directory is required}"
release_tag="${3:?utility release tag is required}"
digest_dir="${4:?signed utility digest directory is required}"

[[ -f "${values_file}" ]] || { echo "catalogue values file is missing: ${values_file}" >&2; exit 1; }
validate_release_tag "${release_tag}" || {
  echo "utility release tag must be a semver release tag: ${release_tag}" >&2
  exit 1
}
command -v ruby >/dev/null 2>&1 || { echo "ruby is required" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }
command -v cosign >/dev/null 2>&1 || { echo "cosign is required" >&2; exit 1; }

if [[ -n "${SUPPLY_CHAIN_IDENTITY:-}" ]]; then
  identity_args=(--certificate-identity "${SUPPLY_CHAIN_IDENTITY}")
else
  identity="https://github.com/telekom/k8s-breakglass/.github/workflows/release.yml@refs/tags/${release_tag}"
  identity_args=(--certificate-identity "${identity}")
fi
oidc_issuer="${SUPPLY_CHAIN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

records=()
while IFS= read -r record; do
  records+=("${record}")
done < <(UTILITY_RELEASE_TAG="${release_tag}" ruby -ryaml -e '
  values = YAML.safe_load(File.read(ARGV.fetch(0)), aliases: false) || {}
  images = values.fetch("images")
  expected = {
    "workload" => "ghcr.io/telekom/k8s-breakglass/utils/workload-debug",
    "network" => "ghcr.io/telekom/k8s-breakglass/utils/network-debug",
    "storage" => "ghcr.io/telekom/k8s-breakglass/utils/storage-debug",
    "networkRepair" => "ghcr.io/telekom/k8s-breakglass/utils/node-maintenance",
    "diagnosticArtifactCollector" => "ghcr.io/telekom/k8s-breakglass/utils/diagnostic-artifact-collector",
    "dumpAccess" => "ghcr.io/telekom/k8s-breakglass/utils/dump-reader",
    "clusterValidation" => "ghcr.io/telekom/k8s-breakglass/utils/cluster-validator"
  }
  expected.each do |key, expected_repository|
    image = images.fetch(key)
    repository = image.fetch("repository").to_s
    tag = ENV.fetch("UTILITY_RELEASE_TAG")
    abort("#{key} repository must be exactly #{expected_repository}") unless repository == expected_repository
    name = case key
      when "networkRepair" then "node"
      when "diagnosticArtifactCollector" then "diagnostic-artifact-collector"
      when "dumpAccess" then "dump-reader"
      when "clusterValidation" then "cluster-validator"
      else key
    end
    puts [name, repository, tag].join("|")
  end
' "${values_file}")

[ "${#records[@]}" -eq 7 ] || { echo "expected seven public utility image records" >&2; exit 1; }
mkdir -p "${output_dir}"
tmp_dir="$(mktemp -d "${output_dir}.tmp.XXXXXX")"
trap 'rm -rf "${tmp_dir}"' EXIT

for record in "${records[@]}"; do
  IFS='|' read -r name repository tag <<<"${record}"
  digest="$(<"${digest_dir}/${repository##*/}.digest")"
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "invalid signed build digest for ${name}" >&2
    exit 1
  }
  resolved_digest="$(docker buildx imagetools inspect "${repository}:${tag}" | awk '$1 == "Digest:" { print $2 }')"
  [[ "${resolved_digest}" == "${digest}" ]] || {
    echo "published tag does not match signed build digest for ${name}" >&2
    exit 1
  }
  subject="${repository}@${digest}"
  cosign verify "${subject}" \
    "${identity_args[@]}" \
    --certificate-oidc-issuer="${oidc_issuer}" >/dev/null
  cosign verify-attestation "${subject}" --type spdxjson \
    "${identity_args[@]}" \
    --certificate-oidc-issuer="${oidc_issuer}" >/dev/null
  cosign verify-attestation "${subject}" --type slsaprovenance1 \
    "${identity_args[@]}" \
    --certificate-oidc-issuer="${oidc_issuer}" >/dev/null
  printf '%s|%s|%s|verified|verified|verified\n' "${name}" "${repository}" "${digest}" >"${tmp_dir}/${name}.ref"
  chmod 600 "${tmp_dir}/${name}.ref"
done

# Replace the destination only after every reference has passed validation.
rm -f "${output_dir}"/*.ref
mv "${tmp_dir}"/*.ref "${output_dir}/"
trap - EXIT
