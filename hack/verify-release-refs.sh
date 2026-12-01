#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
#
# SPDX-License-Identifier: Apache-2.0

# Behavioral contract test for release reference production. The fake docker
# command checks the ordinary path from signed build digests to release refs.

set -Eeuo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
test_dir="$(mktemp -d)"
trap 'rm -rf "${test_dir}"' EXIT
mkdir -p "${test_dir}/bin" "${test_dir}/refs" "${test_dir}/digests"
for utility in workload-debug network-debug storage-debug node-maintenance diagnostic-artifact-collector dump-reader cluster-validator; do
  printf 'sha256:%064d\n' 1 >"${test_dir}/digests/${utility}.digest"
done
ruby -ryaml -e '
  values = YAML.safe_load(File.read(ARGV.fetch(0)), aliases: false)
  %w[workload network storage networkRepair diagnosticArtifactCollector dumpAccess clusterValidation].each do |key|
    values.fetch("images").fetch(key).delete("digest")
    values.fetch("images").fetch(key)["tag"] = "0.1.0"
  end
  File.write(ARGV.fetch(1), values.to_yaml)
' "${script_dir}/../charts/debug-session-catalogue/values.yaml" "${test_dir}/values.yaml"

cat >"${test_dir}/bin/cosign" <<'EOF'
#!/usr/bin/env bash
set -eu
case "$1" in
  verify|verify-attestation) exit 0 ;;
  *) exit 64 ;;
esac
EOF
chmod 700 "${test_dir}/bin/cosign"

cat >"${test_dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -eu
[ "$1 $2 $3" = "buildx imagetools inspect" ]
printf 'Name: %s\nDigest: sha256:%064d\n' "$4" 1
EOF
chmod 700 "${test_dir}/bin/docker"

PATH="${test_dir}/bin:${PATH}" "${script_dir}/resolve-release-refs.sh" \
  "${test_dir}/values.yaml" "${test_dir}/refs" v0.1.0 "${test_dir}/digests"
[ "$(find "${test_dir}/refs" -name '*.ref' | wc -l | tr -d ' ')" -eq 7 ]
ruby -e '
  expected = {
    "workload" => "ghcr.io/telekom/k8s-breakglass/utils/workload-debug",
    "network" => "ghcr.io/telekom/k8s-breakglass/utils/network-debug",
    "storage" => "ghcr.io/telekom/k8s-breakglass/utils/storage-debug",
    "node" => "ghcr.io/telekom/k8s-breakglass/utils/node-maintenance",
    "diagnostic-artifact-collector" => "ghcr.io/telekom/k8s-breakglass/utils/diagnostic-artifact-collector",
    "dump-reader" => "ghcr.io/telekom/k8s-breakglass/utils/dump-reader",
    "cluster-validator" => "ghcr.io/telekom/k8s-breakglass/utils/cluster-validator"
  }
  actual = {}
  Dir[File.join(ARGV.fetch(0), "*.ref")].each do |path|
    fields = File.read(path).strip.split("|", -1)
    actual[fields.fetch(0)] = fields.fetch(1)
  end
  abort("unexpected release reference mapping: #{actual.inspect}") unless actual == expected
' "${test_dir}/refs"
while IFS= read -r ref; do
  IFS='|' read -r name repository digest signature sbom provenance <"${ref}"
  [[ "${name}" =~ ^[a-z][a-z-]*$ ]]
  [[ "${repository}" =~ ^ghcr\.io/telekom/k8s-breakglass/utils/(workload-debug|network-debug|storage-debug|node-maintenance|diagnostic-artifact-collector|dump-reader|cluster-validator)$ ]]
  [ "${digest}" = "$(printf 'sha256:%064d' 1)" ]
  [[ "${sbom}" == verified && "${provenance}" == verified && "${signature}" == verified ]]
done < <(find "${test_dir}/refs" -name '*.ref' -print | sort)

cat >"${test_dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -eu
printf 'Name: %s\nDigest: not-a-digest\n' "$4"
EOF
chmod 700 "${test_dir}/bin/docker"
if PATH="${test_dir}/bin:${PATH}" "${script_dir}/resolve-release-refs.sh" \
  "${test_dir}/values.yaml" "${test_dir}/refs" v0.1.0 "${test_dir}/digests"; then
  echo "malformed registry digest was accepted" >&2
  exit 1
fi

cat >"${test_dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -eu
printf 'Name: %s\nDigest: sha256:%064d\n' "$4" 2
EOF
chmod 700 "${test_dir}/bin/docker"
if PATH="${test_dir}/bin:${PATH}" "${script_dir}/resolve-release-refs.sh" \
  "${test_dir}/values.yaml" "${test_dir}/refs" v0.1.0 "${test_dir}/digests" >/dev/null 2>&1; then
  echo "registry digest differing from the signed build digest was accepted" >&2
  exit 1
fi

cp "${test_dir}/values.yaml" "${test_dir}/wrong-path-values.yaml"
ruby -pi -e 'gsub("ghcr.io/telekom/k8s-breakglass/utils/workload-debug", "ghcr.io/telekom/k8s-breakglass/workload-debug")' "${test_dir}/wrong-path-values.yaml"
if PATH="${test_dir}/bin:${PATH}" "${script_dir}/resolve-release-refs.sh" \
  "${test_dir}/wrong-path-values.yaml" "${test_dir}/refs" v0.1.0 "${test_dir}/digests" >/dev/null 2>&1; then
  echo "legacy sibling utility repository was accepted" >&2
  exit 1
fi

for invalid_tag in v0.1 v1.2.3-. v1.2.3-a..b v1.2.3-01; do
  if PATH="${test_dir}/bin:${PATH}" "${script_dir}/resolve-release-refs.sh" \
    "${test_dir}/values.yaml" "${test_dir}/refs" "${invalid_tag}" "${test_dir}/digests" >/dev/null 2>&1; then
    echo "invalid semver release tag was accepted: ${invalid_tag}" >&2
    exit 1
  fi
done

echo "Release reference production behavior passed"
