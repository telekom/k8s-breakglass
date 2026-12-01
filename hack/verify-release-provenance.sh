#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
#
# SPDX-License-Identifier: Apache-2.0

# Behavioral regression tests for rerun-safe Helm publication. The release
# workflow delegates to the tested script; this test intentionally does not
# inspect workflow source text.

set -Eeuo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
test_dir="$(mktemp -d)"
trap 'rm -rf "${test_dir}"' EXIT

archive_digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

mkdir -p "${test_dir}/bin" "${test_dir}/charts" \
  "${test_dir}/local/debug-session-catalogue/templates" \
  "${test_dir}/timestamp/debug-session-catalogue/templates" \
  "${test_dir}/changed/debug-session-catalogue/templates"
printf 'name: debug-session-catalogue\nversion: 0.2.0\n' \
  >"${test_dir}/local/debug-session-catalogue/Chart.yaml"
printf '{{ .Values.message }}\n' \
  >"${test_dir}/local/debug-session-catalogue/templates/config.yaml"
cp -R "${test_dir}/local/debug-session-catalogue/." "${test_dir}/timestamp/debug-session-catalogue/"
cp -R "${test_dir}/local/debug-session-catalogue/." "${test_dir}/changed/debug-session-catalogue/"
printf '{{ .Values.changed }}\n' \
  >"${test_dir}/changed/debug-session-catalogue/templates/config.yaml"
touch -t 202001010000 \
  "${test_dir}/local/debug-session-catalogue/Chart.yaml" \
  "${test_dir}/local/debug-session-catalogue/templates/config.yaml"
touch -t 202401010000 \
  "${test_dir}/timestamp/debug-session-catalogue/Chart.yaml" \
  "${test_dir}/timestamp/debug-session-catalogue/templates/config.yaml"
tar -czf "${test_dir}/charts/debug-session-catalogue-0.2.0.tgz" \
  -C "${test_dir}/local" debug-session-catalogue
tar -czf "${test_dir}/timestamp.tgz" \
  -C "${test_dir}/timestamp" debug-session-catalogue
tar -czf "${test_dir}/changed.tgz" \
  -C "${test_dir}/changed" debug-session-catalogue
[ "$(archive_digest "${test_dir}/charts/debug-session-catalogue-0.2.0.tgz")" != \
  "$(archive_digest "${test_dir}/timestamp.tgz")" ] || {
  echo "timestamp fixture did not change the package bytes" >&2
  exit 1
}
[ "$(ruby "${script_dir}/canonical-helm-chart-digest.rb" "${test_dir}/charts/debug-session-catalogue-0.2.0.tgz")" = \
  "$(ruby "${script_dir}/canonical-helm-chart-digest.rb" "${test_dir}/timestamp.tgz")" ] || {
  echo "timestamp fixture changed canonical chart content" >&2
  exit 1
}
[ "$(ruby "${script_dir}/canonical-helm-chart-digest.rb" "${test_dir}/charts/debug-session-catalogue-0.2.0.tgz")" != \
  "$(ruby "${script_dir}/canonical-helm-chart-digest.rb" "${test_dir}/changed.tgz")" ] || {
  echo "changed-content fixture did not change canonical chart content" >&2
  exit 1
}

cat >"${test_dir}/bin/helm" <<'EOF'
#!/usr/bin/env bash
set -eu
if [ "$1 $2" = "show chart" ]; then
  printf '%s\n' "$*" >>"${FAKE_HELM_CALL_LOG:?}"
  ref="$3"
  if [[ "${ref}" == *.tgz ]]; then
    printf 'name: debug-session-catalogue\nversion: 0.2.0\n'
    [ "${FAKE_LOCAL_METADATA:-complete}" = complete ] && printf 'appVersion: "%s"\n' "${FAKE_LOCAL_APP_VERSION:-v1.2.3}"
    exit 0
  fi
  case "${FAKE_REMOTE_MODE:-missing}" in
    matching|timestamp-different|different|pull-failure) printf 'name: debug-session-catalogue\nversion: 0.2.0\nappVersion: "%s"\n' "${FAKE_LOCAL_APP_VERSION:-v1.2.3}" ;;
    mismatch) printf 'name: debug-session-catalogue\nversion: 0.2.0\nappVersion: "v9.9.9"\n' ;;
    incomplete) printf 'name: debug-session-catalogue\nversion: 0.2.0\n' ;;
    missing) echo 'Error: manifest unknown' >&2; exit 1 ;;
    network) echo 'Error: lookup ghcr.io: no such host' >&2; exit 7 ;;
  esac
  exit 0
fi
if [ "$1" = push ]; then
  printf '%s\n' "$*" >>"${FAKE_HELM_CALL_LOG:?}"
  printf '%s\n' "$*" >>"${FAKE_HELM_LOG:?}"
  printf 'Digest: %s\n' "${FAKE_MANIFEST_DIGEST:?}"
  exit 0
fi
exit 64
EOF
chmod +x "${test_dir}/bin/helm"

cat >"${test_dir}/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -eu
[[ "$1 $2 $3" = "buildx imagetools inspect" ]] || exit 64
printf 'Digest: %s\n' "${FAKE_MANIFEST_DIGEST:?}"
EOF
chmod +x "${test_dir}/bin/docker"

cat >"${test_dir}/bin/oras" <<'EOF'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"${FAKE_ORAS_LOG:?}"
case "$1 $2" in
  "manifest fetch")
    [[ "$5" = *"@${FAKE_MANIFEST_DIGEST:?}" ]] || exit 1
    cp "${FAKE_MANIFEST:?}" "$4"
    ;;
  "blob fetch")
    [ "${FAKE_REMOTE_MODE:-missing}" != pull-failure ] || exit 1
    [[ "$5" = *"@${FAKE_LAYER_DIGEST:?}" ]] || exit 1
    cp "${FAKE_REMOTE_PACKAGE:?}" "$4"
    ;;
  *) exit 64 ;;
esac
EOF
chmod +x "${test_dir}/bin/oras"

run_publish() {
  local remote_package="${test_dir}/charts/debug-session-catalogue-0.2.0.tgz" layer_digest manifest_digest
  case "${FAKE_REMOTE_MODE:-missing}" in
    timestamp-different) remote_package="${test_dir}/timestamp.tgz" ;;
    different) remote_package="${test_dir}/changed.tgz" ;;
  esac
  layer_digest="sha256:$(archive_digest "${remote_package}")"
  jq -cn --arg digest "${layer_digest}" \
    '{schemaVersion:2,layers:[{mediaType:"application/vnd.cncf.helm.chart.content.v1.tar+gzip",digest:$digest}]}' \
    >"${test_dir}/manifest.json"
  manifest_digest="sha256:$(archive_digest "${test_dir}/manifest.json")"
  PATH="${test_dir}/bin:${PATH}" FAKE_HELM_LOG="${test_dir}/helm.log" FAKE_HELM_CALL_LOG="${test_dir}/helm-calls.log" \
    FAKE_ORAS_LOG="${test_dir}/oras.log" FAKE_MANIFEST="${test_dir}/manifest.json" \
    FAKE_MANIFEST_DIGEST="${manifest_digest}" FAKE_LAYER_DIGEST="${layer_digest}" \
    FAKE_REMOTE_PACKAGE="${remote_package}" \
    "${script_dir}/publish-helm-charts.sh" "${test_dir}/charts" \
    oci://ghcr.io/example/charts v1.2.3 "${test_dir}/subjects.jsonl"
}

: >"${test_dir}/helm.log"
: >"${test_dir}/helm-calls.log"
FAKE_REMOTE_MODE=missing run_publish >/dev/null
[ "$(wc -l <"${test_dir}/helm.log" | tr -d ' ')" -eq 1 ] || {
  echo "missing chart was not pushed exactly once" >&2
  exit 1
}
jq -e --arg digest "sha256:$(archive_digest "${test_dir}/manifest.json")" \
  '.name == "debug-session-catalogue" and .version == "0.2.0" and .digest == $digest' \
  "${test_dir}/subjects.jsonl" >/dev/null

: >"${test_dir}/helm.log"
: >"${test_dir}/helm-calls.log"
: >"${test_dir}/oras.log"
FAKE_REMOTE_MODE=matching run_publish >/dev/null
[ ! -s "${test_dir}/helm.log" ] || {
  echo "matching published chart was pushed again" >&2
  exit 1
}
grep -q '^blob fetch ' "${test_dir}/oras.log" || {
  echo "matching chart layer was not fetched for content comparison" >&2
  exit 1
}
jq -e --arg digest "sha256:$(archive_digest "${test_dir}/manifest.json")" \
  '.name == "debug-session-catalogue" and .version == "0.2.0" and .digest == $digest' \
  "${test_dir}/subjects.jsonl" >/dev/null

: >"${test_dir}/helm.log"
: >"${test_dir}/helm-calls.log"
if FAKE_REMOTE_MODE=timestamp-different run_publish >/dev/null 2>&1; then
  echo "timestamp-different remote package was accepted for an existing subject" >&2
  exit 1
fi
[ ! -s "${test_dir}/helm.log" ] || {
  echo "timestamp-different remote package attempted a push" >&2
  exit 1
}

for mode in mismatch incomplete network different pull-failure; do
  : >"${test_dir}/helm.log"
  if FAKE_REMOTE_MODE="${mode}" run_publish >/dev/null 2>&1; then
    echo "remote ${mode} condition did not fail closed" >&2
    exit 1
  fi
  [ ! -s "${test_dir}/helm.log" ] || {
    echo "remote ${mode} condition attempted a push" >&2
    exit 1
  }
done

bash "${script_dir}/test-slsa-provenance.sh"
bash "${script_dir}/test-select-helm-chart-version.sh"
bash "${script_dir}/test-release-concurrency.sh"

mkdir "${test_dir}/repository"
git -C "${test_dir}/repository" init -q
git -C "${test_dir}/repository" -c commit.gpgsign=false -c user.name=Fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m release
release_commit="$(git -C "${test_dir}/repository" rev-parse HEAD)"
git -C "${test_dir}/repository" -c commit.gpgsign=false -c user.name=Fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m main
git -C "${test_dir}/repository" update-ref refs/remotes/origin/main HEAD
git -C "${test_dir}/repository" checkout -q --detach "${release_commit}"
ruby -ryaml -e '
  workflow = YAML.safe_load(File.read(ARGV[0]))
  puts workflow.fetch("jobs").fetch("validate-tag").fetch("steps")
    .find { |step| step["name"] == "Require tag on main branch" }.fetch("run")
' "${script_dir}/../.github/workflows/release.yml" >"${test_dir}/branch-check.sh"
(cd "${test_dir}/repository" && GITHUB_REF_NAME=v1.2.3 bash -e "${test_dir}/branch-check.sh")

git -C "${test_dir}/repository" checkout -q --detach "${release_commit}"
git -C "${test_dir}/repository" -c commit.gpgsign=false -c user.name=Fixture -c user.email=fixture@example.invalid \
  commit -q --allow-empty -m main-lookalike
lookalike_commit="$(git -C "${test_dir}/repository" rev-parse HEAD)"
git -C "${test_dir}/repository" update-ref refs/remotes/origin/main-lookalike "${lookalike_commit}"
git -C "${test_dir}/repository" checkout -q --detach "${lookalike_commit}"
git -C "${test_dir}/repository" merge-base --is-ancestor HEAD refs/remotes/origin/main-lookalike || {
  echo "lookalike fixture is not reachable from origin/main-lookalike" >&2
  exit 1
}
if git -C "${test_dir}/repository" merge-base --is-ancestor HEAD refs/remotes/origin/main; then
  echo "lookalike fixture is also reachable from exact origin/main" >&2
  exit 1
fi
if (cd "${test_dir}/repository" && GITHUB_REF_NAME=v1.2.3 bash -e "${test_dir}/branch-check.sh"); then
  echo "tag reachable only from origin/main-lookalike was accepted" >&2
  exit 1
fi

if FAKE_REMOTE_MODE=missing FAKE_LOCAL_APP_VERSION=v2.0.0 run_publish >/dev/null 2>&1; then
  echo "release/appVersion mismatch did not fail closed" >&2
  exit 1
fi
if FAKE_REMOTE_MODE=missing FAKE_LOCAL_METADATA=incomplete run_publish >/dev/null 2>&1; then
  echo "incomplete packaged chart metadata did not fail closed" >&2
  exit 1
fi

echo "Release publication behavior passed"
