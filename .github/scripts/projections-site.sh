#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# Build a static catalogue of every extracted projection: an index, one
# interactive viewer each, and the saved JSON. With COMPARISONS (the document
# of `projections compare --all --output`), also a viewer of each diff.
#
#   projections-site.sh ARTIFACT_DIR OUT_DIR [COMPARISONS]
#
# PROJECTIONS_CLI is the CLI that made the documents.
set -euo pipefail

artifact="$1" out="$2" comparisons="${3:-}"
manifest="${artifact}/projections.artifact.json"
if [[ -n "${comparisons}" ]]; then
  jq -e '.format == "projections.batch"' "${comparisons}" >/dev/null
fi

mkdir -p "${out}/comparisons"
cp -R "${artifact}/." "${out}/"
rows=""
while IFS=$'\t' read -r id path rules; do
  "${PROJECTIONS_CLI}" show --from "${out}/${path}" --html "${out}/${id}.html" >/dev/null
  change=""
  if [[ -n "${comparisons}" ]]; then
    status="$(jq -r --arg id "${id}" '.results[] | select(.id == $id) | .status' "${comparisons}")"
    case "${status}" in
      changed)
        diff="comparisons/${id}.json"
        jq -c --arg id "${id}" '.results[] | select(.id == $id) | .comparison' "${comparisons}" >"${out}/${diff}"
        "${PROJECTIONS_CLI}" show --from "${out}/${diff}" --html "${out}/${id}.compare.html" >/dev/null
        change="<a href=\"${id}.compare.html\">Diff</a> (<a href=\"${diff}\">JSON</a>)"
        ;;
      unchanged) change="Unchanged" ;;
      head-only) change="New" ;;
      error) change="Diff unavailable" ;;
      *) echo "unexpected comparison status of ${id}: '${status}'" >&2; exit 1 ;;
    esac
  fi
  rows+="<tr><td><a href=\"${id}.html\">${id}</a></td><td>${change}</td><td><a href=\"${path}\">JSON</a>${rules:+, <a href=\"${rules}\">rules</a>}</td></tr>"$'\n'
done < <(jq -r '.projections[] | select(.status == "extracted") | [.id, .path, .verification.path // empty] | @tsv' "${manifest}")
[[ -n "${rows}" ]] || { echo "nothing was extracted" >&2; exit 1; }

revision="$(jq -r .subject.revision "${manifest}")"
cat >"${out}/index.html" <<HTML
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Breakglass projections</title>
<style>html{color-scheme:light dark}body{font:1rem/1.6 system-ui;max-width:52rem;margin:3rem auto;padding:0 1rem}table{width:100%}td{padding:.5rem;border-bottom:1px solid #8886}</style>
<h1>Projections at <code>${revision:0:12}</code></h1>
<p><a href="projections.artifact.json">Artifact manifest</a>${comparisons:+. Diffs compare the merge with its first parent, using the base definitions.}</p>
<table>
${rows}</table></html>
HTML
