#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# Replace main/ or pr/PR/ on gh-pages with the catalogue in DIR, drop the
# previews of pull requests that are no longer open, and rebuild the root index.
#
#   projections-pages.sh main|PR DIR
#
# gh-pages is kept as one orphan commit, so it never grows with history. The
# workflow's concurrency group runs one publication at a time. Needs GH_TOKEN
# (contents: write, pull-requests: read), GITHUB_REPOSITORY and HEAD_SHA.
set -euo pipefail

target="$1" dir="$(cd "$2" && pwd)"
[[ "${target}" == main || "${target}" =~ ^[1-9][0-9]*$ ]] || { echo "invalid target ${target}" >&2; exit 1; }
[[ -s "${dir}/index.html" ]] || { echo "no catalogue in ${dir}" >&2; exit 1; }

open="$(gh pr list -R "${GITHUB_REPOSITORY}" --state open --limit 1000 --json number,headRefOid \
  --jq '.[] | "\(.number) \(.headRefOid)"')"
if [[ "${target}" == main ]]; then
  dest=main
  current="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/heads/main" --jq .object.sha)"
else
  dest="pr/${target}"
  current="$(awk -v pr="${target}" '$1 == pr {print $2}' <<<"${open}")"
fi
if [[ "${current}" != "${HEAD_SHA}" ]]; then
  echo "Skipping ${dest}: closed or superseded"
  exit 0
fi

site="$(mktemp -d)"
trap 'rm -rf "${site}"' EXIT
git clone --quiet --depth 1 --branch gh-pages "https://github.com/${GITHUB_REPOSITORY}.git" "${site}"
cd "${site}"
old="$(git rev-parse HEAD)"

shopt -s nullglob
for preview in pr/*; do
  if ! grep -q "^${preview#pr/} " <<<"${open}"; then
    echo "Removing ${preview}"
    rm -rf "${preview}"
  fi
done
rm -rf "${dest}"
mkdir -p "${dest}"
cp -R "${dir}/." "${dest}/"

{
  echo '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
  echo '<title>Breakglass projections</title><style>html{color-scheme:light dark}body{font:1rem/1.6 system-ui;max-width:52rem;margin:3rem auto;padding:0 1rem}</style>'
  echo '<h1>Breakglass projections</h1><ul>'
  for catalogue in main/index.html pr/*/index.html; do
    [[ -f "${catalogue}" ]] || continue
    path="${catalogue%index.html}"
    echo "<li><a href=\"${path}\">${path%/}</a></li>"
  done
  echo '</ul></html>'
} >index.html
touch .nojekyll

# Leave headroom under the 1 GB limit of GitHub Pages.
kilobytes="$(du -sk -- * | awk '{sum += $1} END {print sum}')"
if ((kilobytes > ${MAX_KILOBYTES:-900000})); then
  echo "::warning::Not publishing ${dest}: GitHub Pages would hold ${kilobytes} kB. Use this run's projections-html artifact."
  exit 0
fi

git checkout --quiet --orphan publish
git add -A
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit --quiet -m "Projections: publish ${dest}"
git -c 'credential.https://github.com.helper=!gh auth git-credential' \
  push --quiet --force-with-lease="gh-pages:${old}" origin HEAD:gh-pages
echo "[Projections catalogue](https://${GITHUB_REPOSITORY%/*}.github.io/${GITHUB_REPOSITORY#*/}/${dest}/) (GitHub Pages may need a few minutes)" >>"${GITHUB_STEP_SUMMARY}"
