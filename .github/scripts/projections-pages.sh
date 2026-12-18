#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# Removes per-PR projections previews from legacy gh-pages and comparison
# images from projections-snapshots.
#
#   projections-pages.sh remove PR        drop pr/PR/ from gh-pages (if present)
#                                         and pull/PR/ from projections-snapshots
#
# gh-pages is kept as one orphan commit, so it never grows with history; every
# path outside pr/PR/ is kept, and the root index.html lists any remaining open
# previews. projections-snapshots keeps its history, so images that PR comments
# pin to older commits keep resolving. Lost races (another PR pushing first) are
# retried. Needs GH_TOKEN (contents: write) and GITHUB_REPOSITORY.
set -euo pipefail

if (($# != 2)) || [[ "$1" != remove ]]; then
  echo "usage: $0 remove PR" >&2
  exit 1
fi
pr="$2"
[[ "${pr}" =~ ^[1-9][0-9]*$ ]] || { echo "invalid PR number: ${pr}" >&2; exit 1; }
remote="https://x-access-token:${GH_TOKEN}@github.com/${GITHUB_REPOSITORY}.git"
git_() { git -C "${site}" -c user.name='github-actions[bot]' \
  -c user.email='41898282+github-actions[bot]@users.noreply.github.com' "$@"; }

# FILE TITLE: an HTML list of the links read from stdin.
page() {
  {
    printf '<!doctype html>\n<meta charset="utf-8">\n<title>%s</title>\n<h1>%s</h1>\n<ul>\n' "$2" "$2"
    while read -r link; do printf '<li><a href="%s">%s</a></li>\n' "${link}" "${link}"; done
    printf '</ul>\n'
  } >"$1"
}

site=""
trap 'if [[ -n "${site}" ]]; then rm -rf "${site}"; fi' EXIT

# BRANCH MODE: check out BRANCH's tip into a fresh ${site} (removing the last
# one), as a new orphan index (MODE orphan) or on top of the tip (MODE
# history). Sets ${old}, empty when the branch doesn't exist.
checkout() {
  if [[ -n "${site}" ]]; then rm -rf "${site}"; fi
  site="$(mktemp -d)"
  git init --quiet -b "$1" "${site}"
  git -C "${site}" remote add origin "${remote}"
  old=""
  if git -C "${site}" ls-remote --exit-code --heads origin "$1" >/dev/null; then
    git -C "${site}" fetch --quiet --depth 1 origin "$1"
    old="$(git -C "${site}" rev-parse FETCH_HEAD)"
    if [[ "$2" == orphan ]]; then
      git -C "${site}" read-tree --reset -u "${old}"
    else
      git -C "${site}" reset --quiet --hard "${old}"
    fi
  else
    # Only exit status 2 means the branch is absent.
    local status=$?
    if ((status != 2)); then return "${status}"; fi
  fi
}

# BRANCH MESSAGE: commit and push what changed. A push that loses a race sets
# ${lost}; any other failure exits.
push() {
  git_ add -A
  if [[ -n "${old}" ]] && git_ diff --cached --quiet "${old}"; then
    echo "$1: unchanged"
    return
  fi
  git_ commit --quiet -m "$2"
  if ! git_ push --quiet --force-with-lease="$1:${old}" origin "HEAD:$1"; then
    lost=1
  fi
}

pages() {
  checkout gh-pages orphan
  if [[ -z "${old}" || ! -e "${site}/pr/${pr}" ]]; then
    echo "gh-pages: nothing to remove"
    return
  fi
  rm -rf "${site}/pr/${pr}"
  (cd "${site}" && if [[ -d pr ]]; then find pr -mindepth 1 -maxdepth 1 -type d; fi | sort -t/ -k2 -n | sed 's|$|/|') |
    page "${site}/index.html" "Projections previews"
  touch "${site}/.nojekyll"
  push gh-pages "Projections previews: remove #${pr}"
}

snapshots() {
  checkout projections-snapshots history
  if [[ -z "${old}" || ! -e "${site}/pull/${pr}" ]]; then
    echo "projections-snapshots: nothing to remove"
    return
  fi
  git_ rm -r --quiet "pull/${pr}"
  push projections-snapshots "Remove projections snapshots of #${pr}"
}

# Runs STEP until its push wins (3 attempts). STEP runs as a plain command, so
# set -e applies inside it.
retry() {
  local attempt
  for attempt in 1 2 3; do
    lost=0
    "$1"
    if ((lost == 0)); then return; fi
    echo "$1: lost a race (attempt ${attempt})"
  done
  exit 1
}

retry pages
retry snapshots
