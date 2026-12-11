#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# Per-PR projections previews on GitHub Pages (served from gh-pages).
#
#   projections-pages.sh publish PR DIR   replace pr/PR/ on gh-pages with DIR/*.html
#   projections-pages.sh remove PR        drop pr/PR/ from gh-pages and pull/PR/
#                                         from projections-snapshots
#
# gh-pages is kept as one orphan commit, so it never grows with history; every
# path outside pr/PR/ is kept, and the root index.html lists the open previews.
# projections-snapshots keeps its history, so the images that PR comments pin
# to older commits keep resolving. Lost races (another PR pushing first) are
# retried. Needs GH_TOKEN (contents: write) and GITHUB_REPOSITORY.
set -euo pipefail

action="$1"
pr="$2"
dir="${3:-}"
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
  rm -rf "${site}/pr/${pr}"
  if [[ "${action}" == publish ]]; then
    mkdir -p "${site}/pr/${pr}"
    # No pages when the PR changes no projection: the index then lists none.
    find "${dir}" -maxdepth 1 -name '*.html' -exec cp {} "${site}/pr/${pr}/" \;
    (cd "${site}/pr/${pr}" && find . -maxdepth 1 -name '*.html' ! -name index.html | sed 's|^\./||' | sort) |
      page "${site}/pr/${pr}/index.html" "Projections previews of #${pr}"
  fi
  (cd "${site}" && if [[ -d pr ]]; then find pr -mindepth 1 -maxdepth 1 -type d; fi | sort -t/ -k2 -n | sed 's|$|/|') |
    page "${site}/index.html" "Projections previews"
  touch "${site}/.nojekyll"
  push gh-pages "Projections previews: ${action} #${pr}"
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

case "${action}" in
publish) retry pages ;;
remove)
  retry pages
  retry snapshots
  ;;
*) echo "usage: $0 publish PR DIR | remove PR" >&2; exit 1 ;;
esac
