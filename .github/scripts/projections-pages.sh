#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# Publish one complete extraction without disturbing the other previews.
#
#   projections-pages.sh publish main|PR DIR   replace main/ or pr/PR/ on gh-pages
#   projections-pages.sh remove PR        drop pr/PR/ from gh-pages (if present)
#                                         and pull/PR/ from projections-snapshots
#
# gh-pages is kept as one orphan commit, so it never grows with history; every
# other catalogue is kept, and the root index.html lists main and any open
# previews. projections-snapshots keeps its history, so images that PR comments
# pin to older commits keep resolving. Lost races (another PR pushing first) are
# retried. Needs GH_TOKEN (contents: write) and GITHUB_REPOSITORY.
set -euo pipefail

action="${1:-}"
pr="${2:-}"
dir="${3:-}"
case "${action}:$#" in
  publish:3) [[ -s "${dir}/index.html" && -s "${dir}/projections.artifact.json" ]] || exit 1 ;;
  remove:2) ;;
  *) echo "usage: $0 publish main|PR DIR | remove PR" >&2; exit 1 ;;
esac
if [[ "${action}" == publish && "${pr}" == main ]]; then
  target=main
elif [[ "${pr}" =~ ^[1-9][0-9]*$ ]]; then
  target="pr/${pr}"
else
  echo "invalid Pages target" >&2
  exit 1
fi
remote="https://github.com/${GITHUB_REPOSITORY}.git"
git_() { git -C "${site}" -c user.name='github-actions[bot]' \
  -c 'credential.https://github.com.helper=!gh auth git-credential' \
  -c user.email='41898282+github-actions[bot]@users.noreply.github.com' "$@"; }

index() {
  {
    printf '%s\n' '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">' \
      '<title>Breakglass projections</title><style>html{color-scheme:light dark}body{font:1rem/1.6 system-ui;max-width:52rem;margin:3rem auto;padding:0 1rem}</style>' \
      '<h1>Breakglass projections</h1>'
    if [[ -f "${site}/main/index.html" ]]; then
      printf '%s\n' '<p><a href="main/">Browse main</a></p>'
    fi
    printf '%s\n' '<h2>Pull request previews</h2><ul>'
    for preview in "${site}"/pr/*/index.html; do
      [[ -f "${preview}" ]] || continue
      number="$(basename "$(dirname "${preview}")")"
      if [[ "${number}" =~ ^[1-9][0-9]*$ ]]; then
        printf '<li><a href="pr/%s/">PR #%s</a></li>\n' "${number}" "${number}"
      fi
    done
    printf '%s\n' '</ul></html>'
  } >"${site}/index.html"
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
  if git_ ls-remote --exit-code --heads origin "$1" >/dev/null; then
    git_ fetch --quiet --depth 1 origin "$1"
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
  local dest="${site}/${target}"
  if [[ "${action}" == remove && ! -e "${dest}" ]]; then
    echo "gh-pages: nothing to remove"
    return
  fi
  [[ ! -L "${site}/pr" && ! -L "${dest}" && ! -L "${site}/index.html" && ! -L "${site}/.nojekyll" ]] || exit 1
  if [[ "${action}" == publish ]]; then
    local manifest=projections.artifact.json
    jq -e --arg target "${pr}" '
      .format == "projections.artifact" and (.run.id | type == "number") and
      (if $target == "main" then .subject.kind == "push" and .subject.ref == "refs/heads/main"
       else .subject.kind == "pull-request" and (.subject.number | tostring) == $target end)
    ' "${dir}/${manifest}" >/dev/null
    # A re-run of an old merge can still match today's PR head.
    if [[ -f "${dest}/${manifest}" ]] && jq -se '
      .[0].run.id > .[1].run.id or
      (.[0].run.id == .[1].run.id and .[0].run.attempt > .[1].run.attempt)
    ' "${dest}/${manifest}" "${dir}/${manifest}" >/dev/null; then
      echo "gh-pages: keeping newer catalogue"
      return
    fi
  fi
  # On the orphan branch the fetched tree is staged, not committed.
  git_ rm -rfq --ignore-unmatch -- "${target}"
  if [[ "${action}" == publish ]]; then
    mkdir -p "${dest}"
    cp -R "${dir}/." "${dest}/"
  fi
  index
  touch "${site}/.nojekyll"
  if [[ "${action}" == publish ]]; then
    # Leave headroom under the 1 GB Pages limit. Never evict another open PR.
    local bytes message
    bytes="$(du -sb --exclude=.git "${site}" | cut -f1)"
    if ((bytes > 950000000)); then
      message="Skipping Pages update: the combined site is ${bytes} bytes (limit 950 MB). Use the projections-html artifact from this run."
      echo "::warning::${message}"
      echo "${message}" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
      return
    fi
  fi
  push gh-pages "Projections: ${action} ${target}"
  if [[ "${action}" == publish && "${lost}" == 0 && -n "${GITHUB_OUTPUT:-}" ]]; then
    echo "path=${target}" >> "${GITHUB_OUTPUT}"
  fi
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
if [[ "${action}" == remove ]]; then retry snapshots; fi
