#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
# SPDX-License-Identifier: Apache-2.0

# projections-pages.sh against a local gh-pages remote and a stub gh.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/projections-pages.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

export HOME="${tmp}" GITHUB_REPOSITORY=example/project GITHUB_STEP_SUMMARY="${tmp}/summary" OPEN="${tmp}/open"
mkdir -p "${tmp}/bin" "${tmp}/site"
# `gh pr list` prints the open pull requests, `gh api` main's commit.
# shellcheck disable=SC2016 # expanded by the stub
printf '#!/bin/sh\nif [ "$1" = pr ]; then cat "$OPEN"; else echo main-sha; fi\n' >"${tmp}/bin/gh"
chmod +x "${tmp}/bin/gh"
export PATH="${tmp}/bin:${PATH}"
git config --global "url.file://${tmp}/origin.git.insteadOf" https://github.com/example/project.git
git config --global user.name test
git config --global user.email test@example.com

git init --quiet --bare "${tmp}/origin.git"
git init --quiet -b gh-pages "${tmp}/seed"
git -C "${tmp}/seed" commit --quiet --allow-empty -m seed
git -C "${tmp}/seed" push --quiet "${tmp}/origin.git" gh-pages

publish() { # TARGET HEAD_SHA CONTENT
  echo "$3" >"${tmp}/site/index.html"
  HEAD_SHA="$2" "${script}" "$1" "${tmp}/site"
}
show() { git -C "${tmp}/origin.git" show "gh-pages:$1"; }
files() { git -C "${tmp}/origin.git" ls-tree -r --name-only gh-pages | tr '\n' ' '; }

printf '7 sha7\n23 sha23\n' >"${OPEN}"
publish main main-sha main
publish 7 sha7 seven
publish 23 sha23 old
publish 23 sha23 new
[[ "$(files)" == ".nojekyll index.html main/index.html pr/23/index.html pr/7/index.html " ]] || fail "published: $(files)"
[[ "$(show pr/23/index.html)" == new ]] || fail "a new run replaces its preview"
[[ "$(show index.html)" == *'href="pr/7/"'* ]] || fail "the index lists previews"
[[ "$(git -C "${tmp}/origin.git" rev-list --count gh-pages)" == 1 ]] || fail "gh-pages keeps one commit"

publish 7 stale stale
[[ "$(show pr/7/index.html)" == seven ]] || fail "a superseded head is not published"
[[ "$(MAX_KILOBYTES=0 publish 7 sha7 large)" == *::warning::* ]] || fail "the size limit warns"
[[ "$(show pr/7/index.html)" == seven ]] || fail "the size limit keeps the site"

echo '23 sha23' >"${OPEN}"
publish 7 sha7 closed
publish main main-sha main2
[[ "$(files)" == ".nojekyll index.html main/index.html pr/23/index.html " ]] || fail "closed previews go: $(files)"
if publish ../x sha7 bad 2>/dev/null; then fail "an invalid target is refused"; fi
echo "projections-pages.sh: ok"
