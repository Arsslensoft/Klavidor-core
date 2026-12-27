#!/usr/bin/env bash
# A release is published only when its tag is on the commit this run built and checked, and that
# commit is on main: a tag of the same name could be on any commit. The Release workflow runs it on
# a checkout of the whole history (fetch-depth: 0):
#
#   GITHUB_SHA=<the run's commit> check-release-tag.sh <tag>
set -euo pipefail

tag="${1:?usage: check-release-tag.sh <tag>}"
built="${GITHUB_SHA:?GITHUB_SHA is not set}"
fail() { echo "::error title=Release::$1"; exit 1; }

commit="$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}")" || fail "There is no tag ${tag}"
[ "${commit}" = "${built}" ] || fail "${tag} is on ${commit}, not on ${built}, the commit this run built"
git merge-base --is-ancestor "${commit}" refs/remotes/origin/main || fail "${tag} is not on main"
echo "${tag} is on the commit this run built, on main."
