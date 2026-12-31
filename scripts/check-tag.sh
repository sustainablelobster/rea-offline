#!/usr/bin/env bash
# Run after a full checkout, before building and again before publishing.
set -euo pipefail
version=$(jq -er '.tools.rea.version' inventory.json)
if [[ ! $GITHUB_REF_NAME =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-[1-9][0-9]*)?$ || ${BASH_REMATCH[1]} != "$version" ]]; then
  echo "Expected v$version with an optional positive packaging revision" >&2
  exit 1
fi
[[ $(git rev-parse "refs/tags/$GITHUB_REF_NAME^{commit}") == "$GITHUB_SHA" ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main || {
  echo "The release commit must be reachable from main" >&2
  exit 1
}
