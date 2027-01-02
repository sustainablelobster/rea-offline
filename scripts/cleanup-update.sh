#!/usr/bin/env bash
# Arguments are the PR number and the head commit recorded at closure.
set -euo pipefail
number=${1:?}
head=${2:?}
[[ $number =~ ^[0-9]+$ && $head =~ ^[0-9a-f]{40}$ ]]
api="repos/${GITHUB_REPOSITORY:?}"

# A rerun may be handling a PR that was reopened or changed since the event.
branch=$(gh api "$api/pulls/$number" | jq -r --arg repo "$GITHUB_REPOSITORY" --arg sha "$head" '
  select(.state == "closed" and .base.ref == "main" and .user.login == "github-actions[bot]"
    and .head.repo.full_name == $repo and .head.sha == $sha) | .head.ref')
[[ $branch =~ ^automation/rea-[0-9]+\.[0-9]+\.[0-9]+-([0-9a-f]{12}-[0-9a-f]{12})$ ]] || exit 0
expected=${BASH_REMATCH[1]}
ref="refs/heads/$branch"
remote=$(git ls-remote --heads origin "$ref")
[[ $remote == "$head"$'\t'"$ref" ]] || exit 0

# Preserve edits made before closure by checking the original parent and tree.
actual=$(gh api "$api/git/commits/$head" | jq -r '
  select(.parents | length == 1) | "\(.parents[0].sha[:12])-\(.tree.sha[:12])"')
if [[ $actual != "$expected" ]]; then
  echo "Keeping $branch because the proposal changed."
  exit 0
fi

active=$(gh api --paginate "$api/pulls?state=open&per_page=100" | jq -r '.[] | .head.ref, .base.ref')
if grep -Fxq "$branch" <<< "$active"; then
  echo "Keeping $branch because an open PR uses it."
  exit 0
fi

if ! git push --force-with-lease="$ref:$head" origin ":$ref"; then
  # A maintainer may already have removed the branch during the checks.
  remote=$(git ls-remote --heads origin "$ref")
  [[ -z $remote ]]
fi
