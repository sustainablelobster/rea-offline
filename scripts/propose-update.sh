#!/usr/bin/env bash
# Called from a fresh main checkout after the resolvers run.
set -euo pipefail
git diff --cached --quiet || { echo 'Unexpected staged changes' >&2; exit 1; }
git add discovery.json inventory.json providers.json sources.json packaging/components.json packaging/ubuntu-snapshot
git diff --quiet || { echo 'Unexpected resolver changes' >&2; exit 1; }
held=tmp/held-updates.md
if [[ -s $held ]]; then
  [[ -z ${GITHUB_STEP_SUMMARY:-} ]] || cat "$held" >> "$GITHUB_STEP_SUMMARY"
  # A previously observed version may need attention even when the tree is unchanged.
  if git diff --cached --quiet; then
    title='REA provider updates need review'
    existing=$(gh issue list --state open --search "in:title \"$title\"" --json title,number \
      --jq 'map(select(.title == "REA provider updates need review"))[0].number // empty')
    if [[ -z $existing ]]; then
      gh issue create --title "$title" --body-file "$held"
    fi
  fi
fi
git diff --cached --quiet && exit 0

version=$(jq -er '.tools.rea.version' inventory.json)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
base=$(git rev-parse HEAD)
tree=$(git write-tree)
branch="automation/rea-$version-${base:0:12}-${tree:0:12}"
ref="refs/heads/$branch"
remote=$(git ls-remote --heads origin "$ref")
if [[ -n $remote ]]; then
  # Resume an interrupted proposal only if the branch still matches this update.
  git fetch --no-tags origin "$ref"
  head=$(git rev-parse FETCH_HEAD)
  if [[ $(git rev-parse "$head^{tree}") != "$tree" || $(git rev-parse "$head^") != "$base" ]]; then
    echo "Update branch has changed. Review $branch manually." >&2
    exit 1
  fi
fi

# A closed proposal stays closed even after its branch is deleted.
state=$(gh pr list --head "$branch" --base main --state all --limit 1 --json state --jq '.[0].state // empty')
case "$state" in
  CLOSED|MERGED) exit 0 ;;
  OPEN|'') ;;
  *) echo "Unexpected pull request state $state" >&2; exit 1 ;;
esac

if [[ -z $remote ]]; then
  head=$(git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit-tree "$tree" -p "$base" -m "Refresh upstream inventory for REA $version")
  git push origin "$head:$ref"
fi
if [[ -z $state ]]; then
  body=$(python3 "$(dirname "$0")/update_summary.py")
  if [[ -s $held ]]; then
    body+=$'\n\n### Held updates\n'"$(cat "$held")"
  fi
  gh pr create --draft --base main --head "$branch" \
      --title "Review REA $version and provider updates" --body "$body"
fi

# A GITHUB_TOKEN-created pull request cannot be relied on to start CI.
run=$(gh run list --workflow candidate.yml --branch "$branch" --commit "$head" \
  --event workflow_dispatch --limit 1 --json databaseId --jq '.[0].databaseId // empty')
if [[ -z $run ]]; then
  gh workflow run candidate.yml --ref "$branch"
fi
