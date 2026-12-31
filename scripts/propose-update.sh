#!/usr/bin/env bash
# Called from a fresh main checkout after the resolvers run.
set -euo pipefail
git diff --cached --quiet || { echo 'Unexpected staged changes' >&2; exit 1; }
git add discovery.json inventory.json providers.json sources.json
git diff --quiet || { echo 'Unexpected resolver changes' >&2; exit 1; }
git diff --cached --quiet && exit 0

version=$(jq -er '.tools.rea.version' inventory.json)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
base=$(git rev-parse HEAD)
tree=$(git write-tree)
branch="automation/rea-$version-${base:0:12}-${tree:0:12}"
ref="refs/heads/$branch"
remote=$(git ls-remote --heads origin "$ref")
if [[ -z $remote ]]; then
  head=$(git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit-tree "$tree" -p "$base" -m "Refresh upstream inventory for REA $version")
  git push origin "$head:$ref"
else
  # Resume an interrupted proposal only if the branch still matches this update.
  git fetch --no-tags origin "$ref"
  head=$(git rev-parse FETCH_HEAD)
  if [[ $(git rev-parse "$head^{tree}") != "$tree" || $(git rev-parse "$head^") != "$base" ]]; then
    echo "Update branch has changed. Review $branch manually." >&2
    exit 1
  fi
fi

state=$(gh pr list --head "$branch" --base main --state all --limit 1 --json state --jq '.[0].state // empty')
case "$state" in
  CLOSED|MERGED) exit 0 ;;
  OPEN) ;;
  '')
    changes=$(jq -rs '
      def licenses:
        with_entries(select(.value.license != null) | .value = .value.license);
      ((.[0].tools | licenses) + (.[1] | licenses)) as $old |
      ((.[2].tools | licenses) + (.[3] | licenses)) as $new |
      (($old + $new) | keys[]) as $name |
      select($old[$name] != $new[$name]) |
      "- \($name) — \($old[$name] // "absent") → \($new[$name] // "absent")"
    ' <(git show HEAD:inventory.json) <(git show HEAD:sources.json) inventory.json sources.json)
    gh pr create --draft --base main --head "$branch" \
        --title "Review REA $version and provider updates" \
        --body "Review dependency discovery, licensing and offline checks. providers.json tracks available releases independently of the tested pins in sources.json.

### Declared license changes
${changes:-No changes to declared licenses.}" ;;
  *) echo "Unexpected pull request state $state" >&2; exit 1 ;;
esac

# A GITHUB_TOKEN-created pull request cannot be relied on to start CI.
run=$(gh run list --workflow candidate.yml --branch "$branch" --commit "$head" \
  --event workflow_dispatch --limit 1 --json databaseId --jq '.[0].databaseId // empty')
if [[ -z $run ]]; then
  gh workflow run candidate.yml --ref "$branch"
fi
