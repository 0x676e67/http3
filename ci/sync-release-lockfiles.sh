#!/usr/bin/env bash
set -euo pipefail

git fetch --no-tags origin "refs/heads/$RELEASE_BRANCH"
git switch --detach FETCH_HEAD

for workspace in "$@"; do
    cargo update --workspace --manifest-path "$workspace/Cargo.toml"
    git add -- "$workspace/Cargo.lock"
done

if git diff --cached --quiet; then
    exit 0
fi

# A bot author lets release-plz refresh this PR on later pushes to main.
git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit -m 'chore: sync standalone lockfiles for release'
git push origin "HEAD:refs/heads/$RELEASE_BRANCH"
