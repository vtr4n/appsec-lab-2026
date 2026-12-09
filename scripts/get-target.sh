#!/usr/bin/env bash
# Fetches the application's source (tools/app: the head of APP_BRANCH in
# APP_REPO) into targets/juice-shop-src, for the lab's local tools: the fix
# plan, the ground truth, ad-hoc scans (./lab static). The application scans
# itself in its own CI; the lab does not pin a commit of it any more, so this
# is whatever the branch holds now, and the commit is printed.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
source "$LAB/tools/app"

src="$LAB/targets/juice-shop-src"
url="https://github.com/$APP_REPO.git"
head=$(git ls-remote "$url" "refs/heads/$APP_BRANCH" | cut -f1)
[[ "$head" =~ ^[0-9a-f]{40}$ ]] || { echo "Cannot find branch $APP_BRANCH in $APP_REPO" >&2; exit 1; }
if [[ -d "$src/.git" ]] && [[ "$(git -C "$src" rev-parse HEAD 2>/dev/null)" == "$head" ]]; then
  echo "==> $APP_REPO $APP_BRANCH at ${head:0:12}: already present"
else
  echo "==> Fetching $APP_REPO $APP_BRANCH at ${head:0:12}"
  rm -rf "$src"; mkdir -p "$src"
  git -C "$src" init --quiet
  git -C "$src" fetch --quiet --depth 1 "$url" "$head"
  git -C "$src" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
  [[ "$(git -C "$src" rev-parse HEAD)" == "$head" ]] || { echo "Fetched the wrong commit" >&2; exit 1; }
fi
