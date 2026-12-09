#!/usr/bin/env bash
# Fetches the OWASP Juice Shop source for the static scans (SAST, secrets,
# SCA, IaC) into targets/juice-shop-src, at the pinned commit of the Renovate
# fork (JUICE_SHOP_SRC_REF). DAST runs the image built from the fork: the
# "gate" image in images/images.txt.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
source "$LAB/tools/target-src"

src="$LAB/targets/juice-shop-src"
REF="$JUICE_SHOP_SRC_REF"
[[ "$REF" =~ ^[0-9a-f]{40}$ ]] || { echo "JUICE_SHOP_SRC_REF must be a full commit hash" >&2; exit 1; }
if [[ -d "$src/.git" ]] && [[ "$(git -C "$src" rev-parse HEAD 2>/dev/null)" == "$REF" ]]; then
  echo "==> Juice Shop source ${REF:0:12} already present"
else
  # Fetch exactly that commit (GitHub serves any commit by hash); git checks
  # the content against the hash, so the pin is also the integrity check.
  echo "==> Fetching Juice Shop source ${REF:0:12} from $JUICE_SHOP_SRC_REPO"
  rm -rf "$src"; mkdir -p "$src"
  git -C "$src" init --quiet
  git -C "$src" fetch --quiet --depth 1 "$JUICE_SHOP_SRC_REPO" "$REF"
  git -C "$src" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
  [[ "$(git -C "$src" rev-parse HEAD)" == "$REF" ]] || { echo "Fetched the wrong commit" >&2; exit 1; }
fi

# Fixes not (yet) merged in the fork, as patches in patches/juice-shop-src/.
# The source is reset to the pinned commit first, so the result is always
# "pinned source + our patches" and nothing else.
shopt -s nullglob
src_patches=("$LAB"/patches/juice-shop-src/*.patch)
git -C "$src" checkout -q -- . && git -C "$src" clean -fdq
for p in "${src_patches[@]}"; do
  { git -C "$src" apply --whitespace=nowarn "$p" && git -C "$src" apply --check --reverse "$p"; } \
    || { echo "Patch $(basename "$p") did not apply to the source" >&2; exit 1; }
  echo "==> Applied $(basename "$p") to the source"
done

