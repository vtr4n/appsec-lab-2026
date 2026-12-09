#!/usr/bin/env bash
# Fetches the OWASP Juice Shop target:
#  - targets/juice-shop-src : git source at the pinned commit of the Renovate
#                             fork, JUICE_SHOP_SRC_REF (for SAST, secrets, SCA, IaC)
#  - targets/juice-shop-run : prebuilt Node 24 upstream release (for DAST)
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
source "$LAB/tools/versions"
source "$LAB/tools/target-src"
V="$JUICE_SHOP_VERSION"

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

# Our fixes to Juice Shop, as patches: patches/juice-shop-src/*.patch for the
# source (static scans), patches/juice-shop-run/*.patch for the prebuilt
# release (DAST). The source is reset to the pinned commit first, so the
# result is always "pinned source + our patches" and nothing else. Fixes that
# are merged in the fork no longer need a source patch.
shopt -s nullglob
src_patches=("$LAB"/patches/juice-shop-src/*.patch)
run_patches=("$LAB"/patches/juice-shop-run/*.patch)
# Whole-package replacements for the release: patches/juice-shop-run/modules/<pkg>/
# holds a package.json and a package-lock.json (versions and integrity hashes).
run_modules=("$LAB"/patches/juice-shop-run/modules/*/)
git -C "$src" checkout -q -- . && git -C "$src" clean -fdq
for p in "${src_patches[@]}"; do
  { git -C "$src" apply --whitespace=nowarn "$p" && git -C "$src" apply --check --reverse "$p"; } \
    || { echo "Patch $(basename "$p") did not apply to the source" >&2; exit 1; }
  echo "==> Applied $(basename "$p") to the source"
done

run="$LAB/targets/juice-shop-run"
want="$V $(cat /dev/null "${run_patches[@]}" "${run_modules[@]/%/package-lock.json}" | sha256sum | cut -d' ' -f1)"
if [[ -f "$run/.version" ]] && [[ "$(cat "$run/.version")" == "$want" ]]; then
  echo "==> Juice Shop release $V already unpacked with the current patches"
  exit 0
fi

name="juice-shop-${V}_node24_linux_x64.tgz"
dl="$LAB/downloads/juice-shop-$V"
if [[ -n "${JUICE_SHOP_SHA256:-}" ]] && [[ -f "$dl/$name" ]] \
   && echo "$JUICE_SHOP_SHA256  $dl/$name" | sha256sum -c --status; then
  echo "==> Using the verified download $dl/$name"
else
  rm -rf "$dl"; mkdir -p "$dl"
  echo "==> Downloading $name"
  curl -fsSL --retry 3 -o "$dl/$name" \
    "https://github.com/juice-shop/juice-shop/releases/download/v$V/$name"
fi

if [[ -n "${JUICE_SHOP_SHA256:-}" ]]; then
  echo "$JUICE_SHOP_SHA256  $dl/$name" | sha256sum -c --status \
    || { echo "SHA-256 mismatch for $name" >&2; rm -rf "$dl"; exit 1; }
else
  echo "$JUICE_SHOP_MD5  $dl/$name" | md5sum -c --status \
    || { echo "MD5 mismatch for $name" >&2; rm -rf "$dl"; exit 1; }
  sha=$(sha256sum "$dl/$name" | cut -d' ' -f1)
  sed -i "s/^JUICE_SHOP_SHA256=.*/JUICE_SHOP_SHA256=$sha/" "$LAB/tools/versions"
  echo "==> MD5 matched; pinned SHA-256 $sha in tools/versions"
fi

rm -rf "$run"; mkdir -p "$run"
tar -xzf "$dl/$name" -C "$run" --strip-components=1
# Apply from the lab root with an explicit --directory: run from inside a
# subfolder of a git repository, git apply would treat the paths as relative
# to the repository root and silently skip them. The reverse check then proves
# each patch really landed.
rel="${run#"$LAB"/}"
for p in "${run_patches[@]}"; do
  ( cd "$LAB" && git apply --directory="$rel" --whitespace=nowarn "$p" \
      && git apply --directory="$rel" --check --reverse "$p" ) \
    || { echo "Patch $(basename "$p") did not apply to the release" >&2; exit 1; }
  echo "==> Applied $(basename "$p") to the release"
done
# Replace whole packages: npm ci installs the pinned lockfile (exact versions,
# integrity hashes checked, no install scripts) in a temporary folder; the
# package then replaces the release's copy, with its dependencies nested inside
# it, so nothing else in the release changes.
for m in "${run_modules[@]}"; do
  pkg=$(basename "$m"); tmp=$(mktemp -d)
  cp "$m/package.json" "$m/package-lock.json" "$tmp/"
  ( cd "$tmp" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error >/dev/null ) \
    || { rm -rf "$tmp"; echo "npm ci failed for module $pkg" >&2; exit 1; }
  rm -rf "$run/node_modules/$pkg"
  mv "$tmp/node_modules/$pkg" "$run/node_modules/$pkg"
  mkdir -p "$run/node_modules/$pkg/node_modules"
  for d in "$tmp"/node_modules/*; do
    [[ "$(basename "$d")" == .bin ]] && continue
    mv "$d" "$run/node_modules/$pkg/node_modules/"
  done
  rm -rf "$tmp"
  echo "==> Replaced $pkg in the release with $(jq -r .version "$run/node_modules/$pkg/package.json")"
done
echo "$want" > "$run/.version"
echo "==> Unpacked into $run"
