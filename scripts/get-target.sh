#!/usr/bin/env bash
# Fetches the OWASP Juice Shop target:
#  - targets/juice-shop-src : git source at the pinned tag (for SAST, secrets, SCA, IaC)
#  - targets/juice-shop-run : prebuilt Node 24 release (for DAST)
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
source "$LAB/tools/versions"
V="$JUICE_SHOP_VERSION"

src="$LAB/targets/juice-shop-src"
if [[ -d "$src/.git" ]] && [[ "$(git -C "$src" describe --tags --exact-match 2>/dev/null)" == "v$V" ]]; then
  echo "==> Juice Shop source v$V already present"
else
  echo "==> Cloning Juice Shop source v$V"
  rm -rf "$src"
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "v$V" \
    https://github.com/juice-shop/juice-shop.git "$src"
fi

run="$LAB/targets/juice-shop-run"
if [[ -f "$run/.version" ]] && [[ "$(cat "$run/.version")" == "$V" ]]; then
  echo "==> Juice Shop release $V already unpacked"
  exit 0
fi

name="juice-shop-${V}_node24_linux_x64.tgz"
dl="$LAB/downloads/juice-shop-$V"
rm -rf "$dl"; mkdir -p "$dl"
echo "==> Downloading $name"
curl -fsSL --retry 3 -o "$dl/$name" \
  "https://github.com/juice-shop/juice-shop/releases/download/v$V/$name"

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
echo "$V" > "$run/.version"
echo "==> Unpacked into $run"
