#!/usr/bin/env bash
# Installs the pinned scanners into this lab only (bin/ and tools/), never
# system-wide. Every download goes into its own fresh directory under
# downloads/ and is checked against the hash in tools/versions before use.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../tools/versions
source "$LAB/tools/versions"
DL="$LAB/downloads"
BIN="$LAB/bin"
TOOLS="$LAB/tools"
mkdir -p "$DL" "$BIN" "$TOOLS"

log() { printf '\033[1m==> %s\033[0m\n' "$*"; }

# fetch NAME URL SHA256 -> prints the path of the verified file
fetch() {
  local name="$1" url="$2" sha="$3"
  local dir="$DL/$name" file
  file="$dir/$(basename "$url")"
  if [[ -f "$file" ]] && echo "$sha  $file" | sha256sum -c --status; then
    echo "$file"; return
  fi
  rm -rf "$dir"; mkdir -p "$dir"
  curl -fsSL --retry 3 -o "$file" "$url"
  if ! echo "$sha  $file" | sha256sum -c --status; then
    echo "CHECKSUM MISMATCH for $file - removed" >&2
    rm -rf "$dir"; exit 1
  fi
  echo "$file"
}

# Go single-binary tools shipped as tar.gz with the binary at the top level
install_tarball_bin() {
  local name="$1" version="$2" url="$3" sha="$4"
  if [[ -x "$TOOLS/$name-$version/$name" ]]; then
    log "$name $version already installed"
  else
    log "Installing $name $version"
    local f; f=$(fetch "$name-$version" "$url" "$sha")
    rm -rf "$TOOLS/$name-$version"; mkdir -p "$TOOLS/$name-$version"
    tar -xzf "$f" -C "$TOOLS/$name-$version" "$name"
  fi
  ln -sfn "$TOOLS/$name-$version/$name" "$BIN/$name"
}

install_tarball_bin gitleaks "$GITLEAKS_VERSION" \
  "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
  "$GITLEAKS_SHA256"
install_tarball_bin trivy "$TRIVY_VERSION" \
  "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
  "$TRIVY_SHA256"
install_tarball_bin syft "$SYFT_VERSION" \
  "https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
  "$SYFT_SHA256"
install_tarball_bin grype "$GRYPE_VERSION" \
  "https://github.com/anchore/grype/releases/download/v$GRYPE_VERSION/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
  "$GRYPE_SHA256"

# osv-scanner ships as a bare binary
if [[ -x "$TOOLS/osv-scanner-$OSV_SCANNER_VERSION/osv-scanner" ]]; then
  log "osv-scanner $OSV_SCANNER_VERSION already installed"
else
  log "Installing osv-scanner $OSV_SCANNER_VERSION"
  f=$(fetch "osv-scanner-$OSV_SCANNER_VERSION" \
    "https://github.com/google/osv-scanner/releases/download/v$OSV_SCANNER_VERSION/osv-scanner_linux_amd64" \
    "$OSV_SCANNER_SHA256")
  mkdir -p "$TOOLS/osv-scanner-$OSV_SCANNER_VERSION"
  install -m 0755 "$f" "$TOOLS/osv-scanner-$OSV_SCANNER_VERSION/osv-scanner"
fi
ln -sfn "$TOOLS/osv-scanner-$OSV_SCANNER_VERSION/osv-scanner" "$BIN/osv-scanner"

# ZAP (needs Java 17+). SKIP_ZAP=1 skips it, e.g. for the static CI job.
if [[ "${SKIP_ZAP:-}" == 1 ]]; then
  log "Skipping ZAP (SKIP_ZAP=1)"
elif [[ -x "$TOOLS/zap-$ZAP_VERSION/ZAP_$ZAP_VERSION/zap.sh" ]]; then
  log "ZAP $ZAP_VERSION already installed"
else
  log "Installing ZAP $ZAP_VERSION (about 250 MB)"
  f=$(fetch "zap-$ZAP_VERSION" \
    "https://github.com/zaproxy/zaproxy/releases/download/v$ZAP_VERSION/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
    "$ZAP_SHA256")
  rm -rf "$TOOLS/zap-$ZAP_VERSION"; mkdir -p "$TOOLS/zap-$ZAP_VERSION"
  tar -xzf "$f" -C "$TOOLS/zap-$ZAP_VERSION"
fi
[[ "${SKIP_ZAP:-}" == 1 ]] || ln -sfn "$TOOLS/zap-$ZAP_VERSION/ZAP_$ZAP_VERSION/zap.sh" "$BIN/zap.sh"

# Python tools, one virtualenv each so their dependencies never clash
install_venv_tool() {
  local name="$1" version="$2"
  local venv="$TOOLS/$name-venv"
  # Read the installed version in Python: piping "pip show" into "grep -q"
  # made pip die of SIGPIPE, which pipefail turned into "not installed".
  local have=""
  [[ -x "$venv/bin/python" ]] && have=$("$venv/bin/python" -I -c \
    "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))" "$name" 2>/dev/null || true)
  if [[ -x "$venv/bin/$name" && "$have" == "$version" ]]; then
    log "$name $version already installed"
  else
    log "Installing $name $version into $venv"
    rm -rf "$venv"
    python3 -I -m venv "$venv"
    "$venv/bin/python" -I -m pip install --quiet --upgrade pip
    "$venv/bin/python" -I -m pip install --quiet "$name==$version"
  fi
  ln -sfn "$venv/bin/$name" "$BIN/$name"
}
install_venv_tool semgrep "$SEMGREP_VERSION"
install_venv_tool checkov "$CHECKOV_VERSION"

log "Installed tools:"
for t in gitleaks trivy syft grype osv-scanner semgrep checkov; do
  printf '  %-12s %s\n' "$t" "$("$BIN/$t" --version 2>&1 | head -1)"
done
[[ "${SKIP_ZAP:-}" == 1 ]] || printf '  %-12s %s\n' zap "$ZAP_VERSION"
