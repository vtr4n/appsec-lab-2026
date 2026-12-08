#!/usr/bin/env bash
# Refresh the *_SHA256 lines in tools/versions from each project's published
# checksums, for the *_VERSION lines as they stand. Run it on a Renovate
# branch that bumps a scanner, review the diff, commit:
#
#   ./lab update-hashes          rewrite tools/versions
#   ./lab update-hashes --check  only report mismatches (exit 1 if any)
#
# Covers the tools downloaded from GitHub releases and ZAP. Juice Shop and the
# DefectDojo compose file publish no SHA-256: their hashes are pinned on first
# download, after a manual check (see the comments in tools/versions).
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
VERSIONS="$LAB/tools/versions"
source "$VERSIONS"
check=0; [[ "${1:-}" == --check ]] && check=1

gh_dl() { curl -fsSL "https://github.com/$1/releases/download/$2"; }

# published VAR -> prints the SHA-256 the project publishes for our file
published() {
  local list file
  case "$1" in
    GITLEAKS)    file="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
                 list=$(gh_dl gitleaks/gitleaks "v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_checksums.txt") ;;
    TRIVY)       file="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
                 list=$(gh_dl aquasecurity/trivy "v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_checksums.txt") ;;
    SYFT)        file="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
                 list=$(gh_dl anchore/syft "v$SYFT_VERSION/syft_${SYFT_VERSION}_checksums.txt") ;;
    GRYPE)       file="grype_${GRYPE_VERSION}_linux_amd64.tar.gz"
                 list=$(gh_dl anchore/grype "v$GRYPE_VERSION/grype_${GRYPE_VERSION}_checksums.txt") ;;
    OSV_SCANNER) file="osv-scanner_linux_amd64"
                 list=$(gh_dl google/osv-scanner "v$OSV_SCANNER_VERSION/osv-scanner_SHA256SUMS") ;;
    ZAP)
      # ZapVersions.xml describes the current release only
      local xml url
      xml=$(curl -fsSL https://raw.githubusercontent.com/zaproxy/zap-admin/master/ZapVersions.xml \
        | sed -n '/<linux>/,/<\/linux>/p')
      url=$(echo "$xml" | sed -n 's:.*<url>\(.*\)</url>.*:\1:p')
      [[ "$url" == */v$ZAP_VERSION/ZAP_${ZAP_VERSION}_Linux.tar.gz ]] || {
        echo "ZapVersions.xml lists $url, not ZAP $ZAP_VERSION: check by hand" >&2; return 1; }
      echo "$xml" | sed -n 's:.*<hash>SHA-256\:\([0-9a-f]\{64\}\)</hash>.*:\1:p'
      return ;;
  esac
  echo "$list" | awk -v f="$file" '$2 == f || $2 == "*"f { print $1 }'
}

rc=0
for tool in GITLEAKS TRIVY SYFT GRYPE OSV_SCANNER ZAP; do
  ver_var="${tool}_VERSION" sha_var="${tool}_SHA256"
  new=$(published "$tool") || { rc=1; continue; }
  [[ "$new" =~ ^[0-9a-f]{64}$ ]] || { echo "$tool ${!ver_var}: no published SHA-256 found" >&2; rc=1; continue; }
  if [[ "$new" == "${!sha_var}" ]]; then
    printf '  %-12s %-9s ok\n' "$tool" "${!ver_var}"
  elif (( check )); then
    printf '  %-12s %-9s MISMATCH (published %s)\n' "$tool" "${!ver_var}" "$new"; rc=1
  else
    sed -i "s/^${sha_var}=.*/${sha_var}=$new/" "$VERSIONS"
    printf '  %-12s %-9s updated\n' "$tool" "${!ver_var}"
  fi
done
exit $rc
