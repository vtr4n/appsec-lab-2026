#!/usr/bin/env bash
# Pull the latest CI reports from GitHub and reimport them into the local
# DefectDojo, so DefectDojo stays private and nothing reaches into this machine.
#
#   ./lab import-ci              latest static scan of the application (its own
#                                CI, on its default branch) and latest DAST run
#   ./lab import-ci --run ID     the reports of one CI run (to replay history)
#   ./lab import-ci --repo R     static scans from repository R (owner/name)
#   ./lab import-ci --local      the local reports/ directory instead of CI
#
# The static scans come from the application's own CI (the reusable
# appsec-scan workflow, artifact "appsec-reports"): by default the Juice Shop
# fork named in tools/target-src. --repo vtr4n/appsec-lab-2026 imports the
# lab's own static scans instead (artifact "appsec-static-reports"). DAST
# still runs in the lab. "CI static" has one source at a time: importing both
# would close and reopen findings on every import.
#
# GitHub token: a fine-grained, read-only token (permission "Actions: Read")
# for the lab and the application's repository, stored in
# ~/.config/appsec-lab/github-token with mode 600. Downloading artifacts needs
# it even for a public repository.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
ENV="$LAB/defectdojo/.env"
REPO="${GITHUB_REPO:-vtr4n/appsec-lab-2026}"   # the lab: DAST, and its own static scans
TOKEN_FILE="${GITHUB_TOKEN_FILE:-$HOME/.config/appsec-lab/github-token}"
PRODUCT_TYPE="AppSec lab"
PRODUCT="${DD_PRODUCT:-OWASP Juice Shop}"

[[ -f "$ENV" ]] || { echo "No $ENV: run ./lab dojo up first" >&2; exit 1; }
val() { grep "^$1=" "$ENV" | cut -d= -f2-; }
DOJO="http://127.0.0.1:$(val DD_PORT)"
curl -fs -o /dev/null "$DOJO/login" || { echo "DefectDojo is not answering on $DOJO: ./lab dojo up" >&2; exit 1; }

# DefectDojo API token for the admin user (credentials from the private .env)
DD_TOKEN=$(curl -fs "$DOJO/api/v2/api-token-auth/" \
  --form-string "username=$(val DD_ADMIN_USER)" --form-string "password=$(val DD_ADMIN_PASSWORD)" | jq -r .token)
[[ -n "$DD_TOKEN" && "$DD_TOKEN" != null ]] || { echo "Could not get a DefectDojo API token" >&2; exit 1; }

# Pipeline context sent with every import, shown in each test's Import History:
# which commit, branch and CI run produced the report. Set by fetch() for CI
# artifacts; for --local, the lab's own commit (it pins the target and patches).
CTX_COMMIT="" CTX_BRANCH="" CTX_BUILD="" CTX_URI=""
# Version label for DefectDojo: the fork commit (source) and the image digest.
# For the application's own scans it comes from the run's scan-context.json.
source "$LAB/tools/target-src"
APP_REPO=$(sed -E 's#^https://github.com/##; s#\.git$##' <<< "$JUICE_SHOP_SRC_REPO")
TARGET_VERSION="juice-shop fork ${JUICE_SHOP_SRC_REF:0:7}, image $(awk -F'|' '$3 ~ /gate/ { print $2 }' "$LAB/images/images.txt" | grep -oE 'sha256:[0-9a-f]{12}')"

# reimport FILE ENGAGEMENT TEST_TITLE [SCAN_TYPE]
# Reimport keeps one test per title: new findings are added, ones no longer
# reported are closed, unchanged ones keep their history and status.
reimport() {
  local file="$1" engagement="$2" title="$3" type="${4:-SARIF}" out
  out=$(curl -s -w '\n%{http_code}' "$DOJO/api/v2/reimport-scan/" \
    -H "Authorization: Token $DD_TOKEN" \
    --form-string "scan_type=$type" -F "file=@$file" \
    --form-string "product_type_name=$PRODUCT_TYPE" --form-string "product_name=$PRODUCT" \
    --form-string "engagement_name=$engagement" --form-string "test_title=$title" \
    --form-string "auto_create_context=true" --form-string "close_old_findings=true" \
    --form-string "deduplication_on_engagement=true" --form-string "minimum_severity=Info" \
    --form-string "active=true" --form-string "verified=false" \
    --form-string "scan_date=$(date +%F)" \
    --form-string "version=$TARGET_VERSION" \
    ${CTX_COMMIT:+--form-string "commit_hash=$CTX_COMMIT"} \
    ${CTX_BRANCH:+--form-string "branch_tag=$CTX_BRANCH"} \
    ${CTX_BUILD:+--form-string "build_id=$CTX_BUILD"} \
    ${CTX_URI:+--form-string "source_code_management_uri=$CTX_URI"})
  local code="${out##*$'\n'}" body="${out%$'\n'*}"
  if [[ "$code" == 201 ]]; then
    printf '  %-28s %s\n' "$title" "$(echo "$body" | jq -r '.statistics as $s | "test \(.test_id): \($s.after.total.total // "?") findings, \($s.after.total.active // "?") active" + (if $s.delta then " (new \($s.delta.created.total.total // 0), closed \($s.delta.closed.total.total // 0), reactivated \($s.delta.reactivated.total.total // 0))" else "" end)' 2>/dev/null || echo ok)"
  else
    printf '  %-28s FAILED (HTTP %s): %s\n' "$title" "$code" "$(echo "$body" | head -c 300)" >&2
    return 1
  fi
}

import_dir() {
  local dir="$1" engagement="$2" f rc=0 stamped
  echo "==> Importing $dir into '$PRODUCT' / '$engagement'"
  # Stamp every finding with the gate's fingerprint, so DefectDojo matches on
  # the same identity as the gate (see gate.py stamp), into a temporary copy.
  stamped=$(mktemp -d)
  # A RETURN trap stays set after this function returns and would fire again
  # in the caller, where $stamped no longer exists: remove it once it has run.
  trap 'rm -rf "$stamped"; trap - RETURN' RETURN
  # Fingerprints must be computed as the scanning CI computed them. Reports
  # from the reusable workflow carry scan-context.json: the scan ran in
  # /home/runner/work/<name>/<name> with the code in src/ (scanners write
  # paths relative to either, or absolute). The lab's own reports are
  # recognised by their targets/<name>/ paths.
  local where=(--root "$LAB/targets/juice-shop-src")
  if [[ -f "$dir/scan-context.json" ]]; then
    local name ws
    name=$(jq -r '.repository | split("/")[1]' "$dir/scan-context.json")
    ws="/home/runner/work/$name/$name"
    where=(--root "$ws/src" --cwd "$ws")
    TARGET_VERSION=$(jq -r '"juice-shop fork \(.commit[0:7]), image \((.image // "") | capture("(?<d>sha256:[0-9a-f]{12})").d // "none")"' "$dir/scan-context.json")
  fi
  python3 -I "$LAB/scripts/gate.py" stamp "$dir" "$stamped" "${where[@]}" | sed 's/^/  /'
  shopt -s nullglob
  for f in "$stamped"/*.sarif; do
    reimport "$f" "$engagement" "$(basename "$f" .sarif)" || rc=1
  done
  return $rc
}

if [[ "${1:-}" == --local ]]; then
  CTX_COMMIT="$(git -C "$LAB" rev-parse HEAD 2>/dev/null || true)"
  [[ -n "$CTX_COMMIT" && -n "$(git -C "$LAB" status --porcelain 2>/dev/null)" ]] && CTX_COMMIT="$CTX_COMMIT-dirty"
  CTX_BRANCH="$(git -C "$LAB" branch --show-current 2>/dev/null || true) (local)"
  CTX_BUILD="local $(date +%FT%T)"
  import_dir "$LAB/reports" "Local runs"
  exit
fi

[[ -f "$TOKEN_FILE" ]] || { echo "No GitHub token at $TOKEN_FILE (see the comment at the top of this script)" >&2; exit 1; }
[[ "$(stat -c %a "$TOKEN_FILE")" == 600 ]] || { echo "$TOKEN_FILE must be mode 600" >&2; exit 1; }
GH=(-fsSL -H "Authorization: Bearer $(cat "$TOKEN_FILE")" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")

RUN_FILTER="" STATIC_REPO="$APP_REPO"
while (( $# )); do
  case "$1" in
    --run) RUN_FILTER="${2:?usage: ./lab import-ci --run RUN_ID}"; shift 2
           [[ "$RUN_FILTER" =~ ^[0-9]+$ ]] || { echo "Not a run id: $RUN_FILTER" >&2; exit 2; } ;;
    --repo) STATIC_REPO="${2:?usage: ./lab import-ci --repo owner/name}"; shift 2 ;;
    *) echo "Unknown option $1" >&2; exit 2 ;;
  esac
done

# fetch REPO ARTIFACT_NAME ENGAGEMENT: newest unexpired artifact from a run on
# the repository's default branch, or the artifact of run $RUN_FILTER
fetch() {
  local repo="$1" name="$2" engagement="$3" art id run dest branch
  branch=$(curl "${GH[@]}" "https://api.github.com/repos/$repo" | jq -r .default_branch)
  art=$(curl "${GH[@]}" "https://api.github.com/repos/$repo/actions/artifacts?name=$name&per_page=100" \
    | jq -c --arg run "$RUN_FILTER" --arg branch "$branch" '[.artifacts[] | select(.expired | not)
        | select(if $run != "" then (.workflow_run.id|tostring) == $run else .workflow_run.head_branch == $branch end)]
        | sort_by(.created_at) | last // empty')
  [[ -n "$art" ]] || { echo "==> No artifact '$name' in $repo $( [[ -n "$RUN_FILTER" ]] && echo "run $RUN_FILTER" || echo "on $branch"): skipped"; return 0; }
  id=$(echo "$art" | jq -r .id); run=$(echo "$art" | jq -r .workflow_run.id)
  dest="$LAB/downloads/ci/$name-$run"
  if [[ ! -d "$dest" ]]; then
    mkdir -p "$dest"
    curl "${GH[@]}" -o "$dest.zip" "https://api.github.com/repos/$repo/actions/artifacts/$id/zip"
    unzip -q -o "$dest.zip" -d "$dest" && rm -f "$dest.zip"
  fi
  CTX_COMMIT=$(echo "$art" | jq -r .workflow_run.head_sha)
  CTX_BRANCH=$(echo "$art" | jq -r .workflow_run.head_branch)
  CTX_BUILD="github-actions run $run (https://github.com/$repo/actions/runs/$run)"
  CTX_URI="https://github.com/$repo/commit/$CTX_COMMIT"
  echo "==> $name from $repo run $run, commit ${CTX_COMMIT:0:7} on $CTX_BRANCH ($(echo "$art" | jq -r .created_at))"
  # Static reports sit at the artifact root, DAST ones too; image comparison is not imported
  import_dir "$dest" "$engagement"
}

rc=0
if [[ "$STATIC_REPO" == "$REPO" ]]; then
  fetch "$REPO" appsec-static-reports "CI static" || rc=1   # the lab's own static scans
else
  fetch "$STATIC_REPO" appsec-reports "CI static" || rc=1   # the application's own CI
fi
fetch "$REPO" appsec-dast-reports "CI DAST" || rc=1
# Say why each finding closed (fixed, removed, re-identified...), from the
# Juice Shop fork's history between the previous scan and this one
echo "==> Explaining closed findings"
python3 -I "$LAB/scripts/explain-closures.py" --engagement "CI static" 2>&1 | sed 's/^/  /' \
  || echo "  (could not explain the closures; the import itself succeeded)" >&2
echo "==> Open $DOJO/product to browse the findings"
exit $rc
