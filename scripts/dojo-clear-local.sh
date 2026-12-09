#!/usr/bin/env bash
# Empty DefectDojo's "Local runs" engagement: delete its tests and findings.
#
#   ./lab dojo clear-local [--yes] [--force]
#
# "Local runs" only changes when you run ./lab import-ci --local, so its
# findings go stale as soon as the application moves on: a finding the CI
# engagements closed long ago stays active there. Import locally for a one-off
# check, then clear it. The engagement itself is kept (the next local import
# would recreate it anyway); "CI static" and "CI DAST" are never touched.
#
# Refuses if a finding there carries your own work (a note other than
# DefectDojo's automatic "Mitigated by ..." ones, a risk acceptance, a file),
# unless --force. Deleting cannot be undone: back up first if in doubt.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
ENV="$LAB/defectdojo/.env"
PRODUCT="${DD_PRODUCT:-OWASP Juice Shop}"
ENGAGEMENT="Local runs"

yes="" force=""
while (( $# )); do
  case "$1" in
    --yes) yes=1; shift ;;
    --force) force=1; shift ;;
    *) echo "usage: ./lab dojo clear-local [--yes] [--force]" >&2; exit 2 ;;
  esac
done

[[ -f "$ENV" ]] || { echo "No $ENV: run ./lab dojo up first" >&2; exit 1; }
val() { grep "^$1=" "$ENV" | cut -d= -f2-; }
API="http://127.0.0.1:$(val DD_PORT)/api/v2"
TOKEN=$(curl -fs "$API/api-token-auth/" --form-string "username=$(val DD_ADMIN_USER)" \
  --form-string "password=$(val DD_ADMIN_PASSWORD)" | jq -r .token) \
  || { echo "DefectDojo is not answering: ./lab dojo up" >&2; exit 1; }
H=(-H "Authorization: Token $TOKEN")
get() { curl -fsG "${H[@]}" "$API/$1" "${@:2}"; }

pid=$(get products/ --data-urlencode "name=$PRODUCT" | jq -r '.results[0].id // empty')
[[ -n "$pid" ]] || { echo "No product '$PRODUCT'"; exit 0; }
eid=$(get engagements/ --data-urlencode "product=$pid" --data-urlencode "name=$ENGAGEMENT" \
  | jq -r --arg n "$ENGAGEMENT" '[.results[] | select(.name == $n)][0].id // empty')
[[ -n "$eid" ]] || { echo "No '$ENGAGEMENT' engagement in '$PRODUCT': nothing to clear"; exit 0; }

tests=$(get tests/ --data-urlencode "engagement=$eid" --data-urlencode "limit=1000")
(( $(jq .count <<< "$tests") )) || { echo "'$ENGAGEMENT' is already empty"; exit 0; }
# Every page of findings, as one {count, results} (the API may cap page size)
findings=$(url="$API/findings/?test__engagement=$eid&limit=1000"
  while [[ -n "$url" ]]; do
    page=$(curl -fs "${H[@]}" "$url"); jq -c . <<< "$page"; url=$(jq -r '.next // empty' <<< "$page")
  done | jq -s '{count: .[0].count, results: (map(.results) | add)}')
echo "'$ENGAGEMENT' (engagement $eid): $(jq .count <<< "$tests") tests," \
  "$(jq .count <<< "$findings") findings ($(jq '[.results[] | select(.active)] | length' <<< "$findings") active)"
jq -r '.results[] | "  test \(.id) \(.title // .test_type_name), updated \(.updated[0:10]), \(.branch_tag // "")"' <<< "$tests"

# Findings that hold someone's work: risk acceptance, files, or a note that
# is not DefectDojo's automatic reimport note
kept=()
while read -r id; do
  [[ -n "$id" ]] || continue
  if get "findings/$id/notes/" | jq -e '[.notes[] | select(.entry | startswith("Mitigated by ") | not)] | length > 0' >/dev/null; then
    kept+=("$id")
  fi
done < <(jq -r '.results[] | select((.notes | length) > 0) | .id' <<< "$findings")
while read -r id; do [[ -n "$id" ]] && kept+=("$id"); done \
  < <(jq -r '.results[] | select(.risk_accepted or ((.files // []) | length > 0)) | .id' <<< "$findings")
if (( ${#kept[@]} )); then
  echo "These findings carry notes, risk acceptances or files: $(printf '%s\n' "${kept[@]}" | sort -un | tr '\n' ' ')"
  [[ -n "$force" ]] || { echo "Not clearing; review them, or run again with --force" >&2; exit 1; }
fi

if [[ -z "$yes" ]]; then
  read -r -p "Delete these tests and their findings? This cannot be undone. [y/N] " a
  [[ "$a" == y ]] || { echo "Nothing deleted"; exit 0; }
fi
rc=0
for t in $(jq -r '.results[].id' <<< "$tests"); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "${H[@]}" "$API/tests/$t/")
  [[ "$code" == 204 ]] && echo "  deleted test $t" || { echo "  test $t: HTTP $code" >&2; rc=1; }
done
exit $rc
