#!/usr/bin/env bash
# Record how findings were fixed, on the findings themselves in DefectDojo.
#
#   ./lab dojo remediate ID [ID...] --note "what was done and how it was verified"
#        [--pr N] [--commit SHA] [--patch FILE]...
#
# For each finding: adds a note (fix, PR and commit links, verification),
# attaches each patch file, and adds the PR link to References. Running it
# again is safe: a note or file that is already there is not added twice.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
ENV="$LAB/defectdojo/.env"
REPO="${GITHUB_REPO:-vtr4n/appsec-lab-2026}"
val() { grep "^$1=" "$ENV" | cut -d= -f2-; }
DOJO="http://127.0.0.1:$(val DD_PORT)"
API="$DOJO/api/v2"

ids=() pr="" commit="" note="" patches=()
while (( $# )); do
  case "$1" in
    --pr) pr="$2"; shift 2 ;;
    --commit) commit="$2"; shift 2 ;;
    --note) note="$2"; shift 2 ;;
    --patch) [[ -f "$2" ]] || { echo "No such patch: $2" >&2; exit 1; }; patches+=("$2"); shift 2 ;;
    -*) echo "Unknown option $1" >&2; exit 2 ;;
    *) [[ "$1" =~ ^[0-9]+$ ]] || { echo "Not a finding id: $1" >&2; exit 2; }; ids+=("$1"); shift ;;
  esac
done
(( ${#ids[@]} )) && [[ -n "$note" ]] || {
  echo 'usage: ./lab dojo remediate ID... --note "..." [--pr N] [--commit SHA] [--patch FILE]...' >&2; exit 2; }

TOKEN=$(curl -fs "$API/api-token-auth/" --form-string "username=$(val DD_ADMIN_USER)" \
  --form-string "password=$(val DD_ADMIN_PASSWORD)" | jq -r .token)
H=(-H "Authorization: Token $TOKEN")

pr_url=""; [[ -n "$pr" ]] && pr_url="https://github.com/$REPO/pull/$pr"
commit_url=""; [[ -n "$commit" ]] && commit_url="https://github.com/$REPO/commit/$commit"
text="${NOTE_PREFIX:-Remediation}: $note"
[[ -n "$pr_url" ]] && text+=$'\n'"Pull request: $pr_url"
[[ -n "$commit_url" ]] && text+=$'\n'"Commit: $commit_url"
for p in "${patches[@]}"; do text+=$'\n'"Patch: $(basename "$(dirname "$p")")/$(basename "$p") (attached)"; done

for id in "${ids[@]}"; do
  f=$(curl -fs "${H[@]}" "$API/findings/$id/") || { echo "#$id: not found" >&2; continue; }
  printf '#%s %s\n' "$id" "$(echo "$f" | jq -r '"\(.title[0:60]) [\(if .is_mitigated then "mitigated" elif .active then "ACTIVE" else "inactive" end)]"')"

  # Note, unless the same remediation text is already there
  if curl -fs "${H[@]}" "$API/findings/$id/notes/" | jq -e --arg t "$text" '.notes[]? | select(.entry == $t)' >/dev/null; then
    echo "  note already present"
  else
    jq -n --arg t "$text" '{entry: $t, private: false}' \
      | curl -fs "${H[@]}" -H "Content-Type: application/json" -d @- "$API/findings/$id/notes/" >/dev/null
    echo "  note added"
  fi

  # Patch files, unless a file with that title is attached already
  # DefectDojo only accepts some extensions (.txt but not .patch), so patches
  # are uploaded as <name>.patch.txt; the title keeps the folder, because the
  # source and release patches share a file name.
  for p in "${patches[@]}"; do
    t="$(basename "$(dirname "$p")")/$(basename "$p")"
    if curl -fs "${H[@]}" "$API/findings/$id/files/" | jq -e --arg t "$t" '.files[]? | select(.title == $t)' >/dev/null; then
      echo "  $t already attached"
    else
      curl -fs "${H[@]}" "$API/findings/$id/files/" --form-string "title=$t" \
        -F "file=@$p;type=text/plain;filename=${t//\//_}.txt" >/dev/null
      echo "  attached $t"
    fi
  done

  # PR link in References
  if [[ -n "$pr_url" ]]; then
    refs=$(echo "$f" | jq -r '.references // ""')
    if [[ "$refs" == *"$pr_url"* ]]; then
      echo "  PR already in references"
    else
      jq -n --arg r "${refs:+$refs$'\n'}Fix: $pr_url" '{references: $r}' \
        | curl -fs "${H[@]}" -X PATCH -H "Content-Type: application/json" -d @- "$API/findings/$id/" >/dev/null
      echo "  PR added to references"
    fi
  fi
done
