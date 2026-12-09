#!/bin/bash
# Guarded commit of the research archive work. Run on your Mac from the repo root:
#   bash harvest/commit-harvest.sh            checks only, commits nothing
#   bash harvest/commit-harvest.sh --push     checks, then commits as AinfoCyberSec7 and pushes
# Stops on anything that looks private: keys, tokens, the Backblaze bucket name,
# public IPs, a staged secret file, or any extra author line.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
NAME=AinfoCyberSec7
MAIL=190095668+AinfoCyberSec7@users.noreply.github.com
FILES=(archive.tf harvest/README.md harvest/h1-measure.sh harvest/h4-setup.sh harvest/soc-harvest
       harvest/es_export.py harvest/b2_upload.py harvest/hp-pack harvest/b2-mint-key.py
       harvest/h4-safety-check.sh harvest/h5-restore-test.sh harvest/b2-lock.py harvest/commit-harvest.sh)
MSG=${MSG:-"Research archive: daily encrypted harvest to Oracle + Backblaze"}
fail=0; bad() { echo "   STOP: $*"; fail=1; }

echo "== 1/4 files"
for f in "${FILES[@]}"; do [ -f "$f" ] || bad "missing $f"; done
git check-ignore -q harvest/archive.local.conf || bad "harvest/archive.local.conf is not git-ignored"
[ -n "$(git ls-files harvest/archive.local.conf)" ] && bad "archive.local.conf is tracked"
echo "   ${#FILES[@]} files present; local settings file ignored"

echo "== 2/4 private-data scan of exactly these files"
SCAN=("${FILES[@]:0:${#FILES[@]}-1}")   # all but this script, whose own search patterns would match
PRIV=()
[ -f harvest/archive.local.conf ] && PRIV+=("$(sed -n 's/^B2_BUCKET=//p' harvest/archive.local.conf)")
for v in "${PRIV[@]}"; do [ -n "$v" ] && grep -lF -- "$v" "${SCAN[@]}" && bad "a private name appears in the files above"; done
grep -nE 'AGE-SECRET-KEY|age1[0-9a-z]{58}|K00[0-9A-Za-z/+]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY|ocid1\.[a-z]+\.oc1\.\.[a-z0-9]{20,}' "${SCAN[@]}" && bad "key/token/OCID pattern"
grep -nE '([0-9]{1,3}\.){3}[0-9]{1,3}' "${SCAN[@]}" | grep -vE '(^|[^0-9.])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|127\.0\.0\.1|169\.254\.[0-9.]+)' && bad "public IP address"
grep -niE 'co-authored-by|claude-session|generated with' "${SCAN[@]}" && bad "attribution line"
[ $fail = 0 ] && echo "   clean: no keys, tokens, private names, public IPs or attribution lines"
if command -v gitleaks >/dev/null; then
  T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cp --parents "${FILES[@]}" "$T" 2>/dev/null || tar -cf - "${FILES[@]}" | tar -xf - -C "$T"
  if gitleaks dir "$T" --no-banner --redact >/dev/null 2>&1 || gitleaks detect --no-git -s "$T" --no-banner --redact >/dev/null 2>&1
  then echo "   gitleaks: no leaks"; else bad "gitleaks found something: run  gitleaks dir harvest --redact"; fi
else echo "   (gitleaks not installed - pattern scan only)"; fi
[ $fail = 0 ] || { echo "NOTHING COMMITTED"; exit 1; }

echo "== 3/4 what would be committed"
git add -- "${FILES[@]}"
git diff --cached --stat | sed 's/^/   /'
others=$(git diff --cached --name-only | grep -vxF -f <(printf '%s\n' "${FILES[@]}") || true)
[ -z "$others" ] || { echo "   STOP: other files are staged too:"; echo "$others" | sed 's/^/     /'; git reset -q -- "${FILES[@]}"; exit 1; }
if [ "${1:-}" != "--push" ]; then git reset -q -- "${FILES[@]}"; echo "CHECKS PASSED - run again with --push to commit and push"; exit 0; fi

echo "== 4/4 commit as $NAME (no other author, no trailers) and push"
git -c user.name="$NAME" -c user.email="$MAIL" -c commit.gpgsign=false commit -q -m "$MSG"
echo "   $(git log -1 --format='%h %an <%ae>  trailers:[%(trailers:only,unfold)]  %s')"
git push -q && echo "   PUSHED to $(git rev-parse --abbrev-ref --symbolic-full-name '@{u}')"
