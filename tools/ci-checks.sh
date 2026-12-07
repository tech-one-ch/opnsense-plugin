#!/bin/sh
# Static checks run by the CI (and locally before a push): PHP syntax, Python syntax, built-in self-tests, shell
# scripts (errors only), XML well-formedness, French translations complete, Markdown links.
# Needs: php, python3, shellcheck, xmllint. Usage: tools/ci-checks.sh
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"
FAIL=0
step() { printf '\n== %s\n' "$1"; }
bad() { echo "FAILED: $1"; FAIL=1; }

step "PHP syntax"
n=0
for f in $(git ls-files '*.php' '*.inc'); do
  php -l "$f" > /dev/null 2>&1 || { php -l "$f"; bad "$f"; }
  n=$((n + 1))
done
echo "$n files"

step "Python syntax"
for f in $(git ls-files '*.py'); do
  python3 -c 'import ast, sys; ast.parse(open(sys.argv[1]).read(), sys.argv[1])' "$f" || bad "$f"
done
git ls-files '*.py' | wc -l | sed 's/$/ files/'

step "Self-tests"
for t in www/proxypolicies/src/opnsense/scripts/proxypolicies/temp_check.py; do
  python3 "$t" --selftest || bad "$t"
done
for t in */*/tests/run.php; do
  [ -f "$t" ] || continue
  php "$t" || bad "$t"
done

step "Shell scripts (shellcheck, errors)"
SH="$(git ls-files '*.sh' 'tools/bsd-find' '*/+*.pre' '*/+*.post' '*/*/+*.pre' '*/*/+*.post')"
# shellcheck disable=SC2086
shellcheck -s sh -S error $SH || bad "shellcheck"
echo "$(echo "$SH" | wc -w) files"

step "XML"
for f in $(git ls-files '*.xml'); do
  xmllint --noout "$f" || bad "$f"
done
git ls-files '*.xml' | wc -l | sed 's/$/ files/'

step "French translations"
for t in */*/tools/i18n.py; do
  [ -f "$t" ] || continue
  python3 "$t" missing || bad "$t: missing translations"
done

step "Markdown links"
python3 tools/check-links.py || bad "links"

echo
[ "$FAIL" = 0 ] && echo "all checks passed" || echo "some checks FAILED"
exit "$FAIL"
