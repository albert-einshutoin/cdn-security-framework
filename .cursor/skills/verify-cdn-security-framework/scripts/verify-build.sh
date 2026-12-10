#!/usr/bin/env bash
# TypeScript build and CLI entry point.
# Run from the repository root with VERIFY_DIR exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-build.sh
. "$(dirname "$0")/lib/harness.sh"
feature_dir build

run build-ts env -u CDN_SECURITY_TS_READY npm run build:ts
result "npm run build:ts exits 0" "$([ "$CODE" -eq 0 ] || echo "exit $CODE: $(tail_of "$ERR")")"

run typecheck npm run typecheck
result "npm run typecheck exits 0" "$([ "$CODE" -eq 0 ] || echo "exit $CODE: $(tail_of "$OUT")")"

want=$(node -p "require('./package.json').version")
run version ./bin/cli.js --version
got=$(cat "$OUT")
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
elif [ "$got" != "$want" ]; then why="printed '$got', package.json has '$want'"
fi
result "./bin/cli.js --version runs directly and prints the package.json version" "$why"

result "build leaves the working tree clean" "$(porcelain_clean || git status --porcelain | head -5 | tr '\n' ' ')"
summary
