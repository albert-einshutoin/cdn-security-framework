#!/usr/bin/env bash
# Policy lint accepts every shipped policy and rejects a schema violation.
# Run from the repository root with VERIFY_DIR exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-lint.sh
. "$(dirname "$0")/lib/harness.sh"
feature_dir lint

run lint-ci npm run lint:policy:ci
result "npm run lint:policy:ci (base, 3 profiles, 4 archetypes) exits 0" \
  "$([ "$CODE" -eq 0 ] || echo "exit $CODE: $(tail_of "$ERR")")"

cp policy/base.yml "$WORK/invalid.yml"
printf '\ninvalid_key: true\n' >>"$WORK/invalid.yml"
run lint-invalid node scripts/policy-lint.js "$WORK/invalid.yml"
why=""
if [ "$CODE" -ne 1 ]; then why="exit $CODE, want 1"
elif ! grep -q 'Schema validation failed' "$OUT" "$ERR"; then why="no 'Schema validation failed' message"
elif ! grep -q 'invalid_key' "$OUT" "$ERR"; then why="message does not name invalid_key"
fi
result "a base.yml copy with an unknown root key fails lint with exit 1 naming invalid_key" "$why"

summary
