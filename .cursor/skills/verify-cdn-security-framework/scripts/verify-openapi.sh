#!/usr/bin/env bash
# OpenAPI inspect, policy candidate generation, and contract drift findings.
# Run from the repository root with VERIFY_DIR exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-openapi.sh
# Paths must be inside --workspace-root (default "."), so commands run in $WORK.
. "$(dirname "$0")/lib/harness.sh"
feature_dir openapi
cp examples/openapi/openapi.yaml "$WORK/openapi.yaml"
in_work() { (cd "$WORK" && "$@"); }

run inspect in_work node "$CLI" openapi inspect --input openapi.yaml
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
elif ! grep -q '^Operations: 5$' "$OUT"; then why="no 'Operations: 5' line"
fi
result "openapi inspect exits 0 and counts the example's 5 operations" "$why"

run generate in_work node "$CLI" openapi generate-policy --input openapi.yaml --profile balanced --out candidate.yml
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
elif [ ! -s "$WORK/candidate.yml" ] || [ ! -s "$WORK/candidate.meta.json" ]; then why="candidate.yml or candidate.meta.json missing"
fi
result "openapi generate-policy writes candidate.yml and candidate.meta.json" "$why"

run lint node scripts/policy-lint.js "$WORK/candidate.yml"
result "generated candidate passes policy-lint" "$([ "$CODE" -eq 0 ] || echo "exit $CODE: $(tail_of "$ERR")")"

# The balanced candidate allows POST on routes the contract declares GET-only.
run diff in_work node "$CLI" contract diff --openapi openapi.yaml --policy candidate.yml --target aws --format json
why=""
if [ "$CODE" -ne 1 ]; then why="exit $CODE, want 1 (error findings at --fail-on error)"
else
  why=$(node -e '
    const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    const hit = (r.findings || []).find((f) => f.ruleId === "SC-EXPOSURE-001" && f.route && /\/health/.test(JSON.stringify(f.route))
      && (f.actual?.extraMethods || []).includes("POST"));
    if (!hit) console.log("no SC-EXPOSURE-001 finding with extraMethods POST on /health");
  ' "$OUT" 2>&1)
fi
result "contract diff exits 1 and reports SC-EXPOSURE-001 (extra POST) on GET-only /health" "$why"

run no-target in_work node "$CLI" contract diff --openapi openapi.yaml --policy candidate.yml
result "contract diff without --target is a usage error (exit 2)" "$([ "$CODE" -eq 2 ] || echo "exit $CODE, want 2")"

summary
