#!/usr/bin/env bash
# `doctor` reports a ready environment and fails when the policy's env var is unset.
# Run from the repository root with VERIFY_DIR and EDGE_ADMIN_TOKEN exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-doctor.sh
. "$(dirname "$0")/lib/harness.sh"
: "${EDGE_ADMIN_TOKEN:?EDGE_ADMIN_TOKEN is not set (see SKILL.md)}"
feature_dir doctor

run ready node "$CLI" doctor --report "$WORK/report.json"
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$OUT")"
elif ! grep -qF '[doctor] all checks passed.' "$OUT"; then why="no '[doctor] all checks passed.' line"
fi
result "doctor exits 0 and prints '[doctor] all checks passed.'" "$why"

why=$(node -e '
  const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const bad = r.checks.filter((c) => c.status === "fail").map((c) => c.name);
  const env = r.checks.find((c) => c.name === "env_vars_referenced_by_policy");
  if (r.exitCode !== 0) console.log("exitCode " + r.exitCode);
  else if (bad.length) console.log("failing: " + bad.join(","));
  else if (!env || env.status !== "pass") console.log("env_vars_referenced_by_policy not pass");
' "$WORK/report.json" 2>&1)
result "doctor --report JSON has exitCode 0 and env_vars_referenced_by_policy pass" "$why"

run unset env -u EDGE_ADMIN_TOKEN node "$CLI" doctor --no-report
why=""
if [ "$CODE" -ne 1 ]; then why="exit $CODE, want 1"
elif ! cat "$OUT" "$ERR" | grep -qE '^\[FAIL *\] env_vars_referenced_by_policy: .*EDGE_ADMIN_TOKEN'; then
  why="no FAIL line naming EDGE_ADMIN_TOKEN for env_vars_referenced_by_policy"
fi
result "doctor with EDGE_ADMIN_TOKEN unset exits 1 and fails env_vars_referenced_by_policy" "$why"

result "doctor leaves the working tree clean" "$(porcelain_clean || git status --porcelain | head -5 | tr '\n' ' ')"
summary
