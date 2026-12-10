#!/usr/bin/env bash
# Run the repository's own npm test suites and check each exits 0 and leaves
# the working tree clean. Pass suite names to run a subset:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-suites.sh test:fuzz test:runtime
# Logs go to $VERIFY_DIR/outputs/suites/<suite>.log.
. "$(dirname "$0")/lib/harness.sh"
: "${EDGE_ADMIN_TOKEN:?EDGE_ADMIN_TOKEN is not set (see SKILL.md)}"
feature_dir suites

SUITES=(test:ci test:cloudflare-http-e2e test:unit test:runtime test:vitest test:impact
  test:release-matrix test:determinism test:security-baseline test:fuzz test:edge-container
  test:cloudflare-integration)
[ "$#" -gt 0 ] && SUITES=("$@")

# Several suites read dist/edge/*.js, which only `npm run build` writes, and
# test:runtime sends $EDGE_ADMIN_TOKEN to it. test:ci leaves dist/ built with
# another token, so rebuild before every suite instead of relying on order.
build_dist() {
  run build npm run build
  if [ "$CODE" -ne 0 ]; then echo "npm run build exit $CODE: $(tail_of "$ERR")"
  elif ! grep -qF -e "$EDGE_ADMIN_TOKEN" "$REPO/dist/edge/viewer-request.js" 2>/dev/null; then
    echo "dist/edge/viewer-request.js missing or without EDGE_ADMIN_TOKEN"
  fi
}
result "npm run build writes dist/edge/viewer-request.js with EDGE_ADMIN_TOKEN" "$(build_dist)"

for s in "${SUITES[@]}"; do
  log="$WORK/${s//:/_}.log"
  why=$(build_dist)
  if [ -n "$why" ]; then result "npm run $s exits 0 and leaves the tree clean" "before the suite: $why"; continue; fi
  start=$(date +%s)
  npm run "$s" >"$log" 2>&1
  code=$?
  secs=$(( $(date +%s) - start ))
  why=""
  # test:ci (npm audit) and test:package (npm install of the packed tarball,
  # also run by test:release-matrix) need the npm registry. Still a FAIL.
  net=$(grep -m1 -oE 'audit request to .*|request to .* failed, reason: .*' "$log" | cut -c1-200)
  if [ "$code" -ne 0 ] && [ -n "$net" ]; then
    why="npm could not reach the npm registry; $s needs registry access ($net)"
  elif [ "$code" -ne 0 ]; then why="exit $code after ${secs}s: $(tail_of "$log")"
  elif ! porcelain_clean; then why="tree dirty: $(git status --porcelain | head -3 | tr '\n' ' ')"
  fi
  result "npm run $s exits 0 and leaves the tree clean (${secs}s)" "$why"
  if [ "$s" = test:vitest ] && [ "$code" -eq 0 ]; then
    line=$(grep -E '^ +Tests ' "$log" | tail -1 | tr -s ' ')
    why=""
    echo "$line" | grep -q 'failed' && why="$line"
    echo "$line" | grep -qE 'Tests [0-9]+ passed' || why="no 'Tests N passed' line: $line"
    result "vitest reports no failed tests ($line)" "$why"
  fi
done

summary
