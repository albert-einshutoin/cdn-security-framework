#!/usr/bin/env bash
# `build` compiles policy/base.yml into AWS and Cloudflare edge code that blocks
# and gates real requests, and Cloudflare WAF parity fails closed.
# Run from the repository root with VERIFY_DIR and EDGE_ADMIN_TOKEN exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-edge-build.sh
. "$(dirname "$0")/lib/harness.sh"
: "${EDGE_ADMIN_TOKEN:?EDGE_ADMIN_TOKEN is not set (see SKILL.md)}"
feature_dir edge-build
PROBE="$HARNESS_LIB/edge-probe.mjs"

json_ok() { node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' "$1" 2>/dev/null; }

# AWS: CloudFront Functions + Lambda@Edge + WAF Terraform JSON
A="$WORK/aws"
run build-aws node "$CLI" build --target aws --policy policy/base.yml --out-dir "$A"
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
else
  for f in edge/viewer-request.js edge/viewer-response.js edge/origin-request.js; do
    node --check "$A/$f" 2>/dev/null || why="$why $f missing or not valid JS"
  done
  json_ok "$A/infra/waf-rules.tf.json" || why="$why infra/waf-rules.tf.json missing or not JSON"
fi
result "build --target aws writes 3 parseable edge scripts and infra/waf-rules.tf.json" "$why"
absorb node "$PROBE" aws "$A/edge" "$EDGE_ADMIN_TOKEN"

# Cloudflare: Worker + WAF Terraform JSON
C="$WORK/cloudflare"
run build-cf node "$CLI" build --target cloudflare --policy policy/base.yml --out-dir "$C"
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
else
  [ -s "$C/edge/cloudflare/index.ts" ] || why="edge/cloudflare/index.ts missing"
  json_ok "$C/infra/cloudflare-waf.tf.json" || why="$why infra/cloudflare-waf.tf.json missing or not JSON"
fi
result "build --target cloudflare (base.yml, no flag) writes index.ts and infra/cloudflare-waf.tf.json" "$why"
absorb node "$PROBE" cloudflare "$C/edge/cloudflare/index.ts" "$EDGE_ADMIN_TOKEN"

# WAF parity: the balanced profile relies on approximate Cloudflare mappings.
run parity-closed node "$CLI" build --target cloudflare --policy policy/profiles/balanced.yml --out-dir "$WORK/balanced-closed"
why=""
if [ "$CODE" -ne 1 ]; then why="exit $CODE, want 1"
elif ! grep -q 'cloudflare-waf-parity' "$OUT" "$ERR"; then why="no cloudflare-waf-parity error"
fi
result "balanced profile without --allow-waf-approximation fails closed (exit 1, cloudflare-waf-parity)" "$why"

run parity-open node "$CLI" build --target cloudflare --policy policy/profiles/balanced.yml --out-dir "$WORK/balanced-open" --allow-waf-approximation
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
elif [ ! -s "$WORK/balanced-open/edge/cloudflare/index.ts" ]; then why="index.ts missing"
fi
result "balanced profile with --allow-waf-approximation builds (exit 0)" "$why"

result "edge builds leave the working tree clean" "$(porcelain_clean || git status --porcelain | head -5 | tr '\n' ' ')"
summary
