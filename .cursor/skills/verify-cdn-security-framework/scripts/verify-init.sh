#!/usr/bin/env bash
# `init` scaffolds a valid policy in a new project and refuses to overwrite it.
# Run from the repository root with VERIFY_DIR exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-init.sh
. "$(dirname "$0")/lib/harness.sh"
feature_dir init
PROJ="$WORK/project"
mkdir -p "$PROJ"

in_proj() { (cd "$PROJ" && "$@"); }

run init in_proj node "$CLI" init --platform cloudflare --profile balanced
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
else
  for f in policy/security.yml policy/profiles/balanced.yml wrangler.toml; do
    [ -f "$PROJ/$f" ] || why="$why missing $f"
  done
fi
result "init --platform cloudflare --profile balanced writes security.yml, profiles/balanced.yml, wrangler.toml" "$why"

why=$(node -e '
  const y = require(process.argv[1] + "/node_modules/js-yaml");
  const p = y.load(require("fs").readFileSync(process.argv[2], "utf8"));
  if (p.version !== 2) console.log("version is " + p.version);
' "$REPO" "$PROJ/policy/security.yml" 2>&1)
result "policy/security.yml parses as YAML with version: 2" "$why"

run lint node "$REPO/scripts/policy-lint.js" "$PROJ/policy/security.yml"
result "scaffolded policy passes policy-lint" "$([ "$CODE" -eq 0 ] || echo "exit $CODE: $(tail_of "$ERR")")"

before=$(shasum "$PROJ/policy/security.yml" | cut -d' ' -f1)
echo "# local edit" >>"$PROJ/policy/security.yml"
edited=$(shasum "$PROJ/policy/security.yml" | cut -d' ' -f1)
run init-again in_proj node "$CLI" init --platform cloudflare --profile balanced
after=$(shasum "$PROJ/policy/security.yml" | cut -d' ' -f1)
why=""
if [ "$CODE" -ne 1 ]; then why="exit $CODE, want 1"
elif ! grep -q 'already exists' "$OUT" "$ERR"; then why="no 'already exists' message"
elif [ "$after" != "$edited" ]; then why="security.yml changed"
fi
result "second init exits 1 with 'already exists' and keeps the edited security.yml" "$why"

run init-force in_proj node "$CLI" init --platform cloudflare --profile balanced --force
after=$(shasum "$PROJ/policy/security.yml" | cut -d' ' -f1)
why=""
if [ "$CODE" -ne 0 ]; then why="exit $CODE: $(tail_of "$ERR")"
elif [ "$after" != "$before" ]; then why="security.yml was not restored to the scaffold"
fi
result "init --force overwrites the edited security.yml with the scaffold" "$why"

result "init leaves the repository working tree clean" "$(porcelain_clean || git status --porcelain | head -5 | tr '\n' ' ')"
summary
