#!/usr/bin/env bash
# Two builds of the same policy produce byte-identical output.
# Run from the repository root with VERIFY_DIR and EDGE_ADMIN_TOKEN exported:
#   bash .cursor/skills/verify-cdn-security-framework/scripts/verify-determinism.sh
. "$(dirname "$0")/lib/harness.sh"
: "${EDGE_ADMIN_TOKEN:?EDGE_ADMIN_TOKEN is not set (see SKILL.md)}"
feature_dir determinism

for target in aws cloudflare; do
  why=""
  for n in 1 2; do
    run "$target-$n" node "$CLI" build --target "$target" --policy policy/base.yml --out-dir "$WORK/$target-$n"
    [ "$CODE" -eq 0 ] || why="build $n exit $CODE: $(tail_of "$ERR")"
  done
  files=$(find "$WORK/$target-1" -type f | wc -l | tr -d ' ')
  if [ -z "$why" ] && [ "$files" -lt 2 ]; then why="only $files files generated"
  elif [ -z "$why" ] && ! diff -r "$WORK/$target-1" "$WORK/$target-2" >"$WORK/$target.diff"; then
    why="outputs differ: $(head -c 300 "$WORK/$target.diff")"
  fi
  result "two --target $target builds of base.yml are byte-identical" "$why"
done

summary
