# Shared setup and reporting for the verify-cdn-security-framework scripts.
# Source it from a feature script that runs from the repository root:
#   . "$(dirname "$0")/lib/harness.sh"; feature_dir <feature>
# Every check prints exactly one PASS or FAIL line (FAIL is followed by an
# indented reason). summary prints the totals and sets the exit code.
set -u
: "${VERIFY_DIR:?VERIFY_DIR is not set; export it before running (see SKILL.md)}"
[ -f package.json ] && [ -f bin/cli.js ] || {
  echo "run from the repository root after npm run build:ts (see SKILL.md)" >&2
  exit 2
}

# Every temp write by this script and its children (npm, node, the repo's
# tests) goes under $VERIFY_DIR, so Cleanup's rm -rf removes it.
export TMPDIR="$VERIFY_DIR/tmp"
mkdir -p "$TMPDIR"

REPO="$(pwd)"
CLI="$REPO/bin/cli.js"
HARNESS_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pass=0
fail=0

# feature_dir <feature>: set $WORK to an empty $VERIFY_DIR/outputs/<feature>,
# so a file check can never pass on an earlier run's output.
feature_dir() {
  WORK="$VERIFY_DIR/outputs/$1"
  rm -rf "$WORK" && mkdir -p "$WORK"
}

# run <name> <cmd...>: run a command, keep stdout/stderr under $WORK; sets CODE, OUT, ERR.
run() {
  local name="$1"; shift
  OUT="$WORK/$name.stdout"; ERR="$WORK/$name.stderr"
  "$@" >"$OUT" 2>"$ERR"
  CODE=$?
}

# result <check-name> <failure-reason-or-empty>
result() {
  if [ -z "$2" ]; then
    pass=$((pass + 1)); echo "PASS: $1"
  else
    fail=$((fail + 1)); echo "FAIL: $1"; echo "  $2"
  fi
}

# absorb <cmd...>: run a command that prints its own PASS/FAIL lines and count them.
# A nonzero exit with no FAIL line counts as one FAIL, so a crash cannot pass.
absorb() {
  local log="$WORK/absorb.$$.log" code f
  "$@" >"$log" 2>&1
  code=$?
  cat "$log"
  pass=$((pass + $(grep -c '^PASS: ' "$log")))
  f=$(grep -c '^FAIL: ' "$log")
  fail=$((fail + f))
  if [ "$code" -ne 0 ] && [ "$f" -eq 0 ]; then
    result "$* exits 0" "exit $code with no FAIL line"
  fi
  rm -f "$log"
}

# tail_of <file>: last lines of a log, on one line, for a FAIL reason.
tail_of() { tail -n 3 "$1" | tr '\n' ' ' | cut -c1-300; }

# porcelain_clean: the repository working tree has no changes or untracked files.
porcelain_clean() {
  [ -z "$(git -C "$REPO" status --porcelain)" ]
}

summary() {
  echo "SUMMARY: $pass pass, $fail fail, 0 skip"
  [ "$fail" -eq 0 ]
}
