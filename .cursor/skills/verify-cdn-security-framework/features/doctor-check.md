# Doctor Check

Run environment diagnostics to validate Node version, dependencies, build artifacts, and configuration. Reports pass/fail and exits non-zero on any failure.

## Sub-features

- **doctor-check** — Full environment diagnostic
- **doctor-no-report** — Run checks without writing `doctor-report.json`
- **dependency-check** — Verify npm packages are installed correctly
- **version-check** — Verify Node version meets requirements

## How to get to it (user POV)

From CLI help:
- `node bin/cli.js doctor --help`
- `node bin/cli.js doctor` (writes report to `doctor-report.json`)
- `node bin/cli.js doctor --no-report` (runs checks only, no file output)

From AGENTS.md:
- Part of `test:ci:rest` pipeline

## Driving it

**Preconditions:**
- TypeScript built: `bin/cli.js` is executable
- Working directory: `$VERIFY_DIR` (repo root)

**Commands:**

1. **Run doctor with no report:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js doctor --no-report
   ```
   - **Expected:** Exit 0. All checks pass. Stdout shows pass/fail for each check.
   - **Checks performed (inferred):**
     - Node.js version ≥ 20.17.0
     - npm installed
     - `node_modules/` exists
     - Required dependencies present (TypeScript, Ajv, commander, js-yaml, etc.)
     - Build artifacts exist (`bin/cli.js`, `lib/`, `scripts/`)
     - Policy schema file exists (`policy/schema.json`)

2. **Run doctor and write report:**
   ```bash
   cd "$VERIFY_DIR"
   rm -f doctor-report.json
   node bin/cli.js doctor
   [ -f doctor-report.json ] && echo "PASS: Report written" || echo "FAIL: No report"
   cat doctor-report.json | jq '.checks | map(select(.status == "fail")) | length' || echo "0"
   ```
   - **Expected:** Exit 0. `doctor-report.json` created. JSON contains array of checks with `status: "pass"` or `status: "fail"`.

3. **Force a failure (simulate missing dependency):**
   ```bash
   cd "$VERIFY_DIR"
   # Temporarily move a required file
   mv bin/cli.js bin/cli.js.bak
   node bin/cli.d.ts doctor --no-report 2>&1 | grep -q "fail" && echo "PASS: Failure detected" || echo "FAIL: Should have failed"
   mv bin/cli.js.bak bin/cli.js
   ```
   - **Expected:** Doctor exits non-zero. Stdout mentions missing CLI.

**Evidence to capture:**
- Exit code from `doctor --no-report`
- Stdout showing check results (copy full output)
- `doctor-report.json` content (if generated)
- Number of passed vs failed checks

## Gotchas

- The doctor command is a **diagnostic tool**, not a test suite. It checks the environment is ready to run the framework, but doesn't validate policy or generated code.
- Doctor checks are **pass/fail**, not warnings. If any check fails, the whole command exits non-zero. This is strict by design for CI.
- The `--no-report` flag skips writing `doctor-report.json`. Useful for quick checks without file clutter.
- Doctor checks Node version using `process.version`. If you're in a Docker container or CI with an unexpected Node version, doctor fails.
- Doctor does not check for `workerd` or other optional dependencies. It only checks **required** runtime dependencies.
- Doctor is part of `test:ci:rest` pipeline. If doctor fails, the whole CI fails early (before expensive test suites run). This is a time saver.
- The `doctor-report.json` file is .gitignored and regenerated on every run. It's also uploaded as a CI artifact in GitHub Actions.
- Doctor checks are **not comprehensive**. They verify the environment is sane, but don't catch all possible issues (e.g., network connectivity, disk space, OS-specific bugs). Use it as a first-pass sanity check.
