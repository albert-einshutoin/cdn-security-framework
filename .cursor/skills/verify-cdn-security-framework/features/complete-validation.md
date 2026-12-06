# Complete Validation

Run the full CI test suite (`npm run test:ci`) that validates TypeScript build, policy lint, test coverage, determinism, security baseline, and all unit/integration tests. This is what GitHub Actions runs on every PR.

## Sub-features

- **test-ci** — Full validation suite (audit, build, lint, tests, coverage)
- **test-ci-rest** — Validation suite after TypeScript build (skips `npm audit` and `build:ts`)
- **npm-audit** — Check for known vulnerabilities in dependencies
- **coverage-threshold** — Verify test coverage ≥80% lines

## How to get to it (user POV)

From AGENTS.md:
- "Complete validation, independent of impact planner": `npm run test:ci`

From package.json scripts:
- `"test:ci": "npm audit --audit-level=high && npm run build:ts && CDN_SECURITY_TS_READY=1 npm run test:ci:rest"`
- `"test:ci:rest"`: boundary check, docs sync, policy lint, build, compile Cloudflare, dist check, doctor, drift, determinism, security baseline, package smoke, coverage

From GitHub Actions:
- `.github/workflows/policy-lint.yml` runs `npm run test:ci` on every push/PR

## Driving it

**Preconditions:**
- Working directory: `$VERIFY_DIR` (repo root)
- `node_modules/` exists (run `npm ci` first)
- Clean working tree (or accept that generated files will be created)

**Commands:**

1. **Full CI validation:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:ci
   ```
   - **Expected:** Exit 0. All steps pass:
     1. `npm audit --audit-level=high` finds no high/critical vulnerabilities
     2. `npm run build:ts` compiles TypeScript
     3. `npm run test:ci:rest` passes all validations
   - **Duration:** 2-5 minutes depending on hardware

2. **CI validation after build (skip audit and build:ts):**
   ```bash
   cd "$VERIFY_DIR"
   export CDN_SECURITY_TS_READY=1
   npm run test:ci:rest
   ```
   - **Expected:** Exit 0. All validations pass except audit and TypeScript build.

3. **Check npm audit separately:**
   ```bash
   cd "$VERIFY_DIR"
   npm audit --audit-level=high
   ```
   - **Expected:** Exit 0. No high or critical vulnerabilities. If vulnerabilities exist, check if they're in devDependencies or test-only packages (acceptable for CI, not for published package).

4. **Verify coverage threshold:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:coverage 2>&1 | grep -E '(lines|functions|branches)' | tail -5
   ```
   - **Expected:** Lines ≥80%, functions ≥75%, branches ≥70% (from package.json `c8` options)

**Evidence to capture:**
- Exit code and final summary from `npm run test:ci`
- Coverage summary: lines %, functions %, branches %
- List of test suites run (grep `npm run test:` from verbose output)
- Any audit warnings (even if not failing)
- Total duration

## Known test failures

**test:vitest has 32 expected failures on main:**
- File: `test/contract/auth-cache-regression.test.ts`
- Reason: Bounded auth/cache model regression gate (opt-in feature, see AGENTS.md)
- Test count: 32 failed / 1155 passed (1187 total)
- Exit code: 0 (Vitest accepts this failure rate)
- Not a product bug - this is expected behavior

**test:package can fail if working tree is polluted:**
- Symptom: `examples/*/policy/security.yml` missing yaml-language-server hints
- Cause: Running `init` commands in `examples/` directories instead of temporary directories
- Prevention: All `init` and `build` commands must use `mktemp -d` temporary directories
- Verification: `git status --porcelain` must be empty before and after each feature test

**test:release-matrix includes test:package:**
- Runs: test:api-contract, test:package (11 negative cases + packed install smoke tests)
- Expected: Exit 0 when all package smoke tests pass
- Failure patterns: Same as test:package above (working tree pollution)

## Gotchas

- `npm run test:ci` runs `npm audit` first. If your `package-lock.json` has known vulnerabilities (even in devDependencies), the whole CI fails. This is by design. Update vulnerable packages or accept the risk (not recommended for production).
- The `--audit-level=high` flag only fails on high and critical vulnerabilities. Moderate vulnerabilities are reported but don't fail CI.
- The coverage threshold is enforced by `c8` in `test:coverage`, which is called by `test:ci:rest`. If coverage drops below 80% lines, CI fails. This is a quality gate.
- Some tests require Cloudflare `workerd` runtime (installed in devDependencies). If `workerd` is missing or incompatible with your OS, `test:cloudflare-http-e2e` and `test:runtime` may fail.
- The `test:ci` script sets `CDN_SECURITY_TS_READY=1` after the initial `build:ts`, so subsequent npm scripts skip TypeScript compilation. This saves time but assumes the build succeeded.
- If any sub-test fails (e.g., `test:drift` or `test:determinism`), the whole CI fails. Each sub-test is a quality gate.
- The CI script does not clean `dist/` or `reports/` before running. If you have stale artifacts, remove them first: `rm -rf dist/ reports/ coverage/`.
- Main's scheduled CI jobs (full-validation and full-release-matrix) are currently failing, per the user's note. If you see failures, record them but do not attempt to fix product code. That's another agent's responsibility.
