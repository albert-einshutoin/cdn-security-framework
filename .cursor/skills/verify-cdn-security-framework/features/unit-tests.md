# Unit Tests

Execute all unit test harnesses covering compiler internals, helper functions, generated code boundaries, and framework APIs. This is the most comprehensive test coverage.

## Sub-features

- **unit-tests-all** — Run all unit test scripts
- **errors-unit** — Error handling and formatting tests
- **value-normalize-unit** — Input value normalization tests
- **generated-boundary-unit** — Generated code boundary validation
- **single-pack-unit** — Single-pack artifact tests
- **release-binding-unit** — Release approval and artifact binding tests
- **compiler-phase-unit** — Compiler pipeline phase tests
- **compile-unit** — Policy compilation unit tests
- **infra-unit** — Infrastructure config generation tests
- **schema-lint-unit** — JSON schema validation tests
- **doctor-unit** — Doctor command unit tests
- **emit-waf-unit** — WAF ruleset generation tests
- **programmatic-api-unit** — Programmatic API surface tests
- **cloudflare-waf-parity-unit** — Cloudflare WAF parity tests
- **fingerprint-candidates-unit** — Fingerprint candidate generation tests
- **policy-io-unit** — Policy I/O (read/write) tests
- **openapi-benchmark-unit** — OpenAPI benchmark tests
- **source-analysis-benchmark-unit** — Source analysis benchmark tests

## How to get to it (user POV)

From package.json scripts:
- `"test:unit": "npm run build:ts && node scripts/errors-unit-tests.js && node scripts/value-normalize-unit-tests.js && ..."`

From AGENTS.md or CI:
- Part of `npm run test:all` and `test:ci:rest`

## Driving it

**Preconditions:**
- TypeScript built: all `scripts/*-unit-tests.js` exist
- Working directory: `$VERIFY_DIR` (repo root)

**Commands:**

1. **Run all unit tests:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:unit
   ```
   - **Expected:** Exit 0. All unit test harnesses pass.
   - **Duration:** 30 seconds to 2 minutes depending on hardware
   - **Number of test scripts:** 16+ separate harnesses

2. **Run a specific unit test harness:**
   ```bash
   cd "$VERIFY_DIR"
   node scripts/errors-unit-tests.js
   ```
   - **Expected:** Exit 0. All tests in that harness pass.

3. **Count total test cases:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:unit 2>&1 | grep -E '(PASS|FAIL|✓|✗)' | wc -l
   ```
   - **Expected:** Hundreds of test cases across all harnesses.

**Evidence to capture:**
- Exit code from `npm run test:unit`
- Test output summary (total tests, passed, failed)
- Duration of full test run
- Any failed test names and error messages
- Sample output from 2-3 test harnesses

## Gotchas

- Unit tests are **internal tests**. They test framework code, not user-facing workflows. If a unit test fails, it's a framework bug, not a policy config issue.
- The `test:unit` script chains many test scripts with `&&`. If any script exits non-zero, the whole chain stops. Early failures block later tests from running.
- Unit tests are **fast** (seconds to minutes). They do not deploy to real CDNs or networks. All I/O is mocked or uses fixtures.
- Unit tests cover **correctness**, not performance. Use benchmark scripts (`benchmark:*`) for performance testing.
- Some unit tests depend on fixtures (sample policies, OpenAPI specs, synthetic events). If fixtures are missing or corrupted, tests fail. Fixtures are in `src/`, `examples/`, or `test/`.
- Unit tests do not require `workerd` or external runtimes. They run in Node.js only.
- The test harnesses use assert-style checks. Failure output is terse (just assertion error). For debugging, read the test source.
- Unit tests are **deterministic**. If a test fails inconsistently, it's a flake (race condition, nondeterministic logic) and must be fixed.
- Main's CI is currently failing. If you see unit test failures, record the exact test name and error, but do not attempt to fix product code (per user instructions).
