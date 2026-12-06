# Fuzz Tests

Fuzz test regex patterns in generated code to detect catastrophic backtracking, exponential runtime, or crashes. Ensures generated edge code is resilient to malicious inputs.

## Sub-features

- **fuzz-tests-regex** — Fuzz regex patterns with large/nested inputs
- **backtracking-detection** — Detect catastrophic backtracking
- **timeout-check** — Verify regex evaluation completes within time budget
- **crash-detection** — Ensure no uncaught exceptions

## How to get to it (user POV)

From package.json scripts:
- `"test:fuzz": "npm run build:ts && node scripts/regex-fuzz-tests.js"`

From AGENTS.md or CI:
- Part of `npm run test:all` (not `test:ci`)

## Driving it

**Preconditions:**
- TypeScript built: `scripts/regex-fuzz-tests.js` exists
- Policy and edge code generated (or test will generate them)

**Commands:**

1. **Run regex fuzz tests:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:fuzz
   ```
   - **Expected:** Exit 0. All fuzz test cases complete within time budget. No crashes or hangs.
   - **Test procedure (inferred):**
     - Extract regex patterns from generated edge code
     - Generate adversarial inputs (long strings, nested patterns, repeated groups)
     - Evaluate each regex against adversarial inputs
     - Measure execution time and detect timeouts (> 1 second = catastrophic backtracking)
     - Report any regex that hangs or crashes

2. **Check for specific regex patterns:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist
   grep -oE '\/[^\/]+\/[gims]*' dist/edge/cloudflare/index.ts | head -10
   ```
   - **Expected:** Shows regex patterns used in generated code (for manual inspection)

**Evidence to capture:**
- Exit code from `npm run test:fuzz`
- Number of regex patterns tested
- Number of adversarial inputs per pattern
- Any timeouts or crashes
- Maximum execution time observed
- Sample regex patterns tested

## Gotchas

- Fuzz tests target **catastrophic backtracking**, a denial-of-service vulnerability in poorly written regex. Example: `(a+)+` against `aaaaaaaaaaaaaaaaaaaaX` causes exponential runtime.
- The framework should use **safe regex patterns** (no nested quantifiers, no overlapping groups). If fuzz tests fail, the generated regex is unsafe.
- Fuzz tests have a **time budget** (typically 1-10 seconds per regex). If evaluation exceeds the budget, the regex is marked unsafe. This is not a false positive.
- Not all regex patterns are fuzzed. Only patterns in generated **edge code** are tested. Policy YAML patterns may not be fuzzed directly.
- Fuzz tests generate **adversarial inputs** (worst-case patterns). They do not test normal inputs or benign traffic. Fuzzing is a safety check, not functional testing.
- Regex timeout detection may be **platform-dependent**. Node.js regex engine behavior differs from V8 (Cloudflare Workers) or SpiderMonkey (CloudFront Functions). Fuzzing in Node.js is a best-effort proxy.
- If a regex hangs in fuzzing, the test harness should **kill the evaluation** after timeout. If the test itself hangs, it's a test harness bug.
- Fuzz tests do not modify generated code. They only **detect** unsafe patterns. If a pattern is unsafe, the policy or compiler must be fixed.
- Main's CI is currently failing. If fuzz tests fail, record the exact regex pattern and input that caused the timeout, but do not fix product code (per user instructions).
