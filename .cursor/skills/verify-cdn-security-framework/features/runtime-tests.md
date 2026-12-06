# Runtime Tests

Execute generated edge code (CloudFront Functions and Cloudflare Workers) against synthetic request events and verify responses. Tests the actual runtime behavior, not just compilation.

## Sub-features

- **runtime-tests** — Execute synthetic event playback
- **cloudfront-runtime** — CloudFront Functions runtime tests
- **cloudflare-runtime** — Cloudflare Workers runtime tests (via `workerd` or Node.js mock)
- **request-response-validation** — Verify request transformations and response headers

## How to get to it (user POV)

From package.json scripts:
- `"test:runtime": "npm run build:ts && node scripts/runtime-tests.js && node scripts/cloudflare-runtime-tests.js"`

From AGENTS.md or CI:
- Part of `npm run test:all` (not `test:ci`)

## Driving it

**Preconditions:**
- TypeScript built: `scripts/runtime-tests.js` and `scripts/cloudflare-runtime-tests.js` exist
- Policy and edge code generated (or test will generate them)
- `workerd` available in devDependencies (for Cloudflare tests)

**Commands:**

1. **Run all runtime tests:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:runtime
   ```
   - **Expected:** Exit 0. All runtime test cases pass.
   - **Tests include (inferred):**
     - Normal GET request → passes through with security headers
     - POST with malicious payload → blocked or normalized
     - Request with invalid path (../, %2e%2e/) → normalized or blocked
     - Request with excessive query string → rejected
     - Response header injection tests

2. **Run only CloudFront runtime tests:**
   ```bash
   cd "$VERIFY_DIR"
   node scripts/runtime-tests.js
   ```
   - **Expected:** Exit 0. CloudFront Functions synthetic events pass.

3. **Run only Cloudflare runtime tests:**
   ```bash
   cd "$VERIFY_DIR"
   node scripts/cloudflare-runtime-tests.js
   ```
   - **Expected:** Exit 0. Cloudflare Workers synthetic events pass.

4. **Inspect synthetic event samples:**
   ```bash
   cd "$VERIFY_DIR"
   cat examples/sample-cloudflare-events.jsonl | head -5
   ```
   - **Expected:** JSONL file with Cloudflare Workers event fixtures (request objects)

**Evidence to capture:**
- Exit code from `npm run test:runtime`
- Test output showing test case names and pass/fail
- Number of test cases run
- Any failed test cases with request/response details
- Sample synthetic event (copy 1-2 examples)

## Gotchas

- Runtime tests use **synthetic events**, not real HTTP traffic. They simulate CloudFront/Cloudflare request objects and invoke the generated handler functions.
- For CloudFront Functions, the test harness uses Node.js to execute the JavaScript (not actual CloudFront runtime). This is a **best-effort simulation**. Some CloudFront-specific behaviors may differ.
- For Cloudflare Workers, the test harness may use `workerd` (native runtime) or a Node.js mock. Prefer `workerd` for accuracy.
- Synthetic events are stored in `examples/sample-cloudflare-events.jsonl` and similar files. These are **fixtures**, not live production traffic. Coverage may be incomplete.
- Runtime tests verify **behavior**, not performance. They check correctness (block attacks, inject headers) but not speed or resource usage.
- If a runtime test fails, the generated edge code has a bug. This is different from policy lint (which checks policy syntax) or build (which checks compilation).
- The test harness may not cover all edge cases (e.g., 100 MB requests, Unicode normalization, brotli compression). These are known gaps.
- Runtime tests do not deploy to actual CloudFront or Cloudflare. They run locally. For true end-to-end testing, deploy to a staging environment.
