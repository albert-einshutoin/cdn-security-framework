# Policy Compilation: AWS CloudFront

Compile a policy YAML to AWS CloudFront Functions and Lambda@Edge JavaScript code. This is the core workflow for AWS deployments.

## Sub-features

- **compile-cloudfront** — Generate CloudFront Functions (`viewer-request.js`, `viewer-response.js`)
- **compile-lambda-edge** — Generate Lambda@Edge handlers (`origin-request.js`, `origin-response.js`)
- **verify-javascript-output** — Confirm generated code is valid JavaScript
- **verify-cloudfront-format** — Confirm code matches CloudFront Functions constraints

## How to get to it (user POV)

From examples/aws-cloudfront/README.md:
- `npm run build` (alias for `npx cdn-security build --target aws-cloudfront`)
- Or directly: `node bin/cli.js build --target aws-cloudfront --policy policy/security.yml --out-dir dist`

From CLI help:
- `node bin/cli.js build --help` shows `--target` option with `aws-cloudfront` value

## Driving it

**Preconditions:**
- TypeScript built: `bin/cli.js` is executable
- Policy file exists: `policy/security.yml` or `examples/aws-cloudfront/policy/security.yml`
- Output directory is clean: `rm -rf dist/`

**Commands:**

1. **Compile CloudFront code from base.yml:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target aws --policy policy/base.yml --out-dir dist
   ```
   - **Expected:** Exit 0. Generated files:
     - `dist/edge/viewer-request.js` (CloudFront Functions format)
     - `dist/edge/viewer-response.js`
     - `dist/edge/origin-request.js` (Lambda@Edge format)
   - **Verification:** All files exist. Each file size > 500 bytes.

2. **Compile from examples/aws-cloudfront (using temporary directory):**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   node "$VERIFY_DIR/bin/cli.js" init --platform aws --profile balanced
   node "$VERIFY_DIR/bin/cli.js" build --target aws --policy policy/security.yml --out-dir dist
   ls -lh dist/edge/
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Exit 0. All edge files created in temporary directory. Working tree clean.

3. **Verify JavaScript syntax:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target aws --policy policy/base.yml --out-dir dist
   node --check dist/edge/viewer-request.js
   node --check dist/edge/viewer-response.js
   ```
   - **Expected:** `node --check` exits 0 for each file. No syntax errors.

4. **Check CloudFront Functions constraints:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target aws --policy policy/base.yml --out-dir dist
   # CloudFront Functions must use `function handler(event)` signature
   grep -q "function handler(event)" dist/edge/viewer-request.js && echo "PASS: CloudFront handler signature" || echo "FAIL: Wrong signature"
   # CloudFront Functions cannot use async/await (they're synchronous)
   grep -q "async" dist/edge/viewer-request.js && echo "FAIL: Async not allowed in CloudFront Functions" || echo "PASS: Synchronous only"
   ```
   - **Expected:** Handler signature present. No `async` keyword in CloudFront Functions.

5. **Check for security controls:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target aws --policy policy/base.yml --out-dir dist
   grep -q "X-Frame-Options" dist/edge/viewer-response.js && echo "PASS: Security header" || echo "WARN: May be in request handler"
   ```
   - **Expected:** Security headers are set in response handler.

**Evidence to capture:**
- Exit code and stderr from `build` command
- Generated file list: `find dist/edge -type f`
- First 100 lines of `dist/edge/viewer-request.js`
- Grep results for handler signature and async check
- File sizes of generated artifacts

## Gotchas

- CloudFront Functions and Lambda@Edge have different constraints:
  - **CloudFront Functions**: max 10KB, synchronous only, limited Node.js API, runs at CloudFront edge
  - **Lambda@Edge**: max 1MB, can be async, full Node.js 20 API, runs in AWS regions
- The `build` command decides which code goes to which handler based on policy config. Not all features map to CloudFront Functions (e.g., JWKS auth is too heavy → Lambda@Edge).
- If policy uses controls requiring async (e.g., external JWKS fetch), CloudFront Functions generation may fail or move that logic to Lambda@Edge. Check output carefully.
- Generated code is **JavaScript** for AWS (unlike TypeScript for Cloudflare). No transpilation step needed. Deploy directly to CloudFront or Lambda.
- The generated code uses ES5-compatible syntax for maximum CloudFront Functions compatibility (no arrow functions in some versions). This is intentional.
- If the policy is too complex (too many rules, large regex sets), generated code may exceed CloudFront Functions size limit. The compiler warns or errors in this case.
- The examples directory structure (`examples/aws-cloudfront/`) includes Terraform or CloudFormation templates to deploy the generated edge code. Verify those are updated if edge code structure changes.
