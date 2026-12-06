# Policy Compilation: Cloudflare

Compile a policy YAML to Cloudflare Workers TypeScript code (`dist/edge/cloudflare/index.ts`). This is the core user workflow for Cloudflare deployments.

## Sub-features

- **compile-cloudflare** — Generate `dist/edge/cloudflare/index.ts` from policy
- **compile-cloudflare-waf** — Generate Cloudflare WAF ruleset JSON
- **verify-typescript-output** — Confirm generated code is valid TypeScript
- **verify-security-controls** — Confirm generated code includes expected security headers and blocks

## How to get to it (user POV)

From examples/cloudflare/README.md:
- `npm run build` (alias for `npx cdn-security build --target cloudflare`)
- Or directly: `node bin/cli.js build --target cloudflare --policy policy/security.yml --out-dir dist`

From CLI help:
- `node bin/cli.js build --help` shows `--target` option with `cloudflare`, `aws-cloudfront`, `aws-lambda` values

## Driving it

**Preconditions:**
- TypeScript built: `bin/cli.js` is executable
- Policy file exists: `policy/security.yml` or `examples/cloudflare/policy/security.yml`
- Output directory is clean or does not exist: `rm -rf dist/`

**Commands:**

1. **Compile Cloudflare Workers code from base.yml:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist --allow-waf-approximation
   ```
   - **Expected:** Exit 0. Generated files:
     - `dist/edge/cloudflare/index.ts` (Cloudflare Workers TypeScript)
     - `dist/infra/*.tf.json` (Terraform config)
   - **Verification:** `[ -f dist/edge/cloudflare/index.ts ]` returns true. File size > 1KB.
   - **Note:** `--allow-waf-approximation` required because `policy/base.yml` uses AWS managed rules with no exact Cloudflare equivalent.

2. **Compile from examples/cloudflare (using temporary directory):**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --profile balanced
   node "$VERIFY_DIR/bin/cli.js" build --target cloudflare --policy policy/security.yml --out-dir dist --allow-waf-approximation
   ls -lh dist/edge/cloudflare/index.ts
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Exit 0. `dist/edge/cloudflare/index.ts` created in temporary directory. Working tree clean.
   - **Note:** `--allow-waf-approximation` required because balanced profile includes AWS managed rules.

3. **Verify TypeScript syntax:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist --allow-waf-approximation
   npx --yes typescript@latest tsc --noEmit dist/edge/cloudflare/index.ts --lib esnext --module esnext --target esnext --skipLibCheck
   ```
   - **Expected:** TypeScript compiler exits 0. No syntax errors.

4. **Check for security controls in generated code:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist --allow-waf-approximation
   grep -q "X-Content-Type-Options" dist/edge/cloudflare/index.ts && echo "PASS: X-Content-Type-Options present" || echo "FAIL: Security header missing"
   grep -q "Content-Security-Policy" dist/edge/cloudflare/index.ts && echo "PASS: CSP present" || echo "WARN: CSP may be optional"
   ```
   - **Expected:** `X-Content-Type-Options` header is present (from `policy/base.yml` → `response_headers.x_content_type_options`). CSP presence depends on policy config.

5. **Compile Cloudflare WAF ruleset:**
   ```bash
   cd "$VERIFY_DIR"
   node scripts/compile-cloudflare-waf.js --policy policy/base.yml --out-dir dist --allow-waf-approximation
   ```
   - **Expected:** Exit 0 with warnings. Terraform JSON generated in `dist/infra/`.
   - **Note:** `--allow-waf-approximation` required for base.yml (uses AWS managed rules). Default `--fail-on-waf-approximation` causes exit 1.

**Evidence to capture:**
- Exit code and stderr from `build` command
- Generated file list: `find dist -type f`
- First 100 lines of `dist/edge/cloudflare/index.ts`
- Grep results for security control presence
- File size and checksum of generated code

## Gotchas

- The `--target cloudflare` outputs **TypeScript**, not JavaScript. Wrangler compiles it at deploy time. If you need JS, use esbuild separately.
- If policy validation fails, `build` exits non-zero before generating any files. Check stderr for schema errors or unsupported controls.
- The generated code is deterministic (same input → same output). If you get different outputs across runs, that's a bug (report with `npm run test:determinism`).
- Cloudflare WAF generation (`compile-cloudflare-waf.js`) is separate from edge code generation (`build --target cloudflare`). Run both if you need WAF + edge.
- The `--fail-on-waf-approximation` flag causes WAF generation to fail if any control cannot be precisely translated to Cloudflare WAF rules. This is intentional: approximations must be reviewed.
- If the policy uses controls not supported by Cloudflare (e.g., Lambda@Edge-specific features), `build` may warn or fail. Check `capabilities` command to see what's supported.
