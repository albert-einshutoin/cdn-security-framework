# OpenAPI Integration

Inspect OpenAPI/Swagger specs, extract security-relevant metadata, and generate review-only policy candidates. Detect drift between API contract and enforced policy.

## Sub-features

- **openapi-inspect** — Parse OpenAPI spec and extract endpoints, methods, auth
- **openapi-policy-candidate** — Generate suggested policy rules from OpenAPI
- **openapi-contract-drift** — Detect mismatches between OpenAPI and policy

## How to get to it (user POV)

From docs/openapi-integration.md:
- Inspect: `npx cdn-security openapi inspect <openapi.yaml>`
- Contract drift: `npx cdn-security contract drift --openapi <spec> --policy <policy>`

From CLI help:
- `node bin/cli.js openapi --help`
- `node bin/cli.js contract --help`

From examples:
- `examples/openapi/` has a sample OpenAPI spec

## Driving it

**Preconditions:**
- TypeScript built: `bin/cli.js` is executable
- OpenAPI spec file exists: `examples/openapi/openapi.yaml` or a custom one

**Commands:**

1. **Inspect OpenAPI spec:**
   ```bash
   cd "$VERIFY_DIR/examples/openapi"
   node "$VERIFY_DIR/bin/cli.js" openapi inspect --input openapi.yaml
   ```
   - **Expected:** Exit 0. Text output on stdout describing:
     - OpenAPI version
     - Operations count
     - Exposure breakdown (public/authenticated/privileged)
     - Capabilities (routes/parameters/requestBodies/authentication)
     - Routes list with methods and exposure
   - **Verification:** `node "$VERIFY_DIR/bin/cli.js" openapi inspect --input openapi.yaml | grep -q "Operations:" && echo "PASS"`

2. **Generate policy candidate from OpenAPI:**
   ```bash
   cd "$VERIFY_DIR/examples/openapi"
   node "$VERIFY_DIR/bin/cli.js" openapi generate-policy --input openapi.yaml --out candidate-policy
   ```
   - **Expected:** Exit 0 (or specific exit code for "review-only"). Files created with suggested policy rules.
   - **Note:** Policy candidates are **review-only**. They are never auto-applied. User must manually merge into their policy.

3. **Check contract drift:**
   ```bash
   cd "$VERIFY_DIR"
   # Create a minimal policy
   rm -rf /tmp/csf-verify-openapi && mkdir -p /tmp/csf-verify-openapi && cd /tmp/csf-verify-openapi
   node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --profile balanced
   # Compare with OpenAPI spec
   node "$VERIFY_DIR/bin/cli.js" contract --openapi "$VERIFY_DIR/examples/openapi/openapi.yaml" --policy policy/security.yml
   ```
   - **Expected:** Exit code indicates drift (0 = no drift, non-zero = drift detected). JSON or SARIF output describes mismatches.

4. **Run contract drift test suite:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:drift
   ```
   - **Expected:** Exit 0. All drift detection tests pass. No false positives/negatives.

**Evidence to capture:**
- Exit code and stdout from `openapi inspect`
- Sample JSON output (first 100 lines)
- Generated candidate policy file content (if any)
- Contract drift result: list of mismatches found
- Drift test suite pass/fail status

## Gotchas

- OpenAPI inspection only supports **local refs** (references within the same file). External `$ref` to other files or URLs are not resolved. If the spec has external refs, inspection may fail or warn.
- Policy candidates are **review-only** and **never auto-applied**. This is intentional. The framework does not trust OpenAPI as proof of enforcement. User must review and manually integrate suggested rules.
- OpenAPI inspection does not execute the application or analyze source code. It only reads the OpenAPI spec. If the spec is outdated or incomplete, candidates are wrong.
- Contract drift detection compares the **effective policy** (what CDN security enforces) with the **declared API contract** (OpenAPI spec). Drift means they disagree. Neither is proof of the other.
- The `--output` flag for `openapi inspect` may write to a file or stdout depending on the flag value. Check CLI help for exact behavior.
- OpenAPI inspection is **experimental** (see README capability status table). It may not cover all OpenAPI 3.x features or vendor extensions.
- If the OpenAPI spec uses `security` schemes (OAuth, API keys, etc.), the inspector extracts them and suggests corresponding policy controls. But it cannot verify those controls are correctly implemented in the CDN edge code.
- Drift detection produces JSON or SARIF output. SARIF is for GitHub Code Scanning or similar tools. If you need programmatic parsing, use JSON output.
