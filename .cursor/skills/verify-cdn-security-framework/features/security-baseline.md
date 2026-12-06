# Security Baseline

Verify that generated edge code and policy configuration meet minimum security standards. Checks for required security headers, proper input validation, and no known vulnerabilities.

## Sub-features

- **security-baseline-check** — Automated security baseline validation
- **header-enforcement** — Verify security headers are present
- **input-validation** — Confirm path normalization and request validation
- **no-known-vulns** — Check generated code for known vulnerability patterns

## How to get to it (user POV)

From package.json scripts:
- `"test:security-baseline": "npm run build:ts && node scripts/security-baseline-check.js"`

From AGENTS.md or CI:
- Part of `test:ci:rest` pipeline

## Driving it

**Preconditions:**
- TypeScript built: `scripts/security-baseline-check.js` exists
- Policy and edge code generated (or test will generate them)

**Commands:**

1. **Run security baseline check:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:security-baseline
   ```
   - **Expected:** Exit 0. All security checks pass.
   - **Checks performed (inferred):**
     - Generated Cloudflare Workers code includes required security headers
     - Generated CloudFront Functions code includes required security headers
     - Path normalization is applied to incoming requests
     - Query string validation is present
     - No hardcoded secrets or keys in generated code
     - No `eval()` or other dangerous constructs
   - **Output:** Test report showing pass/fail for each security control

2. **Check for specific security headers in generated code:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist
   grep -E "(X-Frame-Options|Content-Security-Policy|X-Content-Type-Options|Strict-Transport-Security)" dist/edge/cloudflare/index.ts | wc -l
   ```
   - **Expected:** At least 3-4 matches (common security headers)

**Evidence to capture:**
- Exit code from `npm run test:security-baseline`
- Test output showing which security checks ran and their results
- Grep results for security headers
- Any failures with detailed error messages

## Gotchas

- Security baseline checks are **static analysis** of generated code. They do not test runtime behavior or deployment configuration.
- The baseline checks are **minimum requirements**. Passing the baseline does not mean the app is fully secure. Additional security review and pentesting are recommended.
- Security header enforcement depends on policy configuration. If the policy explicitly disables certain headers, the baseline check may still pass (the check validates policy is correctly applied, not whether policy is good).
- The test suite checks for **known vulnerability patterns** (e.g., regex DoS, XSS vectors). It does not perform comprehensive security scanning. Use dedicated tools (Snyk, npm audit, Dependabot) for dependency vulnerabilities.
- Some security controls (e.g., JWKS auth) are opt-in. The baseline checks whether **if enabled**, they are correctly implemented. It does not require all controls to be enabled.
- Generated code is deterministic. If security baseline fails, it's either a policy config issue or a code generation bug (not random).
