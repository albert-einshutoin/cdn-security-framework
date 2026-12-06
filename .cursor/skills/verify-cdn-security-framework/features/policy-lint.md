# Policy Lint

Validate policy YAML files against the schema and detect configuration errors, unsupported controls, or syntax issues.

## Sub-features

- **lint-policy-ci** — Lint all baseline policies and profiles (CI mode)
- **lint-policy-single** — Lint a single policy file
- **schema-validation** — Validate against JSON schema
- **control-support-check** — Detect unsupported controls for a target

## How to get to it (user POV)

From AGENTS.md:
- "TypeScript build / types": `npm run lint:policy:ci`

From package.json scripts:
- `"lint:policy": "npm run build:ts && node scripts/policy-lint.js"`
- `"lint:policy:ci"`: Lints `policy/security.yml` (or `policy/base.yml` if security.yml doesn't exist), all profiles, and all archetypes

From CLI:
- Not exposed as a CLI command. Use npm scripts or run `node scripts/policy-lint.js` directly.

## Driving it

**Preconditions:**
- TypeScript built: `scripts/policy-lint.js` exists
- Policy files exist: `policy/base.yml`, `policy/profiles/*.yml`, `policy/archetypes/*.yml`

**Commands:**

1. **Lint all baseline policies (CI mode):**
   ```bash
   cd "$VERIFY_DIR"
   npm run lint:policy:ci
   ```
   - **Expected:** Exit 0. All policies pass validation.
   - **Files linted:**
     - `policy/base.yml` (or `policy/security.yml` if it exists)
     - `policy/profiles/balanced.yml`
     - `policy/profiles/strict.yml`
     - `policy/profiles/permissive.yml`
     - `policy/archetypes/spa-static-site.yml`
     - `policy/archetypes/rest-api.yml`
     - `policy/archetypes/admin-panel.yml`
     - `policy/archetypes/microservice-origin.yml`

2. **Lint a single policy file:**
   ```bash
   cd "$VERIFY_DIR"
   npm run lint:policy -- policy/profiles/balanced.yml
   ```
   - **Expected:** Exit 0. Policy is valid.

3. **Lint a custom policy (simulate user workflow):**
   ```bash
   cd "$VERIFY_DIR"
   rm -rf /tmp/csf-verify-lint && mkdir -p /tmp/csf-verify-lint && cd /tmp/csf-verify-lint
   node "$VERIFY_DIR/bin/cli.js" init --non-interactive --profile balanced --yes
   node "$VERIFY_DIR/scripts/policy-lint.js" policy/security.yml
   ```
   - **Expected:** Exit 0. No schema errors.

4. **Intentionally break a policy to test error reporting:**
   ```bash
   cd "$VERIFY_DIR"
   rm -rf /tmp/csf-verify-lint-broken && mkdir -p /tmp/csf-verify-lint-broken && cd /tmp/csf-verify-lint-broken
   node "$VERIFY_DIR/bin/cli.js" init --non-interactive --profile balanced --yes
   echo "invalid_key: true" >> policy/security.yml
   node "$VERIFY_DIR/scripts/policy-lint.js" policy/security.yml 2>&1 | grep -q "schema" && echo "PASS: Schema error detected" || echo "FAIL: Error not caught"
   ```
   - **Expected:** Lint exits non-zero. Stderr mentions schema validation failure.

**Evidence to capture:**
- Exit code from `npm run lint:policy:ci`
- List of files linted (from stdout or script source)
- Any validation errors (should be none for baseline policies)
- For broken policy test: exact error message

## Gotchas

- Policy lint is **schema validation only**. It does not check if the policy makes sense (e.g., allows everything) or if controls are supported by a specific target. Use `build` or `capabilities` for target-specific validation.
- The `lint:policy:ci` script has a conditional: if `policy/security.yml` exists, it lints that; otherwise, it lints `policy/base.yml`. This is because `policy/security.yml` is .gitignored (user-local override).
- Baseline policies in the repo (`policy/base.yml`, profiles, archetypes) must always pass lint. If they don't, it's a bug.
- The linter checks schema version (v1 vs v2). Current main uses schema v2 (`version: 2` in YAML). If you have an old v1 policy, the linter may reject it. Use `migrate` command to upgrade.
- Policy lint runs as part of `test:ci` and `test:ci:rest`. A lint failure blocks the entire CI pipeline.
- The linter uses Ajv (JSON schema validator) under the hood. Errors are JSON schema error messages, which can be verbose. Look for the first error (usually the root cause).
