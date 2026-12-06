# Contract Drift

Detect mismatches between OpenAPI/Swagger API contracts and the enforced CDN security policy. Helps identify when API changes are not reflected in security rules, or vice versa.

## Sub-features

- **contract-drift-check** — Automated drift detection
- **openapi-policy-compare** — Compare OpenAPI endpoints with policy routes
- **method-mismatch** — Detect allowed methods that differ between contract and policy
- **auth-mismatch** — Detect authentication scheme differences

## How to get to it (user POV)

From CLI help:
- `node bin/cli.js contract --help`
- `node bin/cli.js contract drift --openapi <spec> --policy <policy>`

From package.json scripts:
- `"test:drift": "npm run build:ts && node scripts/check-drift.js"`

From AGENTS.md:
- Part of `test:ci:rest` pipeline

## Driving it

**Preconditions:**
- TypeScript built: `scripts/check-drift.js` exists
- OpenAPI spec exists: `examples/openapi/openapi.yaml` or custom
- Policy exists: `policy/base.yml` or custom

**Commands:**

1. **Run drift test suite:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:drift
   ```
   - **Expected:** Exit 0. No drift detected in baseline examples.
   - **Test procedure (inferred):**
     - Load baseline OpenAPI specs and policies
     - Compare endpoint paths, methods, auth schemes
     - Report any mismatches

2. **Check drift between specific OpenAPI and policy:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js contract --openapi examples/openapi/openapi.yaml --policy policy/base.yml
   ```
   - **Expected:** Exit code 0 = no drift, non-zero = drift found. JSON output describes mismatches.

3. **Intentionally introduce drift:**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   # Create a policy that allows only GET
   cat > policy.yml <<'EOF'
   version: 2
   routes:
     - path: /api/*
       methods: [GET]
   EOF
   # Create an OpenAPI spec that includes POST
   cat > openapi.yml <<'EOF'
   openapi: 3.0.0
   info:
     title: Test API
     version: 1.0.0
   paths:
     /api/users:
       get: {}
       post: {}
   EOF
   # Check drift
   node "$VERIFY_DIR/bin/cli.js" contract --openapi openapi.yml --policy policy.yml 2>&1 | grep -q "drift" && echo "PASS: Drift detected" || echo "FAIL: Drift not detected"
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Drift command exits non-zero and reports POST method is in OpenAPI but not allowed by policy. Working tree clean.

**Evidence to capture:**
- Exit code from `npm run test:drift`
- Drift report output (JSON or text)
- List of mismatches found (endpoint, method, auth scheme)
- For intentional drift test: exact error message

## Gotchas

- Drift detection compares **declared API contract** (OpenAPI spec) with **enforced security policy** (CDN policy). Neither is proof of runtime behavior. Actual app code may differ from both.
- Drift is **not automatically a bug**. Sometimes the policy is intentionally stricter than the API (e.g., policy blocks all POST even though OpenAPI documents POST endpoints). The framework reports drift; the user decides if it's acceptable.
- OpenAPI specs may be **outdated or incomplete**. Drift detection assumes the spec is current. If the spec is wrong, drift reports are misleading.
- The framework does not parse application source code (except for experimental NestJS source analysis). Drift detection is **contract-only**, not code-level.
- Drift detection only supports **local refs** in OpenAPI specs. External $ref are not resolved. This is a known limitation.
- Some policy controls have no OpenAPI equivalent (e.g., response DLP, rate limiting). Drift detection only compares **overlapping concepts** (paths, methods, auth).
- Drift output may be JSON, SARIF, or text depending on flags. For CI integration, use JSON or SARIF.
- Main's CI is currently failing. If drift tests fail, record the error but do not fix product code (per user instructions).
