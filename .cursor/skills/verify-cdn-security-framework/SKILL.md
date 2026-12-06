---
name: verify-cdn-security-framework
description: "Verify CDN Security Framework behavior end-to-end: build, compile policies, run tests, and check security outputs. Use when validating changes to the CLI, policy compiler, edge runtime generators, or test harnesses."
---

# Verify CDN Security Framework

This skill drives the CDN Security Framework like a user does: install dependencies, build TypeScript, run the CLI on real policy examples, compile edge/WAF artifacts, execute test suites, and verify security outputs. Every command is runnable from the repo root.

## Prerequisites

Required before any verification:

- Node.js ≥ 20.17.0 (engines field in package.json)
- npm (Node's default package manager)
- Git (for `git rev-parse`)
- POSIX shell (`bash` or compatible)
- Cloudflare `workerd` runtime (for Cloudflare E2E tests, installed via devDependencies)

Environment variables:

```bash
export VERIFY_DIR="$(git rev-parse --show-toplevel)"
export CSF_SOURCE="$(git -C "$VERIFY_DIR" rev-parse HEAD)"
export GITHUB_RUN_ID="${GITHUB_RUN_ID:-local-$(date +%s)}"
export GITHUB_RUN_ATTEMPT="${GITHUB_RUN_ATTEMPT:-1}"
export EDGE_ADMIN_TOKEN="${EDGE_ADMIN_TOKEN:-ci-build-token-not-for-deploy}"
```

**EDGE_ADMIN_TOKEN** is required by `policy/base.yml` and must be set before any build, doctor, or test command. CI uses `ci-build-token-not-for-deploy` as a placeholder (see `.github/workflows/policy-lint.yml`). This token is baked into CloudFront Functions artifacts at build time (they cannot read env vars at runtime).

The repo root is `$(git rev-parse --show-toplevel)`. Never hardcode `/workspace` or any absolute path outside repo-root-relative commands.

## Launch

No persistent service. The framework is a build-time CLI and policy compiler. Each feature verification:

1. Installs dependencies: `npm ci` (once per checkout)
2. Builds TypeScript: `npm run build:ts` (or sets `CDN_SECURITY_TS_READY=1` after first build)
3. Runs the CLI or test harness: `node bin/cli.js <subcommand>` or `npm run <script>`

Ready state: `node bin/cli.js --version` exits 0 and prints a version string.

Teardown:
- Remove generated artifacts: `rm -rf dist/ reports/ doctor-report.json coverage/`
- Preserve test logs and evidence in `reports/` or `VERIFY_DIR/verify-results-$(date +%s)/`

## Doctor

Check the environment is ready:

```bash
cd "$VERIFY_DIR"
[ -f package.json ] || { echo "Not in repo root"; exit 1; }
[ -d .git ] || { echo "Not a git repo"; exit 1; }
node --version | grep -E '^v(2[0-9]|[3-9][0-9])\.' || { echo "Node < 20.17"; exit 1; }
npm --version || { echo "npm not found"; exit 1; }
[ -d node_modules ] || { echo "Run npm ci first"; exit 1; }
[ -x bin/cli.js ] || { echo "Run npm run build:ts first"; exit 1; }
node bin/cli.js --version || { echo "CLI broken"; exit 1; }
```

Exit 0 means ready. Exit non-zero prints the failure reason.

## Drive

The harness is the repo's own npm scripts and the generated CLI. All commands run from `$VERIFY_DIR`.

### TypeScript build

```bash
cd "$VERIFY_DIR"
npm run build:ts
```

Expected: Exit 0. Generated files appear in `bin/`, `lib/`, `parser/`, `validator/`, `emitter/`, `contract/`, `openapi/`, `scripts/`, and `source-analysis/`. The CLI at `bin/cli.js` is executable.

### Type checking

```bash
cd "$VERIFY_DIR"
npm run typecheck
```

Expected: Exit 0. No TypeScript errors.

### CLI init

```bash
cd "$VERIFY_DIR"
TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --profile balanced
# Verify files created
ls -la policy/security.yml policy/profiles/balanced.yml wrangler.toml
cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
```

Expected: Exit 0. Files `policy/security.yml` and `policy/profiles/balanced.yml` are created in the temporary directory (plus `wrangler.toml` for Cloudflare). The YAML is valid. Working tree remains clean.

### CLI build: Cloudflare target

```bash
cd "$VERIFY_DIR"
TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --profile balanced
node "$VERIFY_DIR/bin/cli.js" build --target cloudflare --policy policy/security.yml --out-dir dist --allow-waf-approximation
# Verify generated file
ls -lh dist/edge/cloudflare/index.ts
cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
```

Expected: Exit 0. Generated file `dist/edge/cloudflare/index.ts` exists in the temporary directory. It's valid TypeScript that exports a Cloudflare Workers `fetch` handler. Working tree remains clean.

**Note:** `--allow-waf-approximation` is required when the policy uses AWS-specific managed rules (e.g., `AWSManagedRulesKnownBadInputsRuleSet`) that have no exact Cloudflare equivalent. Without this flag, build exits 1 with WAF parity errors (fail-closed by design).

### CLI build: AWS CloudFront target

```bash
cd "$VERIFY_DIR"
TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
node "$VERIFY_DIR/bin/cli.js" init --platform aws --profile balanced
node "$VERIFY_DIR/bin/cli.js" build --target aws --policy policy/security.yml --out-dir dist
# Verify generated files
ls -lh dist/edge/viewer-request.js dist/edge/viewer-response.js dist/edge/origin-request.js
cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
```

Expected: Exit 0. Generated files in the temporary directory:
- `dist/edge/viewer-request.js` (CloudFront Functions format)
- `dist/edge/viewer-response.js`
- `dist/edge/origin-request.js` (Lambda@Edge format)

Working tree remains clean.

### Policy lint

```bash
cd "$VERIFY_DIR"
npm run lint:policy:ci
```

Expected: Exit 0. All baseline policies and profiles pass validation. No schema errors, no undeclared controls.

### Policy compilation (from base.yml)

```bash
cd "$VERIFY_DIR"
npm run build -- --policy policy/base.yml --out-dir dist
```

Expected: Exit 0. Edge artifacts in `dist/edge/`.

### Cloudflare WAF generation

```bash
cd "$VERIFY_DIR"
node scripts/compile-cloudflare.js
node scripts/compile-cloudflare-waf.js --policy policy/base.yml --out-dir dist --fail-on-waf-approximation
```

Expected: Exit 0. WAF ruleset JSON in `dist/waf/` or Cloudflare API-compatible format.

### OpenAPI inspection

```bash
cd "$VERIFY_DIR/examples/openapi"
node "$VERIFY_DIR/bin/cli.js" openapi inspect --input openapi.yaml
```

Expected: Exit 0. Text output on stdout describing endpoints, methods, auth, and policy candidates.

### Contract drift check

```bash
cd "$VERIFY_DIR"
npm run test:drift
```

Expected: Exit 0. No drift between OpenAPI specs and effective policy.

### Doctor command

```bash
cd "$VERIFY_DIR"
node bin/cli.js doctor --no-report
```

Expected: Exit 0. All environment checks pass. No missing deps, no version mismatches.

### Complete test suite

```bash
cd "$VERIFY_DIR"
npm run test:ci
```

Expected: Exit 0 when **all three components pass**:
1. `npm audit --audit-level=high` (no high/critical vulnerabilities)
2. `npm run build:ts` (TypeScript compilation)
3. `npm run test:ci:rest` (all component tests)

Component tests include: boundary checks, docs sync, policy lint, build, drift, determinism, security baseline, package smoke, coverage ≥80%.

**Note:** test:vitest has 32 expected failures in `test/contract/auth-cache-regression.test.ts` (bounded auth/cache model regression gate, opt-in feature). Vitest still exits 0 when overall pass rate is acceptable.

If npm audit fails (vulnerabilities in dependencies), `test:ci` exits non-zero before running component tests. See PR #1166 for audit vulnerability fixes.

### Cloudflare HTTP E2E

```bash
cd "$VERIFY_DIR"
npm run test:cloudflare-http-e2e
```

Expected: Exit 0. Native Cloudflare Workers `workerd` runtime tests pass. Verifies JWKS auth, request blocking, response headers.

### Unit tests

```bash
cd "$VERIFY_DIR"
npm run test:unit
```

Expected: Exit 0. All unit test harnesses pass: errors, value normalization, generated boundary, single-pack, release binding, compiler phases, compile, infra, schema lint, doctor, emit-waf, programmatic API, Cloudflare WAF parity, fingerprint candidates, policy I/O, OpenAPI benchmark, source-analysis benchmark.

### Runtime tests

```bash
cd "$VERIFY_DIR"
npm run test:runtime
```

Expected: Exit 0. Generated CloudFront Functions and Cloudflare Workers artifacts pass synthetic event playback.

### Vitest tests

```bash
cd "$VERIFY_DIR"
npm run test:vitest
```

Expected: Exit 0. All Vitest-based tests pass.

### Impact analysis

```bash
cd "$VERIFY_DIR"
npm run test:impact
```

Expected: Exit 0. Impact unit tests and impact runner unit tests pass.

### Release matrix tests

```bash
cd "$VERIFY_DIR"
npm run test:release-matrix
```

Expected: Exit 0. Release matrix unit tests and release matrix check pass. Validates supported Node versions and policy schema compatibility.

### Determinism check

```bash
cd "$VERIFY_DIR"
npm run test:determinism
```

Expected: Exit 0. Same input produces identical output across runs (bit-for-bit).

### Security baseline check

```bash
cd "$VERIFY_DIR"
npm run test:security-baseline
```

Expected: Exit 0. Generated artifacts meet minimum security thresholds.

### Fuzz tests

```bash
cd "$VERIFY_DIR"
npm run test:fuzz
```

Expected: Exit 0. Regex fuzz tests find no catastrophic backtracking or crashes.

### Edge container tests

```bash
cd "$VERIFY_DIR"
npm run test:edge-container
```

Expected: Exit 0. Simulated attack payloads are blocked or normalized by generated edge code.

### Cloudflare integration tests

```bash
cd "$VERIFY_DIR"
npm run test:cloudflare-integration
```

Expected: Exit 0. Integration tests with Cloudflare-specific features pass.

## Evidence

Capture for each feature verification:

- **Command:** The exact command run
- **Exit code:** 0 for pass, non-zero for fail
- **stdout/stderr:** Captured to `$VERIFY_DIR/verify-results-<timestamp>/<feature-id>.log`
- **Generated artifacts:** List files created in `dist/`, `reports/`, or example directories
- **Security outputs:** For policy compilation, capture a snippet of the generated edge code (first 50 lines) and confirm required security headers or blocks are present

Proof standards:
- Exercise the real CLI and npm scripts, not test-only entry points
- Verify generated artifacts are syntactically valid (parse TypeScript/JavaScript, validate JSON schemas)
- Check security outputs contain expected controls (e.g., `X-Frame-Options`, `Content-Security-Policy` in Cloudflare Workers, path normalization in CloudFront Functions)
- For E2E tests, confirm the runtime (workerd or Node) actually executes the artifact
- Never mock the CLI, policy parser, or compiler core

Mocks only where a production boundary already isolates an external system (GitHub API, Cloudflare API).

## Cleanup

After verification:

```bash
cd "$VERIFY_DIR"
rm -rf dist/ reports/ doctor-report.json coverage/
# Clean up temporary directories created during verification
# (init/build outputs are already in /tmp and will be auto-cleaned)
# Preserve evidence:
# mkdir -p verify-results-$(date +%s)
# mv *.log verify-results-$(date +%s)/
```

**Working tree cleanliness:**

Before and after each feature verification, run:

```bash
cd "$VERIFY_DIR"
git status --porcelain
```

Expected: Empty output. All `init` and `build` commands output to temporary directories (created with `mktemp -d`) outside `$VERIFY_DIR`. The working tree must remain clean.

Never remove:
- `node_modules/` (reused across features)
- `bin/`, `lib/`, `scripts/` (generated TypeScript outputs, cleaned by `git clean`)
- Verification evidence logs

## Helpers

No external scripts. All commands use the repo's own npm scripts and CLI.

## Feature map

See `features/README.md` for the index and `features/*.md` for per-feature recipes.
