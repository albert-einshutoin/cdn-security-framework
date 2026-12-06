# CDN Security Framework verification map

This directory is the maintained source for verifying user-facing behavior of the CDN Security Framework. Read the index before running verification, then use the matching feature file as the recipe.

## Baseline preconditions

- Working directory: `$(git rev-parse --show-toplevel)`
- Node.js ≥ 20.17.0
- Dependencies installed: `npm ci` completed successfully
- TypeScript built: `npm run build:ts` completed, `bin/cli.js` is executable
- Environment variables set:
  ```bash
  export VERIFY_DIR="$(git rev-parse --show-toplevel)"
  export CSF_SOURCE="$(git -C "$VERIFY_DIR" rev-parse HEAD)"
  export GITHUB_RUN_ID="${GITHUB_RUN_ID:-local-$(date +%s)}"
  export GITHUB_RUN_ATTEMPT="${GITHUB_RUN_ATTEMPT:-1}"
  ```
- Never hardcode absolute paths outside `$VERIFY_DIR`

## Driving conventions

- Start every recipe from the baseline state unless preconditions say otherwise
- All commands run from `$VERIFY_DIR` (repo root)
- Exit code 0 means pass, non-zero means fail
- Capture stdout, stderr, and exit code for every command
- Preserve generated artifacts until evidence is captured
- Run cleanup between features to avoid state leakage

## Proof and skip reporting

- Capture the command invocation, exit code, and key output lines
- For generated code, verify syntax validity and presence of expected security controls
- For test suites, report pass/fail and any test failures
- Record the feature ID with every evidence artifact
- Report unreachable features with the attempted command and unmet precondition
- Do not claim a feature verified if its prerequisites failed

## Feature entry contract

Each feature file uses exactly these H2 sections:

1. **Sub-features** — short IDs with one-line descriptions
2. **How to get to it (user POV)** — entry points from docs, CLI help, or workflow
3. **Driving it** — exact commands and expected results
4. **Gotchas** — traps that waste or invalidate verification

## Features

Core user workflows:

- [TypeScript Build](./typescript-build.md) — Build TypeScript sources to executable JavaScript
- [CLI Init](./cli-init.md) — Scaffold policy files from profiles or archetypes
- [Policy Compilation: Cloudflare](./policy-compile-cloudflare.md) — Generate Cloudflare Workers edge code
- [Policy Compilation: AWS CloudFront](./policy-compile-cloudfront.md) — Generate CloudFront Functions and Lambda@Edge code
- [Policy Lint](./policy-lint.md) — Validate policy YAML against schema and detect errors
- [OpenAPI Integration](./openapi-integration.md) — Inspect OpenAPI specs and detect policy drift
- [Complete Validation](./complete-validation.md) — Run the full CI test suite (`test:ci`)
- [Cloudflare HTTP E2E](./cloudflare-http-e2e.md) — Native workerd runtime tests with JWKS auth
- [Doctor Check](./doctor-check.md) — Environment diagnostics and dependency validation
- [Security Baseline](./security-baseline.md) — Verify generated artifacts meet minimum security standards

Additional capabilities:

- [Contract Drift](./contract-drift.md) — Detect mismatches between OpenAPI and policy
- [Determinism](./determinism.md) — Verify bit-for-bit reproducible builds
- [Runtime Tests](./runtime-tests.md) — Synthetic event playback for generated edge code
- [Unit Tests](./unit-tests.md) — All unit test harnesses (errors, boundaries, single-pack, etc.)
- [Fuzz Tests](./fuzz-tests.md) — Regex fuzz tests for catastrophic backtracking
- [Edge Container Attack Tests](./edge-container-attack-tests.md) — Simulated attack payload blocking

## Maintenance

When the CLI or policy schema changes:
1. Update the affected feature file with new commands or expected outputs
2. Re-run verification for that feature
3. Update this README if entry points or preconditions change
