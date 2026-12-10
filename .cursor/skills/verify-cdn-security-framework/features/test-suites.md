# Test suites

The repository's own npm suites are the deepest checks. `npm run test:ci` is the complete validation from AGENTS.md: `npm audit --audit-level=high`, `build:ts`, then `test:ci:rest` (generated-boundary and docs checks, policy lint, build, Cloudflare compile with WAF parity, doctor, drift, determinism, security baseline, package checks and coverage). The other suites cover unit harnesses, runtime playback, Vitest, impact analysis, the release matrix, fuzzing and attack payloads.

## Sub-features

`verify-suites.sh` runs `npm run build` before each suite, because several suites read `dist/edge/*.js` and a suite such as `test:ci` can leave it built with another token. It runs these in order and checks that each exits 0 and leaves `git status --porcelain` empty:

`test:ci`, `test:cloudflare-http-e2e`, `test:unit`, `test:runtime`, `test:vitest`, `test:impact`, `test:release-matrix`, `test:determinism`, `test:security-baseline`, `test:fuzz`, `test:edge-container`, `test:cloudflare-integration`

For `test:vitest` it also reads the `Tests N passed (N)` line and FAILs if it reports any failed test.

## User entry points

- `npm run <suite>` from the repository root

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-suites.sh; echo "exit=$?"
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-suites.sh test:fuzz test:runtime   # subset
```

Expected output (exit 0, durations vary):

```
PASS: npm run build writes dist/edge/viewer-request.js with EDGE_ADMIN_TOKEN
PASS: npm run test:ci exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:cloudflare-http-e2e exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:unit exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:runtime exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:vitest exits 0 and leaves the tree clean (<n>s)
PASS: vitest reports no failed tests ( Tests 1187 passed (1187))
PASS: npm run test:impact exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:release-matrix exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:determinism exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:security-baseline exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:fuzz exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:edge-container exits 0 and leaves the tree clean (<n>s)
PASS: npm run test:cloudflare-integration exits 0 and leaves the tree clean (<n>s)
SUMMARY: 14 pass, 0 fail, 0 skip
```

## Known failures

None. On main `d627ef2`, all 12 suites passed in about 5 minutes, `npm run test:vitest` reported `Test Files 60 passed (60)` and `Tests 1187 passed (1187)`, and `npm run test:ci` exited 0 (measured 2026-12-08).

## Gotchas

- `test:ci` starts with `npm audit --audit-level=high`, which needs the npm registry. A new high advisory fails it before any test runs, and the log shows the advisory.
- `test:ci` and `test:release-matrix` run `test:package`, which `npm install`s the packed tarball and fetches its dependencies from the registry. With the registry unreachable, the script FAILs those two suites with `npm could not reach the npm registry; <suite> needs registry access`. The other ten suites run offline.
- Do not run suites or builds in the same checkout at the same time. Each rebuilds `bin/` and the others can see a missing `bin/cli.js`.
- `test:runtime` reads `dist/edge/viewer-request.js` and sends `$EDGE_ADMIN_TOKEN` as `x-edge-token`. Without `dist/` it fails with `Could not read dist/edge/viewer-request.js. Run: npm run build`. After `npm run test:ci` in the same checkout, `dist/` holds `edge-container-test-token` and `test:runtime` reports `Total: 10 failed out of 76 tests` (401 on `/admin`, `/docs`, `/swagger`). The script rebuilds before each suite for this reason. Run `npm run build` first when you run `test:runtime` by hand.
- Logs are in `$VERIFY_DIR/outputs/suites/<suite>.log` (`:` replaced by `_`).
