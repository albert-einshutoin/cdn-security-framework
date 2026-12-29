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
PASS: vitest reports no failed tests ( Tests 1217 passed (1217))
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

None. On main `1b00a6cf`, all 12 suites passed in about 7 minutes, `npm run test:vitest` reported `Test Files 62 passed (62)` and `Tests 1217 passed (1217)`, and `npm run test:ci` exited 0 (measured 2026-12-29).

## Gotchas

- `VERIFY_DIR` must be outside the repository under test and not under an ancestor directory with `.git`, `package.json` or `node_modules/`. `harness.sh` sets `TMPDIR="$VERIFY_DIR/tmp"`, so a `VERIFY_DIR` inside the checkout dirties `git status --porcelain`, makes `generated-boundary-unit-tests.js` (`test:unit`, `test:ci`) find the checkout's `.git` instead of `INVENTORY_ERROR`, and makes `cloudflare-http-e2e-tests.js` (`test:cloudflare-http-e2e`, `test:ci`) classify its `os.tmpdir()` fixture policy under `repo/` instead of `fixture/` (`Compiler must actually read its declared Policy`). When running from a nested clone inside another project tree, export `GIT_CEILING_DIRECTORIES="$VERIFY_DIR"` so Git does not walk up to the outer `.git`, avoid any outer hoisted `node_modules/` above `$VERIFY_DIR` (`typescript-project-loader.test.ts` rejects it with `TS_PROJECT_PATH_OUTSIDE_ROOT`), and place `{}` in `$VERIFY_DIR/package.json` if an outer `package.json` without `node_modules/` sits above `$VERIFY_DIR` (otherwise `npm ls` inside `doctor` / `readiness` temp fixtures fails `npm_dependencies`).
- `test:ci` starts with `npm audit --audit-level=high`, which needs the npm registry. A new high advisory fails it before any test runs, and the log shows the advisory.
- `test:ci` and `test:release-matrix` run `test:package`, which `npm install`s the packed tarball and fetches its dependencies from the registry. With the registry unreachable, the script FAILs those two suites with `npm could not reach the npm registry; <suite> needs registry access`. The other ten suites run offline.
- Do not run suites or builds in the same checkout at the same time. Each rebuilds `bin/` and the others can see a missing `bin/cli.js`.
- `test:runtime` reads `dist/edge/viewer-request.js` and sends `$EDGE_ADMIN_TOKEN` as `x-edge-token`. Without `dist/` it fails with `Could not read dist/edge/viewer-request.js. Run: npm run build`. After `npm run test:ci` in the same checkout, `dist/` holds `edge-container-test-token` and `test:runtime` reports `Total: 10 failed out of 76 tests` (401 on `/admin`, `/docs`, `/swagger`). The script rebuilds before each suite for this reason. Run `npm run build` first when you run `test:runtime` by hand.
- Logs are in `$VERIFY_DIR/outputs/suites/<suite>.log` (`:` replaced by `_`).
