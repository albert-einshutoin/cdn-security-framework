---
name: verify-cdn-security-framework
description: Verify the CDN Security Framework CLI end to end. Build it, scaffold and lint policies, compile AWS and Cloudflare edge code and run it against synthetic requests, run doctor, OpenAPI and contract drift, check determinism, and run the repo's npm test suites. Use when validating changes to the CLI, policy compiler, edge templates, or test harnesses.
---

# Verify CDN Security Framework

This skill drives the CLI (`bin/cli.js`) and the repo's npm scripts the way a user does. Each feature has one script under `scripts/` that prints a `PASS:` or `FAIL:` line per check and ends with `SUMMARY: N pass, N fail, 0 skip`. The exit code is 0 when nothing failed and 1 otherwise. The product is the source of truth. When a script and the product disagree, investigate, and fix the script if the product behavior is intended.

## Launch

The framework is a build-time CLI. There is no service to keep running.

**Prerequisites**

- Node.js 20.17.0 or newer (`engines` in package.json), npm, git, bash
- npm registry access for `npm ci`, `npm run test:ci` and `npm run test:release-matrix`. `test:ci` starts with `npm audit --audit-level=high`, and both suites run `test:package`, which installs the packed tarball with `npm install`. Without the registry those two suites fail and `verify-suites.sh` says `npm could not reach the npm registry`. Every other check runs offline. `workerd`, `esbuild`, `typescript` and `js-yaml` come from `node_modules`.

**Set up a run** (from the repository root):

```bash
cd "$(git rev-parse --show-toplevel)"
npm ci                                  # first time only; also runs build:ts
export EDGE_ADMIN_TOKEN="${EDGE_ADMIN_TOKEN:-ci-build-token-not-for-deploy}"
export VERIFY_DIR="${VERIFY_DIR:-$(mktemp -d /tmp/csf-verify.XXXXXX)}"
```

`policy/base.yml` gates `/admin`, `/docs` and `/swagger` with header `x-edge-token`, compared with `EDGE_ADMIN_TOKEN`. `build` and `doctor` fail when it is unset. CloudFront Functions cannot read env vars, so the value is baked into the generated `viewer-request.js`. The placeholder is the one CI uses (`.github/workflows/policy-lint.yml`). Never deploy it.

`VERIFY_DIR` is a scratch directory outside the repository. Each script puts its outputs in `$VERIFY_DIR/outputs/<feature>/` and empties that directory first. Some steps also write gitignored paths inside the repository and entries in the system temp directory. Cleanup lists every such write.

## Doctor

Checks before a run. They change no tracked file. `doctor` creates `dist/edge/` and `dist/infra/` when they are missing, because its writability probe makes them and deletes only its probe file.

```bash
node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>20||(a===20&&b>=17)?0:1)' && echo node-ok
git rev-parse --show-toplevel                     # works in clones and worktrees
[ -d node_modules ] && echo deps-ok
node bin/cli.js --version                         # same as package.json "version"
node bin/cli.js doctor --no-report | tail -1
```

Expected: `node-ok`, the repo path, `deps-ok`, the package version (for example `2.0.0-rc.0`), and `[doctor] all checks passed.` If `bin/cli.js` is missing, run `npm run build:ts`.

## Drive

Run each feature script from the repository root with `VERIFY_DIR` and `EDGE_ADMIN_TOKEN` exported:

```bash
S=.cursor/skills/verify-cdn-security-framework/scripts
bash $S/verify-build.sh;       echo "exit=$?"
bash $S/verify-init.sh;        echo "exit=$?"
bash $S/verify-lint.sh;        echo "exit=$?"
bash $S/verify-edge-build.sh;  echo "exit=$?"
bash $S/verify-doctor.sh;      echo "exit=$?"
bash $S/verify-openapi.sh;     echo "exit=$?"
bash $S/verify-determinism.sh; echo "exit=$?"
bash $S/verify-suites.sh;      echo "exit=$?"   # about 6 minutes; pass suite names for a subset
```

To keep evidence, tee each run: `bash $S/verify-edge-build.sh | tee "$VERIFY_DIR/evidence-edge-build.txt"`.

**Entry points used**

- CLI: `--version`, `init`, `build --target aws|cloudflare`, `doctor`, `openapi inspect`, `openapi generate-policy`, `contract diff`
- Scripts: `scripts/policy-lint.js <policy>`, `npm run build:ts|typecheck|lint:policy:ci|test:*`
- Generated code: `viewer-request.js` and `viewer-response.js` run in a `vm` context with CloudFront event objects. `edge/cloudflare/index.ts` is transpiled with esbuild and called as `worker.fetch(request, env)` with a stubbed origin `fetch`, the same way `scripts/cloudflare-runtime-tests.js` does it.

**Exit codes the scripts assert**

| Command | Exit | When |
|---|---|---|
| `init` | 1 | `policy/security.yml` already exists and no `--force` |
| `scripts/policy-lint.js` | 1 | schema violation (`Schema validation failed: ...`) |
| `build --target cloudflare` | 1 | approximate WAF mapping without `--allow-waf-approximation` |
| `doctor` | 1 | any failing check, such as an unset `EDGE_ADMIN_TOKEN` |
| `contract diff` | 1 | findings at or above `--fail-on` (default `error`) |
| `contract diff` | 2 | usage or input error, such as a missing `--target` |

## Evidence

- Script output (PASS/FAIL lines and `SUMMARY:`) and exit code for each feature
- `$VERIFY_DIR/outputs/<feature>/*.stdout|*.stderr` for every CLI call, and generated artifacts under the same directory
- `$VERIFY_DIR/outputs/suites/<suite>.log` for each npm suite

Report each feature as PASS (all checks pass) or FAIL (any FAIL line, with its reason line). Never report a check as passing that the script did not print as PASS.

## Cleanup

```bash
rm -rf "$VERIFY_DIR"
git status --porcelain     # expect no output
```

Cleanup removes only `$VERIFY_DIR`. A traced run on a fresh clone found these other writes. All repository paths are gitignored, so `git status --porcelain` stays empty.

- `doctor` (the Doctor block and `verify-doctor.sh`) creates `dist/edge/` and `dist/infra/` when they are missing.
- `verify-build.sh`, `verify-lint.sh` and every suite rewrite the `tsc` output that `npm ci` created (`bin/`, `lib/`, `scripts/` and the other compiled directories). `verify-build.sh` adds `.tsbuildinfo`.
- `verify-suites.sh` writes `dist/` before each suite. Its `dist/edge/viewer-request.js` has `EDGE_ADMIN_TOKEN` baked in. `test:ci` adds `coverage/`. `test:ci`, `test:release-matrix`, `test:cloudflare-http-e2e` and `test:determinism` write JSON into `reports/`, and `test:vitest` creates it empty. `test:ci` and `test:vitest` add `node_modules/.vite/vitest/`.
- The suites leave entries in the system temp directory, named `cdn-security-diff-*`, `cf-runtime-*`, `contract-*`, `doctor-unit-*`, `finding-exceptions-*`, `impact-*` and `*-policy-contract-diff-*.yml`. The repository's own tests create them and do not remove them, so they pile up across runs.
- `verify-init.sh`, `verify-edge-build.sh`, `verify-openapi.sh` and `verify-determinism.sh` write only under `$VERIFY_DIR`.

To remove the added repository paths, run `git clean -fdX -- .tsbuildinfo dist coverage reports` and `rm -rf node_modules/.vite`. Do not pass `node_modules/...` to `git clean -X`, because it deletes all of `node_modules`. Keep `bin/` and `lib/`, since the CLI runs from them. To list the temp entries, run:

```bash
find "$(node -p 'require("os").tmpdir()')" -maxdepth 1 \( -name 'cdn-security-diff-*' -o -name 'cf-runtime-*' -o -name 'contract-*' -o -name 'doctor-unit-*' -o -name 'finding-exceptions-*' -o -name 'impact-*' -o -name '*-policy-contract-diff-*.yml' \) -print
```

Check the list, then remove the entries if nothing else on the machine uses those names. No processes stay running.

## Helpers

- `scripts/lib/harness.sh` handles `VERIFY_DIR` and repo-root checks, `feature_dir`, `run` (captures exit code, stdout, stderr), `result`, `absorb` (counts PASS/FAIL lines from a child, so a crash counts as FAIL), `porcelain_clean` and `summary`.
- `scripts/lib/edge-probe.sh` runs generated AWS or Cloudflare edge code against synthetic requests.
- `scripts/verify-*.sh` is one script per feature.

## Feature map

See [features/README.md](./features/README.md):

- [Build](./features/build.md)
- [CLI init](./features/cli-init.md)
- [Policy lint](./features/policy-lint.md)
- [Edge build](./features/edge-build.md)
- [Doctor](./features/doctor.md)
- [OpenAPI and contract drift](./features/openapi-contract.md)
- [Determinism](./features/determinism.md)
- [Test suites](./features/test-suites.md)

## Common issues

- **`VERIFY_DIR is not set`** or **`EDGE_ADMIN_TOKEN is not set`**: export both (see Launch).
- **`run from the repository root after npm run build:ts`**: `cd "$(git rev-parse --show-toplevel)"`, then build.
- **`--out` / input path outside the workspace**: `openapi` and `contract` only accept paths inside `--workspace-root` (default `.`). The script copies the example into its output directory and runs there.
- **`Cannot find module .../bin/cli.js` inside a suite**: something removed the build output during the run. Do not run two suites or a build in the same checkout at once.
- **npm 11 skips install scripts for `esbuild`, `fsevents`, `workerd`**: the packages still work (`npx workerd --version`). No action needed.
