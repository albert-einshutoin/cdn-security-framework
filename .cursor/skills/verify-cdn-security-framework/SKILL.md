---
name: verify-cdn-security-framework
description: Verify the CDN Security Framework CLI end to end. Build it, scaffold and lint policies, compile AWS and Cloudflare edge code and run it against synthetic requests, run doctor, OpenAPI and contract drift, check determinism, and run the repo's npm test suites. Use when validating changes to the CLI, policy compiler, edge templates, or test harnesses.
---

# Verify CDN Security Framework

This skill drives the CLI (`bin/cli.js`) and the repo's npm scripts the way a user does. Each feature has one script under `scripts/` that prints a `PASS:` or `FAIL:` line per check and ends with `SUMMARY: N pass, N fail, 0 skip`. The exit code is 0 when nothing failed and 1 otherwise. The product is the source of truth. When a script and the product disagree, investigate, and fix the script if the product behavior is intended.

## Launch

The framework is a build-time CLI. There is no service to keep running.

**Prerequisites**

- Node.js `^22.12.0 || ^24.0.0 || >=26.0.0` for development and verification, npm, git, bash. This is the `engines` range of the locked `vitest`, which `npm run test:ci` needs. It is separate from the published package's consumer range (`engines` in package.json, `>=20.17.0`), which the product's `doctor` command checks and the `package-consumer` CI rows cover.
- npm registry access for `npm ci`, `npm run test:ci` and `npm run test:release-matrix`. `test:ci` starts with `npm audit --audit-level=high`, and both suites run `test:package`, which installs the packed tarball with `npm install`. Without the registry those two suites fail and `verify-suites.sh` says `npm could not reach the npm registry`. Every other check runs offline. `workerd`, `esbuild`, `typescript` and `js-yaml` come from `node_modules`.

**Set up a run** (from the repository root):

```bash
cd "$(git rev-parse --show-toplevel)"
export VERIFY_DIR="${VERIFY_DIR:-$(mktemp -d /tmp/csf-verify.XXXXXX)}"
mkdir -p "$VERIFY_DIR/tmp"
export EDGE_ADMIN_TOKEN="${EDGE_ADMIN_TOKEN:-ci-build-token-not-for-deploy}"
TMPDIR="$VERIFY_DIR/tmp" npm ci         # first time only; also runs build:ts
```

`policy/base.yml` gates `/admin`, `/docs` and `/swagger` with header `x-edge-token`, compared with `EDGE_ADMIN_TOKEN`. `build` and `doctor` fail when it is unset. CloudFront Functions cannot read env vars, so the value is baked into the generated `viewer-request.js`. The placeholder is the one CI uses (`.github/workflows/policy-lint.yml`). Never deploy it.

`VERIFY_DIR` is a scratch directory outside the repository. Each script puts its outputs in `$VERIFY_DIR/outputs/<feature>/` and empties that directory first. Temp files from npm, Node and the repository's tests go to `$VERIFY_DIR/tmp`. `scripts/lib/harness.sh` sets `TMPDIR` there inside each script, and the `npm ci` line and the Doctor block set it for their own commands. Your shell's `TMPDIR` never changes, so it stays valid after Cleanup deletes `VERIFY_DIR`.

## Doctor

Checks before a run. They change no tracked file. `doctor` creates `dist/edge/` and `dist/infra/` when they are missing, because its writability probe makes them and deletes only its probe file.

```bash
(
export TMPDIR="$VERIFY_DIR/tmp"                   # this subshell only
node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit((a===22&&b>=12)||a===24||a>=26?0:1)' && echo node-ok   # dev range, see Prerequisites
git rev-parse --show-toplevel                     # works in clones and worktrees
[ -d node_modules ] && echo deps-ok
node bin/cli.js --version                         # same as package.json "version"
node bin/cli.js doctor --no-report | tail -1
)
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
rm -rf "$VERIFY_DIR"; unset VERIFY_DIR
git status --porcelain     # expect no output
```

`rm -rf "$VERIFY_DIR"` also removes the temp writes, because every step runs with `TMPDIR` inside it. Your shell's own `TMPDIR` was never changed, so nothing points at the deleted directory. The skill guarantees three things:

- Tracked files stay unchanged, so `git status --porcelain` is empty after a run.
- Other repository writes are gitignored. A traced run added `dist/` (its `dist/edge/viewer-request.js` has `EDGE_ADMIN_TOKEN` baked in), `coverage/`, `reports/`, `.tsbuildinfo` and `node_modules/.vite/`, and rewrites the `tsc` output that `npm ci` created. `doctor` creates `dist/edge/` and `dist/infra/` when they are missing.
- Temp writes from programs that honor `TMPDIR` (npm, Node and the repository's tests do) go under `$VERIFY_DIR/tmp`, not the system temp directory.

The skill does not control caches and logs that tools keep in the home directory, such as npm's cache under `~/.npm`.

To remove those repository paths:

```bash
git clean -fdX -- .tsbuildinfo dist coverage reports
rm -rf node_modules/.vite
```

Do not pass `node_modules/...` to `git clean -X`, because it deletes all of `node_modules`. Keep `bin/` and `lib/`, since the CLI runs from them. No processes stay running.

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
- **`... leave(s) the working tree clean` FAILs listing files you changed**: the clean-tree checks compare against `HEAD`, so any uncommitted edit, including one to this skill, fails them. Commit or set the edit aside before driving.
- **`VERIFY_DIR` inside the repository or under an outer project tree**: `VERIFY_DIR` must sit outside the checkout under test (see [Test suites](./features/test-suites.md#gotchas)), because `harness.sh` sets `TMPDIR="$VERIFY_DIR/tmp"` and several tests assume `os.tmpdir()` is not inside a Git repository, `package.json` tree or hoisted `node_modules/`.
- **npm 11 skips install scripts for `esbuild`, `fsevents`, `workerd`**: the packages still work (`npx workerd --version`). No action needed.
