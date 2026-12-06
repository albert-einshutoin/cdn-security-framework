# TypeScript Build

Build the TypeScript sources in `src/` to executable JavaScript in `bin/`, `lib/`, `scripts/`, and other output directories. This is the first step before any CLI or test harness can run.

## Sub-features

- **typescript-build** — Compile `src/**/*.ts` to JavaScript with type definitions
- **cli-executable** — Ensure `bin/cli.js` is marked executable and runs
- **incremental-skip** — Skip rebuild when `CDN_SECURITY_TS_READY=1` is set

## How to get to it (user POV)

From the repository README or AGENTS.md:
- Run `npm run build:ts` to build TypeScript
- Or set `CDN_SECURITY_TS_READY=1` after first build to skip
- Required before any `node bin/cli.js` or `npm run test:*` command

From package.json scripts:
- `"build:ts": "node -e \"if(process.env.CDN_SECURITY_TS_READY==='1')process.exit(0); ...\"`
- Called automatically in `prepare` hook when running `npm ci`

## Driving it

**Preconditions:**
- Working directory: `$VERIFY_DIR` (repo root)
- `node_modules/` exists (run `npm ci` first)
- TypeScript sources in `src/` are unmodified since last build, or this is the first build

**Commands:**

1. **Clean build:**
   ```bash
   cd "$VERIFY_DIR"
   npm run build:ts
   ```
   - **Expected:** Exit 0. No TypeScript errors.
   - **Generated files:** `bin/cli.js`, `bin/cli.d.ts`, `bin/analyze.js`, `bin/analyze.d.ts`, `bin/cloudflare-events.js`, `bin/cloudflare-events.d.ts`, `bin/readiness-output.js`, `bin/readiness-output.d.ts`, `bin/commands/*.js`, `bin/commands/*.d.ts`, `lib/**/*.js`, `lib/**/*.d.ts`, `parser/**/*.js`, `parser/**/*.d.ts`, `validator/**/*.js`, `validator/**/*.d.ts`, `emitter/**/*.js`, `emitter/**/*.d.ts`, `contract/**/*.js`, `contract/**/*.d.ts`, `openapi/**/*.js`, `openapi/**/*.d.ts`, `source-analysis/**/*.js`, `source-analysis/**/*.d.ts`, `scripts/**/*.js`, `scripts/**/*.d.ts`, `scripts/lib/**/*.js`, `scripts/lib/**/*.d.ts`
   - **Verification:** `node bin/cli.js --version` exits 0 and prints a version string (e.g., `2.0.0-rc.0`)

2. **CLI executable check:**
   ```bash
   cd "$VERIFY_DIR"
   [ -x bin/cli.js ] && echo "PASS: CLI is executable" || echo "FAIL: CLI not executable"
   ```
   - **Expected:** Prints `PASS: CLI is executable`

3. **Skip rebuild with CDN_SECURITY_TS_READY:**
   ```bash
   cd "$VERIFY_DIR"
   export CDN_SECURITY_TS_READY=1
   npm run build:ts
   ```
   - **Expected:** Exit 0 immediately. No TypeScript compilation runs. Existing `bin/cli.js` is unchanged (check mtime or inode).

**Evidence to capture:**
- Exit code and stderr from `npm run build:ts`
- Output of `node bin/cli.js --version`
- File count in generated directories: `ls bin/*.js lib/*.js scripts/*.js | wc -l` (expect > 50 files)
- First 20 lines of `bin/cli.js` to confirm it's a Node.js script with shebang

## Gotchas

- If `npm ci` skipped devDependencies, TypeScript won't be installed. The build script uses `npx tsc` which may try to install a wrong `tsc` package. Solution: Ensure `typescript` is in `devDependencies` and `npm ci` ran without `--omit=dev`.
- If the build fails with `Cannot find module 'typescript'`, run `npm ci` again.
- The build outputs to directories listed in `.gitignore` (`/bin/*.js`, `/lib/`, `/scripts/*.js`, etc.). These are safe to delete with `git clean -fdx`.
- The prepare hook runs `npm run build:ts` automatically during `npm ci`, so the first build is usually free.
- If you see "This is not the tsc command you are looking for", it means `npx tsc` installed the wrong package. Use `npx --yes typescript@latest tsc` or rely on the local `node_modules/.bin/tsc`.
