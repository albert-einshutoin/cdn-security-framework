# Build

`npm run build:ts` compiles the TypeScript in `src/` into the gitignored JavaScript that the CLI and every npm script run (`bin/`, `lib/`, `scripts/*.js` and others). `bin/cli.js` is made executable and prints the package version.

## Sub-features

- `build-ts`: a clean compile with `CDN_SECURITY_TS_READY` unset
- `typecheck`: `tsc --noEmit` passes
- `cli-entry`: `./bin/cli.js --version` runs directly (executable bit and shebang) and prints the `package.json` version

## User entry points

- `npm run build:ts` (also run by `npm ci` through `prepare`)
- `npm run typecheck`
- `CDN_SECURITY_TS_READY=1` makes `build:ts` exit 0 without compiling. Only `test:ci` sets it, after its own build, so the nested `build:ts` calls in `test:ci:rest` skip.

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-build.sh; echo "exit=$?"
```

Expected output (exit 0):

```
PASS: npm run build:ts exits 0
PASS: npm run typecheck exits 0
PASS: ./bin/cli.js --version runs directly and prints the package.json version
PASS: build leaves the working tree clean
SUMMARY: 4 pass, 0 fail, 0 skip
```

## Gotchas

- Do not edit generated JavaScript. TypeScript under `src/` is authoritative.
- A stale exported `CDN_SECURITY_TS_READY=1` skips the compile. The script unsets it for its build.
