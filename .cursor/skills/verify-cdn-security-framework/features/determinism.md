# Determinism

Verify that the policy compiler produces bit-for-bit identical output when given the same input. This ensures reproducible builds and trustworthy CI/CD pipelines.

## Sub-features

- **determinism-check** — Run the same build multiple times and compare outputs
- **hash-verification** — Verify generated files have identical checksums
- **timestamp-invariance** — Confirm no timestamps or random values in output

## How to get to it (user POV)

From package.json scripts:
- `"test:determinism": "npm run build:ts && node scripts/determinism-audit.js"`

From AGENTS.md:
- Part of `test:ci:rest` pipeline

From README:
- "These are deterministic wherever the input is supported"

## Driving it

**Preconditions:**
- TypeScript built: `scripts/determinism-audit.js` exists
- Policy files exist: `policy/base.yml` or others

**Commands:**

1. **Run determinism audit:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:determinism
   ```
   - **Expected:** Exit 0. All generated outputs are deterministic.
   - **Test procedure (inferred):**
     1. Build policy A → output1
     2. Clean outputs
     3. Build same policy A → output2
     4. Compare output1 and output2 byte-by-byte
     5. Fail if any difference found

2. **Manual determinism check:**
   ```bash
   cd "$VERIFY_DIR"
   # Build once
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist1
   # Build again
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist2
   # Compare
   diff -r dist1 dist2 && echo "PASS: Outputs identical" || echo "FAIL: Outputs differ"
   ```
   - **Expected:** `diff` exits 0. No differences.

3. **Check file hashes:**
   ```bash
   cd "$VERIFY_DIR"
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist1
   node bin/cli.js build --target cloudflare --policy policy/base.yml --out-dir dist2
   sha256sum dist1/edge/cloudflare/index.ts
   sha256sum dist2/edge/cloudflare/index.ts
   ```
   - **Expected:** Both SHA256 hashes are identical.

**Evidence to capture:**
- Exit code from `npm run test:determinism`
- Test output showing which files were compared
- SHA256 hashes of generated files from multiple runs
- If failure: diff output showing what changed

## Gotchas

- Determinism is **critical for reproducible builds**. If the same input produces different outputs, CI/CD pipelines cannot verify build integrity. Attackers could inject malicious code and claim "it's just a different build."
- The framework **must not** embed timestamps, random values, or machine-specific paths in generated code. If it does, determinism check fails.
- Determinism checks compare **binary output**, not semantic equivalence. Even trivial differences (whitespace, comment order) cause failure. This is intentional.
- The test runs builds in sequence (not parallel). Parallel builds could share state and appear deterministic when they're not.
- Determinism does not mean the **input** is deterministic. If you use `--env-var $(date +%s)` or read a file that changes, outputs differ. Determinism assumes inputs are frozen.
- If determinism test fails, check for:
  - Random number generation (should use deterministic seed)
  - Timestamps (should use fixed value or omit)
  - Hash map iteration order (should sort keys)
  - Filesystem traversal order (should sort directory listings)
  - Nondeterministic dependency resolution (should use lockfile)
- The test may clean output directories between runs. Ensure cleanup is complete (no leftover `.tsbuildinfo` or caches).
