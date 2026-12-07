# Determinism

Building the same policy twice produces byte-identical edge code and WAF JSON, so generated artifacts can be reviewed and diffed in CI.

## Sub-features

- `determinism-aws`: two `--target aws` builds of `policy/base.yml` match with `diff -r`
- `determinism-cloudflare`: the same for `--target cloudflare`
- `npm run test:determinism` (in [test suites](./test-suites.md)) covers the repo's own fixtures

## User entry points

- `npx cdn-security build ...` run twice
- `npm run test:determinism`

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-determinism.sh; echo "exit=$?"
```

Expected output (exit 0):

```
PASS: two --target aws builds of base.yml are byte-identical
PASS: two --target cloudflare builds of base.yml are byte-identical
SUMMARY: 2 pass, 0 fail, 0 skip
```

## Gotchas

- Build into `$VERIFY_DIR`. Output directories such as `dist1/` in the repository root are not gitignored and dirty the tree.
- The check FAILs if a build produces fewer than 2 files, so two empty outputs cannot pass as identical.
