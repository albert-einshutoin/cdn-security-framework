# CLI init

`init` scaffolds `policy/security.yml` and `policy/profiles/<profile>.yml` (plus `wrangler.toml` for Cloudflare) in the current directory. It refuses to overwrite an existing policy unless `--force` is given.

## Sub-features

- `init-scaffold`: `init --platform cloudflare --profile balanced` writes the three files
- `init-valid`: the scaffold parses as YAML with `version: 2` and passes `scripts/policy-lint.js`
- `init-no-overwrite`: a second `init` exits 1 with `[ERROR] policy/security.yml or policy/profiles/ already exists. Use --force to overwrite.` and keeps a local edit
- `init-force`: `--force` replaces the edited file with the scaffold

## User entry points

- `npx cdn-security init --platform aws|cloudflare --profile strict|balanced|permissive [--force]`
- Guided mode (`init` without flags) prompts interactively and is not driven here.

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-init.sh; echo "exit=$?"
```

The project directory is `$VERIFY_DIR/outputs/init/project`. Expected output (exit 0):

```
PASS: init --platform cloudflare --profile balanced writes security.yml, profiles/balanced.yml, wrangler.toml
PASS: policy/security.yml parses as YAML with version: 2
PASS: scaffolded policy passes policy-lint
PASS: second init exits 1 with 'already exists' and keeps the edited security.yml
PASS: init --force overwrites the edited security.yml with the scaffold
PASS: init leaves the repository working tree clean
SUMMARY: 6 pass, 0 fail, 0 skip
```

## Gotchas

- There is no `--non-interactive` or `--yes` option. Passing `--platform` and `--profile` is enough to skip prompts.
- Never run `init` in the repository root. There it exits 1, because `policy/profiles/` exists. With `--force` it overwrites the tracked `policy/profiles/balanced.yml` and writes `wrangler.toml` and the gitignored `policy/security.yml`.
