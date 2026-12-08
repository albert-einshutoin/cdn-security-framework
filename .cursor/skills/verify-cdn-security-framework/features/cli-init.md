# CLI init

`init` scaffolds `policy/security.yml` and `policy/profiles/<profile>.yml` (plus `wrangler.toml` for Cloudflare) in the current directory. It refuses to overwrite an existing policy unless `--force` is given.

## Sub-features

- `init-scaffold`: `init --platform cloudflare --profile balanced` writes the three files
- `init-valid`: the scaffold parses as YAML with `version: 2` and passes `scripts/policy-lint.js`
- `init-no-overwrite`: a second `init` exits 1 with `[ERROR] policy/security.yml or policy/profiles/ already exists. Use --force to overwrite.` and keeps a local edit
- `init-force`: `--force` replaces the edited file with the scaffold

## User entry points

- `npx cdn-security init --platform aws|cloudflare --profile strict|balanced|permissive [--force]`
- `--archetype <name>` instead of `--profile` copies `policy/archetypes/<name>.yml`. Not driven here.
- `init` with no starter flags shows an interactive picker. Without a TTY it exits 1 with `[ERROR] Interactive init requires a TTY. Use --guided, --profile, or --archetype with --platform for non-interactive setup.`
- Guided mode (`--guided` or any guided flag such as `--app-shape`) writes only `policy/security.yml` (plus `wrangler.toml` for Cloudflare) and runs without prompts when `--platform` is given. Not driven here.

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
- Never run `init` in the repository root. There it exits 1, because the starter file `policy/profiles/<profile>.yml` is tracked (an empty `policy/profiles/` directory does not block). With `--force` it overwrites the tracked `policy/profiles/balanced.yml` and writes `wrangler.toml` and the gitignored `policy/security.yml`. `init --guided` checks only `policy/security.yml`, so in the repository root it writes that file even without `--force`.
