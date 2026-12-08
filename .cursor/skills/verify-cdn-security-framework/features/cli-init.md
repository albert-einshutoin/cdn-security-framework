# CLI init

`init` scaffolds `policy/security.yml` and `policy/profiles/<profile>.yml` (plus `wrangler.toml` for Cloudflare) in the current directory. It refuses to overwrite an existing policy unless `--force` is given.

## Sub-features

- `init-scaffold`: `init --platform cloudflare --profile balanced` writes the three files
- `init-valid`: the scaffold parses as YAML with `version: 2` and passes `scripts/policy-lint.js`
- `init-no-overwrite`: a second `init` exits 1 with `[ERROR] policy/security.yml or policy/profiles/ already exists. Use --force to overwrite.` and keeps a local edit
- `init-force`: `--force` replaces the edited file with the scaffold

## User entry points

- `npx cdn-security init --platform aws|cloudflare --profile strict|balanced|permissive [--force]`
- `--archetype <name>` instead of `--profile` copies `policy/archetypes/<name>.yml`. With or without a TTY, `init --platform cloudflare --archetype spa-static-site` exits 0 and writes `policy/security.yml`, `policy/archetypes/spa-static-site.yml` and `wrangler.toml`. Not driven by the script.
- `init` with no starter flags tries to open an interactive picker. With a TTY it fails (see the product gap under Gotchas). Without a TTY it exits 1 with `[ERROR] Interactive init requires a TTY. Use --guided, --profile, or --archetype with --platform for non-interactive setup.`
- Guided mode (`--guided` or any guided flag such as `--app-shape`) works only without a TTY; with a TTY it fails like the picker. Without a TTY, `init --platform aws --guided </dev/null` exits 0 and writes only `policy/security.yml`. `init --platform cloudflare --guided </dev/null` exits 1 with `[ERROR] Guided Cloudflare rate limits use 300 seconds. Explicitly choose --cloudflare-rate-limit-plan business, or author a Free policy with a chosen threshold and period 10 (docs/cloudflare-waf-parity.md). No plan is inferred.`; adding `--cloudflare-rate-limit-plan business` makes it exit 0 and write `policy/security.yml` and `wrangler.toml`. Not driven by the script.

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

- There is no `--non-interactive` or `--yes` option. Passing `--platform` with `--profile` or `--archetype` skips prompts, with or without a TTY.
- Never run `init` in the repository root. There it exits 1, because the starter file `policy/profiles/<profile>.yml` is tracked (an empty `policy/profiles/` directory does not block). With `--force` it overwrites the tracked `policy/profiles/balanced.yml` and writes `wrangler.toml` and the gitignored `policy/security.yml`. `init --guided` checks only `policy/security.yml`, so in the repository root (run without a TTY) it writes that file even without `--force`.
- Known product gap (reported, not fixed): with a TTY, `node bin/cli.js init` and `node bin/cli.js init --platform aws --guided` (also `--platform cloudflare --guided --cloudflare-rate-limit-plan business`) exit 1 with `UnknownPromptTypeError: Prompt type "list" is not registered. Available prompt types: checkbox, confirm, editor, expand, input, number, password, rawlist, search, select` (Node 24.22.1, Inquirer 14.0.2). Reproduce with a pseudo-terminal, for example a small Python `pty.fork()` driver; piping `</dev/null` takes the non-TTY path and hides it.
