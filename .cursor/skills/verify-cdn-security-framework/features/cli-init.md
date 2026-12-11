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
- `init` with no starter flags tries to open an interactive picker. With a TTY it exits 1 with `UnknownPromptTypeError` (see the product gap under Gotchas). Without a TTY it exits 1 with `[ERROR] Interactive init requires a TTY. Use --guided, --profile, or --archetype with --platform for non-interactive setup.`
- Guided mode starts with `--guided` or with any one of the nine question flags `--app-shape`, `--auth`, `--admin-paths`, `--cors-origins`, `--waf`, `--geo-block`, `--ip-allowlist`, `--deployment` and `--project` (`hasGuidedInitOptions` in `src/bin/cli.ts`); without a TTY each of these alone with `--platform aws` exits 0 and writes `policy/security.yml`, except values that pick a JWT or signed URL auth gate: `--app-shape rest-api` (auth defaults to `jwt`), `--app-shape microservice-origin` (auth defaults to `signed_url`), `--auth jwt` and `--auth signed_url` exit 1 with `[ERROR] AWS JWT and signed_url auth gates are unsupported: ...` and write nothing. `--cloudflare-rate-limit-plan` does not start guided mode: `init --platform cloudflare --cloudflare-rate-limit-plan business </dev/null` exits 1 with `[ERROR] Interactive init requires a TTY. ...` (with a PTY it opens the picker and exits 1 with `UnknownPromptTypeError`), while adding `--guided` makes it exit 0 and write `policy/security.yml` and `wrangler.toml`. Guided mode asks one question for each of `--app-shape`, `--auth`, `--admin-paths`, `--cors-origins`, `--waf`, `--geo-block`, `--ip-allowlist`, `--deployment` and `--project` that is not given (`--admin-paths` only when auth is not `none`), but only with a TTY. Choice questions (app shape, auth, WAF, deployment) are the ones that crash. Not driven by the script.
  - Without a TTY it asks nothing and uses defaults: `init --platform aws --guided </dev/null` and `init --platform aws --app-shape spa-static-site </dev/null` exit 0 and write only `policy/security.yml`.
  - With a TTY, a run that leaves a choice question unanswered exits 1 with `UnknownPromptTypeError`, for example `init --platform aws --guided`, `init --platform aws --app-shape spa-static-site` and `init --platform cloudflare --guided --cloudflare-rate-limit-plan business`.
  - With every question given as a flag it exits 0 with or without a TTY: `init --platform aws --guided --app-shape spa-static-site --auth none --admin-paths /admin --cors-origins https://example.com --waf basic --geo-block US --ip-allowlist 192.0.2.1 --deployment build-only --project verify-init` writes only `policy/security.yml`; the Cloudflare form (`--platform cloudflare --cloudflare-rate-limit-plan business ... --deployment wrangler`) also writes `wrangler.toml`.
  - Cloudflare guided without `--cloudflare-rate-limit-plan business` exits 1 with or without a TTY: `[ERROR] Guided Cloudflare rate limits use 300 seconds. Explicitly choose --cloudflare-rate-limit-plan business, or author a Free policy with a chosen threshold and period 10 (docs/cloudflare-waf-parity.md). No plan is inferred.` Without a TTY, `init --platform cloudflare --guided --cloudflare-rate-limit-plan business </dev/null` exits 0 and writes `policy/security.yml` and `wrangler.toml`.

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
- Never run `init` in the repository root. There it exits 1, because the starter file `policy/profiles/<profile>.yml` is tracked (an empty `policy/profiles/` directory does not block). With `--force` it overwrites the tracked `policy/profiles/balanced.yml` and writes the gitignored `policy/security.yml`; with `--platform cloudflare` it also writes `wrangler.toml`, which is not gitignored. `init --guided` checks only `policy/security.yml`: in a scratch directory holding a copy of `policy/profiles/`, `init --platform aws --guided </dev/null` exits 0 without `--force`, and a second run exits 1 with `[ERROR] policy/security.yml already exists. Use --force to overwrite.` In the repository root it would therefore write the gitignored `policy/security.yml`.
- Known product gap (reported, not fixed): with a TTY, `init` exits 1 with `UnknownPromptTypeError: Prompt type "list" is not registered. Available prompt types: checkbox, confirm, editor, expand, input, number, password, rawlist, search, select` (Node 24.22.1, Inquirer 14.0.2) whenever it reaches an unanswered choice prompt: plain `node bin/cli.js init`, or guided with missing answers such as `node bin/cli.js init --platform aws --guided`. Reproduce with a pseudo-terminal, for example a small Python `pty.fork()` driver; `</dev/null` takes the non-TTY path, which never prompts and hides it.
