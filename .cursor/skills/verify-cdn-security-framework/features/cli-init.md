# CLI Init

Scaffold `policy/security.yml` and profile files from built-in templates. This is the first user step in a new project.

## Sub-features

- **init-balanced** — Initialize with the `balanced` profile (default)
- **init-strict** — Initialize with the `strict` profile
- **init-permissive** — Initialize with the `permissive` profile
- **init-archetype** — Initialize from an archetype (spa-static-site, rest-api, admin-panel, microservice-origin)
- **init-noninteractive** — Non-interactive mode with `--yes` flag
- **init-idempotency** — Re-running init does not corrupt existing files unless `--force` is used

## How to get to it (user POV)

From the quickstart guide or README:
- `npx cdn-security init` or `node bin/cli.js init`
- Choose a profile interactively, or pass `--profile balanced` / `--profile strict` / `--profile permissive`
- Or choose an archetype: `--archetype spa-static-site` / `--archetype rest-api` / `--archetype admin-panel` / `--archetype microservice-origin`
- Use `--yes` to skip confirmation prompts

From examples:
- `examples/cloudflare/`: `npm run init` (alias for `npx cdn-security init --non-interactive --profile balanced --yes`)
- `examples/aws-cloudfront/`: same pattern

## Driving it

**Preconditions:**
- TypeScript built: `bin/cli.js` is executable
- Working in a temporary directory or example directory
- No existing `policy/security.yml` (unless testing idempotency or --force)

**Commands:**

1. **Init with balanced profile:**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --profile balanced
   cat policy/security.yml | grep -q 'version: 2' && echo "PASS: Policy schema version 2"
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Exit 0. Files created in temporary directory:
     - `policy/security.yml` 
     - `policy/profiles/balanced.yml`
     - `wrangler.toml` (Cloudflare platform specific)
   - **Verification:** Policy schema version 2, working tree clean

2. **Init with strict profile:**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   node "$VERIFY_DIR/bin/cli.js" init --platform aws --profile strict
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Exit 0. Files created in temporary directory. Working tree clean.

3. **Init from archetype:**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --archetype rest-api
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Exit 0. Policy tailored for REST API created in temporary directory. Working tree clean.

4. **Idempotency check (should refuse without --force):**
   ```bash
   cd "$VERIFY_DIR"
   TEMP_DIR=$(mktemp -d) && cd "$TEMP_DIR"
   node "$VERIFY_DIR/bin/cli.js" init --platform cloudflare --profile balanced
   node "$VERIFY_DIR/bin/cli.js" init --platform aws --profile strict 2>&1 | grep -q "already exists" && echo "PASS: Refused to overwrite" || echo "FAIL: Should have refused"
   cd "$VERIFY_DIR" && rm -rf "$TEMP_DIR"
   git status --porcelain  # Must be empty
   ```
   - **Expected:** Second init exits non-zero or prints a warning. Does not overwrite `policy/security.yml` without `--force`. Working tree clean.

**Evidence to capture:**
- Exit code and stdout/stderr from each `init` command
- Created file list: `find policy -type f`
- First 30 lines of `policy/security.yml` to confirm version and profile metadata
- Byte count or checksum of generated files to prove non-corruption

## Gotchas

- The init command creates `policy/` and `policy/profiles/` directories. If the working directory is not writable, init fails.
- The framework's built-in templates are in `templates/` or `policy/` in the repo. If those are missing, init cannot proceed.
- The `--platform <name>` flag (aws | cloudflare) is required. Without it, init prompts interactively.
- If `policy/security.yml` already exists, init refuses to overwrite unless `--force` is passed. Test this idempotency.
- Init does not validate the policy beyond copying templates. Validation happens in `build` or `lint:policy`.
