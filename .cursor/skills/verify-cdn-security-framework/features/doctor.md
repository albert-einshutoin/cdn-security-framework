# Doctor

`doctor` checks the environment and the policy before a build: `node_version`, `policy_exists`, `policy_parses`, `policy_schema_version`, `env_vars_referenced_by_policy`, `dist_edge_writable`, `dist_infra_writable` and `npm_dependencies`. It prints one line per check, ends with `[doctor] all checks passed.`, `[doctor] N failing check(s). See above.` or (with `--strict` and warnings) `[doctor] strict mode failed because N warning check(s) were reported.`, and exits 0 or 1. `--report <path>` writes JSON with `exitCode` and `checks[{name,status,detail}]`.

## Sub-features

- `doctor-ready`: exit 0 and the all-passed line
- `doctor-report`: the JSON report agrees with the exit code
- `doctor-missing-env`: with `EDGE_ADMIN_TOKEN` unset, exit 1 and `[FAIL ] env_vars_referenced_by_policy: Policy references env vars that are not set: EDGE_ADMIN_TOKEN. ...` on stderr

## User entry points

- `npx cdn-security doctor [--policy p] [--out-dir dir] [--report path | --no-report] [--strict]`

## Verification procedure

```bash
bash .cursor/skills/verify-cdn-security-framework/scripts/verify-doctor.sh; echo "exit=$?"
```

Expected output (exit 0):

```
PASS: doctor exits 0 and prints '[doctor] all checks passed.'
PASS: doctor --report JSON has exitCode 0 and env_vars_referenced_by_policy pass
PASS: doctor with EDGE_ADMIN_TOKEN unset exits 1 and fails env_vars_referenced_by_policy
PASS: doctor leaves the working tree clean
SUMMARY: 4 pass, 0 fail, 0 skip
```

## Gotchas

- Without `--report` or `--no-report`, doctor writes `doctor-report.json` in the current directory (gitignored). The script writes the report under `$VERIFY_DIR`. When writing a report, its parent directory must already exist and the destination must stay separate from the selected policy: colliding with or aliasing the policy (same file, symlink, multiple hard links, non-regular destination, or an ambiguous `link/..` policy path) exits 1 immediately with `[ERROR] DOCTOR_OUTPUT_PROTECTED` on stderr (stdout empty, policy preserved), and a missing parent directory, changed file identity or write error exits 1 with `[ERROR] DOCTOR_OUTPUT_WRITE_FAILED` on stderr.
- `doctor` is not read-only. The `dist_edge_writable` and `dist_infra_writable` checks create `dist/edge/` and `dist/infra/` under the current directory when they are missing, and delete only their probe files. Both paths are gitignored, and `git clean -fdX -- dist` removes them. With `--out-dir <dir>` they probe `<dir>/edge/` and `<dir>/infra/` instead. Without `--out-dir`, a `dist/infra/` directory that cannot be created or written is `[WARN ]` (exit 0 unless `--strict`); with `--out-dir`, an unwritable target is `[FAIL ]`. Probe-file collisions and probe write/cleanup failures are `[FAIL ]` in both modes.
- Failing checks go to stderr. Passing, warning and skipped checks go to stdout. The summary line goes to stdout when no check fails, warnings included: with npm off `PATH` (`PATH=/usr/bin:/bin /abs/path/node bin/cli.js doctor --no-report`) stdout shows `[WARN ] npm_dependencies: Could not run \`npm ls\` ...` then `[doctor] all checks passed.`, exit 0, so `doctor --no-report | tail -1` prints the summary. When a check fails it goes to stderr (`[doctor] 1 failing check(s). See above.`, exit 1) and `doctor --no-report 2>/dev/null | tail -1` prints the last stdout check line instead. With `--strict`, a warning makes doctor exit 1 with `[doctor] strict mode failed because 1 warning check(s) were reported.` on stderr.
