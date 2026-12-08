# Doctor

`doctor` checks the environment and the policy before a build: `node_version`, `policy_exists`, `policy_parses`, `policy_schema_version`, `env_vars_referenced_by_policy`, `dist_edge_writable`, `dist_infra_writable` and `npm_dependencies`. It prints one line per check, ends with `[doctor] all checks passed.` or `[doctor] N failing check(s). See above.`, and exits 0 or 1. `--report <path>` writes JSON with `exitCode` and `checks[{name,status,detail}]`.

## Sub-features

- `doctor-ready`: exit 0 and the all-passed line
- `doctor-report`: the JSON report agrees with the exit code
- `doctor-missing-env`: with `EDGE_ADMIN_TOKEN` unset, exit 1 and `[FAIL ] env_vars_referenced_by_policy: Policy references env vars that are not set: EDGE_ADMIN_TOKEN. ...` on stderr

## User entry points

- `npx cdn-security doctor [--policy p] [--report path | --no-report] [--strict]`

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

- Without `--report` or `--no-report`, doctor writes `doctor-report.json` in the current directory (gitignored). The script writes the report under `$VERIFY_DIR`.
- `doctor` is not read-only. The `dist_edge_writable` and `dist_infra_writable` checks create `dist/edge/` and `dist/infra/` under the current directory when they are missing, and delete only their probe files. Both paths are gitignored, and `git clean -fdX -- dist` removes them.
- Failing checks go to stderr. Passing, warning and skipped checks go to stdout. The summary line goes to stdout on success and to stderr on failure, so `doctor --no-report | tail -1` shows it only when every check passes.
