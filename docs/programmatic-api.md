# Programmatic API

> **Languages:** English · [日本語](./programmatic-api.ja.md)

`cdn-security-framework` exposes a stable Node.js API so CI pipelines, IaC tools, and custom wrappers can drive the compiler without shelling out to the CLI. The API mirrors the CLI subcommands but returns structured results instead of calling `process.exit`.

```js
const { compile, emitWaf, lintPolicy, migratePolicy, runDoctor } = require('cdn-security-framework');
```

## Why this exists

Historically, the only integration path was the CLI. CI systems had to capture stderr to classify failures, parse exit codes (1 vs 2) by convention, and had no stable way to enumerate emitted files. The programmatic API replaces that with:

- Uniform `{ ok, errors, warnings, ... }` shape
- Explicit `edgeFiles` / `infraFiles` arrays (absolute paths)
- Machine-readable flags (e.g. `formatNotImplemented`, `reservedExit2`) instead of string-matching stderr
- No process-wide side effects — never calls `process.exit`

The CLI (`bin/cli.js`) now delegates to these same functions. If a bug shows up in the CLI, the API sees it too — and vice versa.

## Package contract and stability

`npm run build:ts` generates `docs/api-manifest.json` from the [source manifest](https://github.com/albert-einshutoin/cdn-security-framework/blob/main/src/api-manifest.json) and the version in `package.json`. This file lists the
entrypoint, declaration, schema, bin, and required-example inventory. Existing
root/phase APIs and the CLI are **stable**. Contract, OpenAPI, and recommendation
entrypoints are **stable additive** surfaces. The `source-analysis` and
`source/nestjs` entrypoints are **experimental**: they are programmatic/static,
may change in a minor release, and never prove application runtime enforcement.
Implementation directories such as `bin/commands/`, `reporters/`, and `scripts/`
are package internals, even when their files are present in the tarball.

Importing an API module must be side-effect free: it must not read a policy,
write output, print to stdout/stderr, or terminate the process. Use the CLI for
the explicit Generate → Diff → Review → Apply workflow.

## Scope note

The compiler is split into parser, validator, and emitter phase modules. `lintPolicy()` runs parser + validator fully in-process. `compile()` uses those phase boundaries and the emitter phase still delegates to the existing target scripts where necessary to preserve generated output compatibility.

## Reference

### `compile(opts)`

Validate a policy, compile edge runtime code, and emit infra config.

**Input**

| Field | Type | Notes |
| --- | --- | --- |
| `policyPath` | `string` | Required. Absolute or relative to `cwd`. |
| `outDir` | `string` | Required. Absolute or relative to `cwd`. |
| `target` | `'aws' \| 'cloudflare'` | Defaults to `'aws'`. |
| `outputMode` | `'full' \| 'rule-group'` | AWS only. Defaults to `'full'`. |
| `ruleGroupOnly` | `boolean` | AWS only. Emit rule groups without `aws_wafv2_web_acl`. |
| `failOnPermissive` | `boolean` | Non-zero-equivalent when `metadata.risk_level === 'permissive'`. |
| `cwd` | `string` | Defaults to `process.cwd()`. |
| `pkgRoot` | `string` | Defaults to the installed package root. |
| `env` | `NodeJS.ProcessEnv` | Defaults to `process.env`. |

**Output**

```ts
interface CompileResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
  edgeFiles: string[];   // absolute paths
  infraFiles: string[];  // absolute paths
  policyPath: string;    // resolved
  outDir: string;        // resolved
  target: 'aws' | 'cloudflare';
}
```

**Example**

```js
const { compile } = require('cdn-security-framework');

const result = compile({
  policyPath: 'policy/security.yml',
  outDir: 'dist',
  target: 'aws',
});

if (!result.ok) {
  for (const err of result.errors) console.error(err);
  process.exit(1);
}

for (const warn of result.warnings) console.warn(warn);
for (const file of result.edgeFiles) console.log('edge:', file);
for (const file of result.infraFiles) console.log('infra:', file);
```

### `emitWaf(opts)`

Emit only the infra/WAF config. `edgeFiles` is always `[]`.

Same input shape as `compile` plus `format: 'terraform' | 'cloudformation' | 'cdk'` (defaults to `'terraform'`).

`terraform` is supported for AWS and Cloudflare. `cloudformation` is supported for AWS and writes `dist/infra/waf-cloudformation.json`. `cdk` returns `{ ok: false, formatNotImplemented: true, errors: [...] }`. The CLI translates `formatNotImplemented: true` to exit code 2 so pipelines can distinguish "not implemented" from "implementation failed".

```js
const { emitWaf } = require('cdn-security-framework');

const result = emitWaf({
  policyPath: 'policy/security.yml',
  outDir: 'dist',
  target: 'aws',
  format: 'cloudformation',
});
```

### `lintPolicy(opts)`

Fully in-process policy validation (schema, path patterns, auth gates, WAF hygiene, env references).

**Input**

| Field | Type | Notes |
| --- | --- | --- |
| `policyPath` | `string` | Required. |
| `pkgRoot` | `string` | Schema/profiles resolution root. |
| `env` | `NodeJS.ProcessEnv` | For env-var referenced by policy. |

**Output**

```ts
interface LintResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
  policy: unknown;  // parsed YAML when ok === true
}
```

### `migratePolicy(opts)`

Explicit v1→v2 adapter; defaults to preview and target version 2. No core fallback. `policy` is an intentional configuration artifact, not a redacted diagnostic. Valid same-version input is a validated noop. See [migration contract](./schema-migration.md).

```ts
interface MigratePolicyOptions {
  policyPath?: string;
  toVersion?: number | string; // default 2
  target?: 'aws' | 'cloudflare'; // no implicit provider
  write?: boolean; // default false; save requires absent <policy>.v1.bak
  cwd?: string;
}
interface MigratePolicyResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
  fromVersion: number | undefined;
  toVersion: number;
  migrated: boolean;
  noop: boolean;
  saved: boolean;
  exitCode: 0 | 1 | 2;
  policy?: unknown;
  reservedExit2?: boolean;
}
```

### `runDoctor(opts)`

Run environment diagnostics. Returns `{ exitCode: number, report: {...} }`. Pass `strict: true` to make warning checks fail with exit code `1`, matching `cdn-security doctor --strict`. Pass `outDir` to check `<outDir>/edge` and `<outDir>/infra` (relative to `cwd`), matching `cdn-security doctor --out-dir`; without it the checks use `dist`, and a `dist/infra` directory that cannot be created or written is a warning (probe-file collisions and write/cleanup failures still fail).

Omit `reportPath` or pass `null` to skip file output. A relative report path resolves against `cwd`. If the [report destination is unsafe or writing fails](./cli.md#doctor), both `exitCode` and `report.exitCode` are 1. Look for a failed `report_output` check with detail `DOCTOR_OUTPUT_PROTECTED` or `DOCTOR_OUTPUT_WRITE_FAILED`. A rejected destination can stop the run before diagnostics begin. Set `log: false` to suppress console output.

File output from a Node.js worker thread uses a separate Node process for the same directory and file checks. The report travels through stdin. If process creation is disabled or the write exceeds 10 seconds, the call returns `DOCTOR_OUTPUT_WRITE_FAILED`. Use `reportPath: null` to keep the result in memory.

## Error semantics

The API never calls `process.exit`. Check `exitCode` for `runDoctor`. Other root operations expose `ok` and `errors`, which the CLI translates into exit codes.

| Case | CLI exit | API flag |
| --- | --- | --- |
| Success | `0` | `ok: true` |
| Generic failure | `1` | `ok: false` |
| Reserved / not-implemented (e.g. `emit-waf --format cdk`) | `2` | `formatNotImplemented: true` or `reservedExit2: true` |

When building your own wrapper, prefer inspecting the structured flags rather than parsing stderr.

## Backwards compatibility

- `bin/cli.js` still uses the same subcommands, options, and exit codes as before.
- Stderr messages preserve existing capitalization (`Unknown --format:`, `Unknown target:`) so scripts grepping for them continue to work.
- The CLI is the only place `process.exit` is called.

## See also

- [CLI reference](./cli.md)
- [Schema migration](./schema-migration.md)
- [Template injection contract](./template-injection-contract.md)
