import { assertSupportedNode } from '../lib/node-engine';
// Reject direct execution before a dependency can throw its API-mode error.
assertSupportedNode(require.main === module);

import type { DoctorOptions, DoctorResult } from '../lib';
import { prepareReadinessOutput, ReadinessOutputError, writeReadinessOutput } from '../bin/readiness-output';

/**
 * cli-doctor.js
 *
 * Implements `cdn-security doctor` — environment diagnostics.
 *
 * Exported as `runDoctor(opts)` so bin/cli.js and doctor-unit-tests.js share
 * one path. `runDoctor` never calls process.exit — it returns an exit code
 * and the structured result, so tests can introspect individual check rows
 * without spawning a subprocess.
 *
 * Contract:
 *   input:  { cwd, pkgRoot, policyPath?, reportPath?, outDir? }
 *   output: { exitCode, report }
 *   report: { generatedAt, cdnSecurityVersion, checks: [{ name, status, detail }] }
 *
 *   status ∈ { pass, fail, warn, skip }
 *   exitCode = 0 when no check has status === 'fail', else 1. In strict mode,
 *   warn checks also produce exitCode 1.
 *
 *   Output checks probe `<outDir>/edge` and `<outDir>/infra`, matching
 *   `build --out-dir` (default `dist`). Without an explicit outDir, a default
 *   `dist/infra` that cannot be created or written is a warn: pipelines that
 *   build to another directory never write there. An explicit outDir fails
 *   closed, and probe-file errors (collision, write, cleanup) always fail.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { defaultPolicyPath } = require('./lib/policy-io');
const { errorMessage } = require('./lib/errors');

const CHECK_NODE_VERSION = 'node_version';
const CHECK_POLICY_EXISTS = 'policy_exists';
const CHECK_POLICY_PARSES = 'policy_parses';
const CHECK_POLICY_SCHEMA_VERSION = 'policy_schema_version';
const CHECK_ENV_VARS = 'env_vars_referenced_by_policy';
const CHECK_DIST_WRITABLE = 'dist_edge_writable';
const CHECK_DIST_INFRA_WRITABLE = 'dist_infra_writable';
const CHECK_DEPENDENCIES = 'npm_dependencies';
const DEFAULT_OUT_DIR = 'dist';

const MIN_NODE_VERSION = '20.17.0';
const MIN_NODE_MAJOR = Number(MIN_NODE_VERSION.split('.')[0]);
const SCHEMA_CURRENT_VERSION = 2;

type CheckStatus = 'pass' | 'fail' | 'warn' | 'skip';
type CheckExtras = Record<string, any> | undefined;
type CheckRow = { name: string; status: CheckStatus; detail: string } & Record<string, any>;
type ParseResult = { ok: boolean; doc?: any; error?: string };
type EnvProvider = (name: string) => string | undefined;
type SpawnSyncImpl = typeof import('child_process').spawnSync;

function pass(name: string, detail: string, extras: CheckExtras = undefined): CheckRow {
  return Object.assign({ name, status: 'pass' as const, detail }, extras || {});
}
function fail(name: string, detail: string, extras: CheckExtras = undefined): CheckRow {
  return Object.assign({ name, status: 'fail' as const, detail }, extras || {});
}
function warn(name: string, detail: string, extras: CheckExtras = undefined): CheckRow {
  return Object.assign({ name, status: 'warn' as const, detail }, extras || {});
}
function skip(name: string, detail: string, extras: CheckExtras = undefined): CheckRow {
  return Object.assign({ name, status: 'skip' as const, detail }, extras || {});
}

function checkNodeVersion(nodeVersion: string): CheckRow {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(nodeVersion);
  if (!match) {
    return fail(CHECK_NODE_VERSION, `Could not parse Node version: ${nodeVersion}`);
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  const [minMajor, minMinor, minPatch] = MIN_NODE_VERSION.split('.').map(Number);
  const isBelowMinimum =
    major < minMajor ||
    (major === minMajor && minor < minMinor) ||
    (major === minMajor && minor === minMinor && patch < minPatch);
  if (isBelowMinimum) {
    return fail(
      CHECK_NODE_VERSION,
      `Node ${nodeVersion} is below the required >= ${MIN_NODE_VERSION}. Upgrade before running build/deploy.`,
      { found: nodeVersion, required: `>=${MIN_NODE_VERSION}` }
    );
  }
  return pass(CHECK_NODE_VERSION, `Node ${nodeVersion} (>= ${MIN_NODE_VERSION})`, {
    found: nodeVersion,
    required: `>=${MIN_NODE_VERSION}`,
  });
}

function resolvePolicyPath(cwd: string, explicitPath?: string): string {
  if (explicitPath) {
    return path.isAbsolute(explicitPath) ? explicitPath : path.join(cwd, explicitPath);
  }
  return defaultPolicyPath(cwd);
}

function checkPolicyExists(policyPath: string): CheckRow {
  if (!fs.existsSync(policyPath)) {
    return fail(
      CHECK_POLICY_EXISTS,
      `Policy file not found at ${policyPath}. Run \`npx cdn-security init\` to scaffold one.`,
      { policyPath }
    );
  }
  return pass(CHECK_POLICY_EXISTS, `Found ${policyPath}`, { policyPath });
}

function tryParsePolicy(policyPath: string): ParseResult {
  try {
    const yaml = require('js-yaml');
    const raw = fs.readFileSync(policyPath, 'utf8');
    const doc = yaml.load(raw);
    return { ok: true, doc };
  } catch (e: unknown) {
    return { ok: false, error: errorMessage(e) };
  }
}

function checkPolicyParses(parseResult: ParseResult): CheckRow {
  if (!parseResult.ok) {
    return fail(CHECK_POLICY_PARSES, `YAML parse failed: ${parseResult.error}`);
  }
  if (!parseResult.doc || typeof parseResult.doc !== 'object') {
    return fail(CHECK_POLICY_PARSES, 'Policy parsed to a non-object value (must be a YAML mapping).');
  }
  return pass(CHECK_POLICY_PARSES, 'Policy parses as a YAML mapping.');
}

function checkSchemaVersion(policyDoc: any): CheckRow {
  if (!policyDoc || typeof policyDoc !== 'object') {
    return skip(CHECK_POLICY_SCHEMA_VERSION, 'Policy did not parse; skipping schema version check.');
  }
  const version = policyDoc.version;
  if (version === undefined) {
    return fail(
      CHECK_POLICY_SCHEMA_VERSION,
      'Policy has no `version` field. Add `version: 2`.'
    );
  }
  if (version !== SCHEMA_CURRENT_VERSION) {
    return fail(
      CHECK_POLICY_SCHEMA_VERSION,
      `Policy declares version ${version} but this CLI ships schema v${SCHEMA_CURRENT_VERSION}. Run \`cdn-security migrate\` or upgrade the CLI.`,
      { found: version, expected: SCHEMA_CURRENT_VERSION }
    );
  }
  return pass(CHECK_POLICY_SCHEMA_VERSION, `Policy schema version ${version} matches CLI.`, {
    found: version,
    expected: SCHEMA_CURRENT_VERSION,
  });
}

/**
 * Walk a parsed policy and return every env var name it references. We read
 * these off the schema-bearing fields rather than string-grepping the YAML so
 * `doctor` never picks up commented-out placeholders.
 */
function collectReferencedEnvVars(policyDoc: any): string[] {
  if (!policyDoc || typeof policyDoc !== 'object') return [];
  const seen = new Set<string>();

  const routes = Array.isArray(policyDoc.routes) ? policyDoc.routes : [];
  for (const route of routes) {
    const gate = route && route.auth_gate;
    if (!gate) continue;
    if (typeof gate.token_env === 'string' && gate.token_env.length > 0) seen.add(gate.token_env);
    if (typeof gate.credentials_env === 'string' && gate.credentials_env.length > 0) seen.add(gate.credentials_env);
    if (typeof gate.secret_env === 'string' && gate.secret_env.length > 0) seen.add(gate.secret_env);
  }

  const originAuth = policyDoc.origin && policyDoc.origin.auth;
  if (originAuth && typeof originAuth.secret_env === 'string' && originAuth.secret_env.length > 0) {
    seen.add(originAuth.secret_env);
  }

  return Array.from(seen).sort();
}

function checkEnvVars(policyDoc: any, envProvider: EnvProvider): CheckRow {
  if (!policyDoc || typeof policyDoc !== 'object') {
    return skip(CHECK_ENV_VARS, 'Policy did not parse; skipping env var check.');
  }
  const referenced = collectReferencedEnvVars(policyDoc);
  if (referenced.length === 0) {
    return pass(CHECK_ENV_VARS, 'Policy references no build-time env vars.');
  }
  const missing = referenced.filter((name) => {
    const val = envProvider(name);
    return val === undefined || val === null || val === '';
  });
  if (missing.length > 0) {
    return fail(
      CHECK_ENV_VARS,
      `Policy references env vars that are not set: ${missing.join(', ')}. CloudFront Functions cannot read env at runtime, so these are baked into the build artifact.`,
      { referenced, missing }
    );
  }
  return pass(
    CHECK_ENV_VARS,
    `All ${referenced.length} referenced env var(s) set: ${referenced.join(', ')}.`,
    { referenced, missing: [] }
  );
}

type OutputTarget = { dir: string; label: string; explicit: boolean };

function resolveOutputTarget(cwd: string, outDir?: string): OutputTarget {
  if (!outDir) {
    return { dir: path.join(cwd, DEFAULT_OUT_DIR), label: DEFAULT_OUT_DIR, explicit: false };
  }
  const dir = path.isAbsolute(outDir) ? outDir : path.join(cwd, outDir);
  return { dir, label: outDir.replace(/[\\/]+$/, ''), explicit: true };
}

function checkDistWritable(cwd: string, outDir?: string): CheckRow {
  return checkOutputWritable(resolveOutputTarget(cwd, outDir), 'edge', CHECK_DIST_WRITABLE);
}

type ProbeOutcome = { ok: true } | { ok: false; probeError: boolean; error: unknown };

function errorCode(e: unknown): string | undefined {
  return e && typeof e === 'object' && 'code' in e ? String((e as { code: unknown }).code) : undefined;
}

/**
 * Create the directory, then exclusively create, write and remove a unique probe.
 * `probeError` is true when the directory was usable but the probe itself went
 * wrong (name collision, write, close or cleanup); those always fail closed.
 */
function probeDirectory(dir: string): ProbeOutcome {
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch (e: unknown) {
    return { ok: false, probeError: false, error: e };
  }
  const probe = path.join(dir, `.doctor-write-probe-${crypto.randomUUID()}`);
  let fd: number;
  try {
    // Exclusive creation prevents overwriting an existing file or following a probe symlink.
    fd = fs.openSync(probe, 'wx');
  } catch (e: unknown) {
    return { ok: false, probeError: errorCode(e) === 'EEXIST', error: e };
  }
  try {
    try {
      fs.writeFileSync(fd, 'ok', 'utf8');
    } finally {
      try {
        fs.closeSync(fd);
      } finally {
        fs.unlinkSync(probe);
      }
    }
  } catch (e: unknown) {
    return { ok: false, probeError: true, error: e };
  }
  return { ok: true };
}

function checkOutputWritable(target: OutputTarget, leaf: 'edge' | 'infra', name: string): CheckRow {
  const dir = path.join(target.dir, leaf);
  const shown = `${target.label}/${leaf}/`;
  const outcome = probeDirectory(dir);
  if (outcome.ok) {
    return pass(name, `${shown} is writable (${dir}).`);
  }
  const reason = errorMessage(outcome.error);
  if (outcome.probeError) {
    return fail(
      name,
      `Write probe in ${shown} failed: ${reason}. doctor cannot confirm the directory is safely writable.`
    );
  }
  if (leaf === 'infra' && !target.explicit) {
    return warn(
      name,
      `Cannot write to ${shown}: ${reason}. A build to the default output directory will fail; if you build with \`--out-dir <dir>\`, pass the same \`--out-dir\` to doctor to check that directory instead.`
    );
  }
  return fail(
    name,
    `Cannot write to ${shown}: ${reason}. Check filesystem permissions — build will fail.`
  );
}

function checkDependencies(cwd: string, spawnSyncImpl: SpawnSyncImpl | null): CheckRow {
  const spawnSync = spawnSyncImpl || require('child_process').spawnSync;
  // `npm ls --depth=0 --json` reports UNMET DEPENDENCY and invalid peer ranges
  // as top-level `problems[]` entries, so we don't have to re-scan node_modules.
  const res = spawnSync('npm', ['ls', '--depth=0', '--json'], {
    cwd,
    encoding: 'utf8',
  });
  // npm returns non-zero when problems exist, but still prints a valid JSON
  // tree on stdout. A truly catastrophic failure (npm missing) has empty stdout.
  if (!res || !res.stdout) {
    return warn(CHECK_DEPENDENCIES, 'Could not run `npm ls` (npm not on PATH?). Skipping dependency check.');
  }
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch (e: unknown) {
    return warn(CHECK_DEPENDENCIES, `Could not parse \`npm ls --json\` output: ${errorMessage(e)}`);
  }
  const problems = Array.isArray(parsed.problems) ? parsed.problems : [];
  if (problems.length > 0) {
    return fail(
      CHECK_DEPENDENCIES,
      `npm reports dependency problems: ${problems.join('; ')}. Run \`npm install\` to resolve.`,
      { problems }
    );
  }
  return pass(CHECK_DEPENDENCIES, 'npm dependency tree is clean.');
}

function runDoctor(opts?: DoctorOptions): DoctorResult {
  const cwd = (opts && opts.cwd) || process.cwd();
  const pkgRoot = (opts && opts.pkgRoot) || path.resolve(__dirname, '..');
  const envProvider = (opts && opts.envProvider) || ((name: string) => process.env[name]);
  const spawnSyncImpl = (opts && opts.spawnSync) || null;

  const pkgJsonPath = path.join(pkgRoot, 'package.json');
  let cdnSecurityVersion = 'unknown';
  try {
    cdnSecurityVersion = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')).version;
  } catch (_) {
    /* best-effort only */
  }

  const checks: CheckRow[] = [];
  const policyPath = resolvePolicyPath(cwd, opts?.policyPath);
  const strict = Boolean(opts?.strict);
  function result(exitCode: number): DoctorResult {
    return {
      exitCode,
      report: { generatedAt: new Date().toISOString(), cdnSecurityVersion, policyPath, strict, exitCode, checks },
    };
  }
  function reportFailure(error: unknown): DoctorResult {
    const code = error instanceof ReadinessOutputError && error.code === 'READINESS_OUTPUT_PROTECTED'
      ? 'DOCTOR_OUTPUT_PROTECTED' : 'DOCTOR_OUTPUT_WRITE_FAILED';
    checks.push(fail('report_output', code));
    if (opts?.log !== false) console.error('[ERROR]', code);
    return result(1);
  }

  // Pin both file identities before any probe or caller-supplied callback runs.
  let reportTarget: ReturnType<typeof prepareReadinessOutput> | undefined;
  if (opts?.reportPath != null) {
    try {
      reportTarget = prepareReadinessOutput(opts.policyPath || path.resolve(policyPath), opts.reportPath, cwd);
    } catch (error) {
      return reportFailure(error);
    }
  }

  checks.push(checkNodeVersion(process.versions.node));
  const policyExistsCheck = checkPolicyExists(policyPath);
  checks.push(policyExistsCheck);

  let parseResult: any = { ok: false, doc: null };
  let policyDoc = null;
  if (policyExistsCheck.status === 'pass') {
    parseResult = tryParsePolicy(policyPath);
    checks.push(checkPolicyParses(parseResult));
    if (parseResult.ok) policyDoc = parseResult.doc;
  } else {
    checks.push(skip(CHECK_POLICY_PARSES, 'Policy file missing; cannot parse.'));
  }

  checks.push(checkSchemaVersion(policyDoc));
  checks.push(checkEnvVars(policyDoc, envProvider));
  const outputTarget = resolveOutputTarget(cwd, opts && opts.outDir);
  checks.push(checkOutputWritable(outputTarget, 'edge', CHECK_DIST_WRITABLE));
  checks.push(checkOutputWritable(outputTarget, 'infra', CHECK_DIST_INFRA_WRITABLE));
  checks.push(checkDependencies(cwd, spawnSyncImpl));

  const failCount = checks.filter((c) => c.status === 'fail').length;
  const warnCount = checks.filter((c) => c.status === 'warn').length;
  const anyFail = failCount > 0;
  const strictFailed = strict && warnCount > 0;
  const outcome = result(anyFail || strictFailed ? 1 : 0);

  if (reportTarget) {
    try {
      writeReadinessOutput(reportTarget, JSON.stringify(outcome.report, null, 2) + '\n');
    } catch (error) {
      return reportFailure(error);
    }
  }

  if (!opts || opts.log !== false) {
    for (const c of checks) {
      const marker = c.status === 'pass' ? 'OK   ' :
                     c.status === 'fail' ? 'FAIL ' :
                     c.status === 'warn' ? 'WARN ' : 'SKIP ';
      const stream = c.status === 'fail' ? console.error : console.log;
      stream(`[${marker}] ${c.name}: ${c.detail}`);
    }
    const summary = anyFail
      ? `[doctor] ${failCount} failing check(s). See above.`
      : strictFailed
        ? `[doctor] strict mode failed because ${warnCount} warning check(s) were reported.`
        : `[doctor] all checks passed.`;
    (anyFail || strictFailed ? console.error : console.log)(summary);
  }

  return outcome;
}

module.exports = {
  runDoctor,
  collectReferencedEnvVars,
  resolvePolicyPath,
  checkNodeVersion,
  checkPolicyExists,
  checkPolicyParses,
  checkSchemaVersion,
  checkEnvVars,
  checkDistWritable,
  checkDependencies,
  tryParsePolicy,
  MIN_NODE_MAJOR,
  MIN_NODE_VERSION,
  SCHEMA_CURRENT_VERSION,
};
