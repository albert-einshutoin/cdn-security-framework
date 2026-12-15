#!/usr/bin/env node
/**
 * Opt-in local Edge pass-through budget (#1026). Loopback workerd only: no deploy, no network, no credentials.
 * Local results are not real-Edge evidence; managed Edge CPU stays UNKNOWN here.
 *
 *   node scripts/benchmark-edge-local.js check [--budget <file>] [--output <file>]
 *   node scripts/benchmark-edge-local.js calibrate --runs <n> --output-dir <dir> [--budget <file>]
 *
 * Exit: 0 PASS, 1 FAIL (budget exceeded or a deny verdict changed), 2 Error, 3 INCONCLUSIVE (budget from another machine).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { performance } from 'node:perf_hooks';
import { benchmarkCases, type BenchmarkCase } from './edge-benchmark-fixture';
import { prepareBenchmark, workerdConfig } from './benchmark-edge-k6';
import { sha, summarize } from './edge-benchmark-cpu';

const root = path.resolve(__dirname, '..');
export const defaultBudgetFile = path.join(root, 'benchmarks/edge/local-budget.json');
/** Fixed load: closed loop, one outstanding request, so queueing never enters the wall time. */
export const load = { samples: 1000, warmup: 200, concurrency: 1 } as const;
/** A check compares the per-series median of this many fresh runs, so one disturbed run cannot fail it alone. */
export const checkRuns = 3;
/** relTol = max(multiplier × cross-run (max−min)/median, minRelative); absoluteMs covers timer and loopback jitter below 1 ms. */
export const margin = { multiplier: 2, minRelative: 0.10, absoluteMs: 0.2 } as const;
export const configLabels: Record<string, string> = { basic: 'normal', regex: 'regex-256', graphql: 'GraphQL-64K',
  hmac: 'HMAC-1MiB', rs256: 'RS256/JWKS', bare: 'no-op baseline' };
const quantiles = ['p50', 'p95', 'p99'] as const;
/**
 * Only p50 gates. On a shared developer machine p95/p99 of sub-millisecond loopback requests moved up to ~3x between
 * adjacent runs and up to ~6x across the full range of runs, so a tail gate would fail on noise; tails are still measured
 * and reported against advisory budgets.
 */
export const gatedQuantiles = ['p50'] as const;
type Variant = 'bare' | 'generated';
export type SeriesResult = { series: string; caseId: string; variant: Variant; config: string; deny: boolean; expectedStatus: number;
  n: number; wallMs: { p50: number; p95: number; p99: number }; workerdCpuUsPerRequest: number | null; clientCpuUsPerRequest: number };
export type RunResult = { environment: Environment; identity: unknown; load: typeof load; series: SeriesResult[] };
export type Environment = { platform: string; arch: string; cpuModel: string; cpuCount: number; node: string; workerd: string };
/** The only machine facts a check compares; same-model hardware, OS updates and background load are not detected. */
const environmentKeys = ['platform', 'arch', 'cpuModel', 'cpuCount', 'node', 'workerd'] as const;

export function environment(): Environment {
  return { platform: process.platform, arch: process.arch, cpuModel: os.cpus()[0]?.model || 'unknown', cpuCount: os.cpus().length,
    node: process.version, workerd: require('workerd/package.json').version };
}

/** Every case in both variants. A `bare` deny case is the control: the same input reaches the origin when nothing validates it. */
export function seriesPlan() {
  return benchmarkCases.flatMap(spec => (['bare', 'generated'] as const).map(variant => ({ spec, variant,
    series: spec.id + '/' + variant, config: variant === 'bare' ? 'bare' : spec.profile, deny: variant === 'generated' && spec.status >= 400 })));
}

/**
 * Oracle for every warmup and measured response. A generated deny case must return its deny status without an origin
 * marker; anything else must reach the synthetic origin with the exact case, variant, request id and body hash.
 */
export function verifyResponse(spec: BenchmarkCase, variant: Variant, requestId: string, status: number, originHeader: string | undefined, body: string): void {
  if (variant === 'generated' && spec.status >= 400) {
    assert.equal(status, spec.status, `${spec.id}/${variant}: deny verdict changed (validation skipped?): HTTP ${status}`);
    assert.equal(originHeader, undefined, `${spec.id}/${variant}: denied request reached the origin`);
    return;
  }
  assert.equal(status, 200, `${spec.id}/${variant}: HTTP ${status}: ${body.slice(0, 200)}`);
  assert.equal(originHeader, 'synthetic', `${spec.id}/${variant}: response did not come from the synthetic origin`);
  const reply = JSON.parse(body) as Record<string, unknown>;
  assert.deepEqual([reply.id, reply.case, reply.variant, reply.bodyHash, reply.bodyBytes],
    [requestId, spec.id, variant, sha(spec.body || ''), Buffer.byteLength(spec.body || '')], `${spec.id}/${variant}: origin oracle mismatch`);
  if (spec.profile === 'hmac' && variant === 'generated') assert.equal(reply.signatureVerified, true, `${spec.id}/${variant}: origin signature not verified`);
}

/** Cumulative CPU of the workerd process (all its isolates). null when the platform offers no reader. */
export function processCpuMs(pid: number): number | null {
  if (process.platform === 'linux') {
    const fields = fs.readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
    const tick = Number(execFileSync('getconf', ['CLK_TCK'], { encoding: 'utf8' }).trim());
    return (Number(fields[11]) + Number(fields[12])) * 1000 / tick;
  }
  if (process.platform !== 'darwin') return null;
  return parseCpuTime(execFileSync('ps', ['-o', 'time=', '-p', String(pid)], { encoding: 'utf8' }).trim());
}
/** BSD `ps -o time` format: [[dd-]hh:]mm:ss.cc */
export function parseCpuTime(text: string): number {
  const match = /^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$/.exec(text);
  assert.ok(match, 'Unrecognised ps CPU time: ' + text);
  const [, days = '0', hours = '0', minutes, seconds] = match;
  return ((Number(days) * 24 + Number(hours)) * 60 + Number(minutes)) * 60000 + Number(seconds) * 1000;
}

function send(agent: http.Agent, port: number, probeKey: string, spec: BenchmarkCase, variant: Variant, requestId: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const request = http.request({ host: '127.0.0.1', port, path: `/${spec.id}/${variant}`, method: spec.method,
      headers: { 'x-csf-key': probeKey, 'x-csf-id': requestId, ...(spec.body ? { 'content-length': Buffer.byteLength(spec.body) } : {}) },
      agent, timeout: 10000 }, response => {
      const chunks: Buffer[] = []; let received = 0;
      response.on('data', chunk => { received += chunk.length; if (received > 65536) response.destroy(new Error('Response budget exceeded')); else chunks.push(chunk); });
      response.on('error', reject);
      response.on('end', () => {
        const elapsed = performance.now() - started;
        try {
          verifyResponse(spec, variant, requestId, response.statusCode!, response.headers['x-csf-origin'] as string | undefined, Buffer.concat(chunks).toString());
          resolve(elapsed);
        } catch (error) { reject(error); }
      });
    });
    request.on('timeout', () => request.destroy(new Error(requestId + ': request deadline'))); request.on('error', reject);
    request.end(spec.body);
  });
}

/** One run on a fresh workerd: every series gets the same warmup, sample count and order. */
export async function runOnce(): Promise<RunResult> {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'csf-edge-local-'));
  const server = net.createServer(); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const port = (server.address() as net.AddressInfo).port; await new Promise<void>(resolve => server.close(() => resolve()));
  const prepared = prepareBenchmark(directory, 'http://127.0.0.1:' + port);
  fs.writeFileSync(path.join(directory, 'config.capnp'), workerdConfig(prepared.identity.generated.map(({ role }) => role), prepared.vars, { gateway: port }), { mode: 0o600 });
  const runtime = spawn(require('workerd').default, ['serve', 'config.capnp'], { cwd: directory, env: { PATH: process.env.PATH }, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  runtime.stdout.on('data', chunk => { log = (log + chunk).slice(-8192); }); runtime.stderr.on('data', chunk => { log = (log + chunk).slice(-8192); });
  const closed = once(runtime, 'close');
  const agent = new http.Agent({ keepAlive: true, maxSockets: load.concurrency });
  try {
    let ready = false;
    for (let n = 0; n < 200 && !ready; n++) {
      assert.equal(runtime.exitCode, null, 'workerd startup failed: ' + log);
      ready = await new Promise<boolean>(resolve => { const socket = net.connect(port, '127.0.0.1');
        socket.once('connect', () => { socket.destroy(); resolve(true); }); socket.once('error', () => resolve(false)); });
      if (!ready) await new Promise(resolve => setTimeout(resolve, 25));
    }
    assert.ok(ready, 'workerd readiness deadline');
    const series: SeriesResult[] = [];
    for (const { spec, variant, series: name, config, deny } of seriesPlan()) {
      for (let i = 0; i < load.warmup; i++) await send(agent, port, prepared.vars.PROBE_KEY, spec, variant, `${name.replace('/', '-')}-w${i}`);
      const samples: number[] = [], cpuBefore = processCpuMs(runtime.pid!), client = process.cpuUsage();
      for (let i = 0; i < load.samples; i++) samples.push(await send(agent, port, prepared.vars.PROBE_KEY, spec, variant, `${name.replace('/', '-')}-m${i}`));
      const clientCpu = process.cpuUsage(client), cpuAfter = processCpuMs(runtime.pid!);
      const { n, p50, p95, p99 } = summarize(samples);
      series.push({ series: name, caseId: spec.id, variant, config, deny, expectedStatus: variant === 'bare' ? 200 : spec.status, n, wallMs: { p50, p95, p99 },
        workerdCpuUsPerRequest: cpuBefore === null || cpuAfter === null ? null : (cpuAfter - cpuBefore) * 1000 / n,
        clientCpuUsPerRequest: (clientCpu.user + clientCpu.system) / n });
      console.error(JSON.stringify({ series: name, n, p50, p95, p99 }));
    }
    const { probeKey: _secret, ...manifest } = prepared.manifest;
    return { environment: environment(), load, series, identity: { ...prepared.identity, manifestSha256: sha(JSON.stringify(manifest)),
      runnerSha256: sha(fs.readFileSync(__filename)), packageLockSha256: sha(fs.readFileSync(path.join(root, 'package-lock.json'))) } };
  } finally {
    agent.destroy(); runtime.kill('SIGTERM');
    const kill = setTimeout(() => runtime.kill('SIGKILL'), 3000);
    await closed; clearTimeout(kill);
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

export type BudgetEntry = { series: string; config: string; deny: boolean;
  quantiles: Record<'p50' | 'p95' | 'p99', { runsMs: number[]; medianMs: number; spread: number; relativeTolerance: number; budgetMs: number }> };
export type Budget = { schemaVersion: 1; scope: string; environment: Environment; load: typeof load; checkRuns: number; gatedQuantiles: readonly string[]; margin: typeof margin & { rule: string };
  calibration: { runs: number; identity: unknown }; series: BudgetEntry[] };

export const median = (values: number[]): number => { const sorted = [...values].sort((a, b) => a - b), mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2; };
const round = (value: number) => Math.round(value * 1e4) / 1e4;
/** Calibration run counts accepted by `calibrate`; a stored budget must lie in the same range. */
const calibrationRunRange = { min: 3, max: 10 } as const;
/**
 * The one derivation used by calibrate and by validation: round the runs first, then compute every stored figure from those
 * rounded runs, so a stored budget can be recomputed exactly from its own `runsMs`.
 */
function deriveLimit(runsMs: number[]) {
  const mid = median(runsMs), spread = mid > 0 ? (Math.max(...runsMs) - Math.min(...runsMs)) / mid : 0;
  const medianMs = round(mid), relativeTolerance = round(Math.max(margin.minRelative, margin.multiplier * spread));
  return { runsMs, medianMs, spread: round(spread), relativeTolerance, budgetMs: round(medianMs + Math.max(medianMs * relativeTolerance, margin.absoluteMs)) };
}

/** Per-series median of each quantile and CPU figure across runs; the result is what the budget is checked against. */
export function aggregateRuns(runs: RunResult[]): RunResult {
  assert.ok(runs.length > 0, 'No runs to aggregate');
  for (const run of runs) assert.deepEqual(run.series.map(item => item.series), runs[0].series.map(item => item.series), 'Runs must share one series plan');
  return { ...runs[0], series: runs[0].series.map((item, index) => {
    const all = runs.map(run => run.series[index]), cpu = all.map(row => row.workerdCpuUsPerRequest);
    return { ...item, n: all.reduce((sum, row) => sum + row.n, 0),
      wallMs: { p50: median(all.map(row => row.wallMs.p50)), p95: median(all.map(row => row.wallMs.p95)), p99: median(all.map(row => row.wallMs.p99)) },
      workerdCpuUsPerRequest: cpu.every(value => value !== null) ? median(cpu as number[]) : null,
      clientCpuUsPerRequest: median(all.map(row => row.clientCpuUsPerRequest)) };
  }) };
}

export function deriveBudget(runs: RunResult[]): Budget {
  assert.ok(runs.length >= calibrationRunRange.min, 'At least three calibration runs required');
  const first = runs[0];
  for (const run of runs) assert.deepEqual(run.environment, first.environment, 'Calibration runs must share one machine and runtime');
  const series = first.series.map(({ series: name, config, deny }) => {
    const entry = { series: name, config, deny, quantiles: {} } as BudgetEntry;
    for (const q of quantiles) {
      const values = runs.map(run => { const found = run.series.find(item => item.series === name); assert.ok(found, 'Missing series ' + name); return found.wallMs[q]; });
      entry.quantiles[q] = deriveLimit(values.map(round));
    }
    return entry;
  });
  return { schemaVersion: 1, scope: 'local loopback workerd on the calibration machine only; not a real-Edge budget',
    environment: first.environment, load: first.load, checkRuns, gatedQuantiles, calibration: { runs: runs.length, identity: first.identity },
    margin: { ...margin, rule: 'gated quantiles pass iff observed (median of checkRuns fresh runs) <= medianMs + max(medianMs * relativeTolerance, absoluteMs); relativeTolerance = max(multiplier * (max-min)/median over calibration runs, minRelative); with multiplier >= 1 every calibration run is inside its own budget' },
    series };
}

const uniqueNames = (names: string[], label: string) => {
  const seen = new Set<string>();
  for (const name of names) { assert.ok(!seen.has(name), `Duplicate ${label} series ${name}`); seen.add(name); }
  return seen;
};

/**
 * A budget is trusted only when it is complete and self-consistent: every compared environment key, the current margin rule,
 * a valid calibration count, unique series, exactly the p50/p95/p99 quantiles, and for each positive finite calibration runs from which every stored
 * figure (median, spread, tolerance, limit) is recomputed exactly and finite. Anything else is an Error.
 */
export function validateBudget(budget: Budget): void {
  assert.equal(budget.schemaVersion, 1, 'Unknown budget schema');
  for (const key of environmentKeys) {
    const value = budget.environment?.[key];
    assert.ok(typeof value === (key === 'cpuCount' ? 'number' : 'string'), `Budget environment.${key} is missing`);
  }
  assert.deepEqual([budget.margin?.multiplier, budget.margin?.minRelative, budget.margin?.absoluteMs], [margin.multiplier, margin.minRelative, margin.absoluteMs],
    'Budget margin differs from this runner');
  const calibrationRuns = budget.calibration?.runs;
  assert.ok(Number.isSafeInteger(calibrationRuns) && calibrationRuns >= calibrationRunRange.min && calibrationRuns <= calibrationRunRange.max,
    `Budget calibration.runs must be an integer ${calibrationRunRange.min}..${calibrationRunRange.max}`);
  assert.ok(Array.isArray(budget.series), 'Budget series is missing');
  uniqueNames(budget.series.map(entry => entry.series), 'budget');
  for (const entry of budget.series) {
    const keys = Object.keys(entry.quantiles ?? {}).sort();
    assert.deepEqual(keys, [...quantiles].sort(), `${entry.series} quantiles must be exactly ${quantiles.join(', ')}`);
  }
  for (const entry of budget.series) for (const q of quantiles) {
    const limit = entry.quantiles?.[q];
    assert.ok(limit, `${entry.series} ${q} budget is missing`);
    const runsMs = limit.runsMs;
    assert.ok(Array.isArray(runsMs) && runsMs.length === calibrationRuns && runsMs.every(value => Number.isFinite(value) && value > 0 && round(value) === value),
      `${entry.series} ${q} runsMs must hold ${calibrationRuns} positive finite values with at most 4 decimals`);
    const stored = [limit.medianMs, limit.spread, limit.relativeTolerance, limit.budgetMs];
    const derived = deriveLimit(runsMs), expected = [derived.medianMs, derived.spread, derived.relativeTolerance, derived.budgetMs];
    // Huge runs can overflow while deriving, and a stored 1e400 parses to Infinity too; equal infinities would always pass.
    assert.ok([...stored, ...expected].every(Number.isFinite),
      `${entry.series} ${q} stored [${stored.join(', ')}] or derived [${expected.join(', ')}] is not finite`);
    assert.ok(stored.every((value, index) => value === expected[index]),
      `${entry.series} ${q} stored [median, spread, tolerance, limit] ${JSON.stringify(stored)} disagrees with ${JSON.stringify(expected)} from runsMs`);
  }
}

export function evaluateBudget(budget: Budget, run: RunResult) {
  validateBudget(budget);
  const mismatched = environmentKeys.filter(key => budget.environment[key] !== run.environment[key]);
  const measured = uniqueNames(run.series.map(item => item.series), 'measured');
  for (const name of measured) assert.ok(budget.series.some(entry => entry.series === name), 'No budget for measured series ' + name);
  const rows = budget.series.map(entry => {
    const observed = run.series.find(item => item.series === entry.series);
    assert.ok(observed, 'Missing series ' + entry.series);
    // Compare against the stored limit, the same number every report shows.
    return { series: entry.series, config: entry.config, deny: entry.deny, quantiles: quantiles.map(q => ({ quantile: q, observedMs: observed.wallMs[q],
      budgetMs: entry.quantiles[q].budgetMs, gating: (gatedQuantiles as readonly string[]).includes(q), pass: observed.wallMs[q] <= entry.quantiles[q].budgetMs })) };
  });
  const exceeded = (gating: boolean) => rows.flatMap(row => row.quantiles.filter(item => !item.pass && item.gating === gating)
    // Unrounded on both sides: rounding the observed value can print "2.831 > 2.831".
    .map(item => `${row.series} ${item.quantile} ${item.observedMs} > ${item.budgetMs} ms`));
  const failed = exceeded(true), advisoryExceeded = exceeded(false);
  const status = mismatched.length ? 'INCONCLUSIVE' : failed.length ? 'FAIL' : 'PASS';
  return { status, environmentMismatch: mismatched, failed, advisoryExceeded, rows };
}

async function main(): Promise<number> {
  const [mode, ...args] = process.argv.slice(2);
  const options: Record<string, string> = {};
  for (let at = 0; at < args.length; at += 2) {
    assert.ok(['--budget', '--output', '--output-dir', '--runs'].includes(args[at]) && args[at + 1] && !args[at + 1].startsWith('--'), 'Invalid argument: ' + args[at]);
    options[args[at]] = args[at + 1];
  }
  const budgetFile = path.resolve(options['--budget'] || defaultBudgetFile);
  if (mode === 'calibrate') {
    const runs = Number(options['--runs']);
    assert.ok(Number.isSafeInteger(runs) && runs >= calibrationRunRange.min && runs <= calibrationRunRange.max && options['--output-dir'], 'calibrate requires --runs 3..10 and --output-dir');
    const directory = path.resolve(options['--output-dir']); fs.mkdirSync(directory, { recursive: true });
    const results: RunResult[] = [];
    for (let run = 0; run < runs; run++) {
      results.push(await runOnce());
      fs.writeFileSync(path.join(directory, `calibration-run-${run + 1}.json`), JSON.stringify(results.at(-1), null, 2) + '\n');
    }
    fs.writeFileSync(budgetFile, JSON.stringify(deriveBudget(results), null, 2) + '\n');
    console.log(JSON.stringify({ status: 'CALIBRATED', runs, budget: path.relative(root, budgetFile) }));
    return 0;
  }
  assert.equal(mode, 'check', 'Usage: benchmark-edge-local.js check|calibrate');
  const budget = JSON.parse(fs.readFileSync(budgetFile, 'utf8')) as Budget;
  validateBudget(budget);
  assert.deepEqual(budget.series.map(entry => entry.series).sort(), seriesPlan().map(item => item.series).sort(), 'Budget series differ from the benchmark plan');
  assert.deepEqual([budget.load, budget.checkRuns, budget.gatedQuantiles], [load, checkRuns, gatedQuantiles], 'Budget was calibrated under a different load or gate');
  const runs: RunResult[] = [];
  try { for (let i = 0; i < checkRuns; i++) runs.push(await runOnce()); }
  catch (error) {
    if (!(error instanceof assert.AssertionError) || /startup|readiness/.test(error.message)) throw error;
    console.log(JSON.stringify({ status: 'FAIL', reason: error.message }));
    return 1;
  }
  const run = aggregateRuns(runs), verdict = evaluateBudget(budget, run);
  const output = path.resolve(options['--output'] || path.join(root, 'reports', `edge-local-check-${Date.now()}.json`));
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, JSON.stringify({ ...verdict, managedEdgeCpu: 'UNKNOWN: local workerd has no managed Edge CPU', aggregate: run, runs }, null, 2) + '\n');
  console.log(JSON.stringify({ status: verdict.status, environmentMismatch: verdict.environmentMismatch, failed: verdict.failed, advisoryExceeded: verdict.advisoryExceeded.length, report: output }));
  return verdict.status === 'PASS' ? 0 : verdict.status === 'FAIL' ? 1 : 3;
}

if (require.main === module) main().then(code => { process.exitCode = code; }, error => { console.error(error instanceof Error ? error.message : error); process.exitCode = 2; });
