import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { afterEach, beforeEach, expect, test } from 'vitest';

const { runDoctor } = createRequire(import.meta.url)('../../lib');
const cli = path.resolve('bin/cli.js');
const policy = 'version: 2\nrequest: { allow_methods: [GET] }\nresponse_headers: {}\n';
let cwd: string;
let input: string;

beforeEach(() => {
  cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'doctor-output-'));
  input = path.join(cwd, 'policy.yml');
  fs.writeFileSync(input, policy);
});
afterEach(() => fs.rmSync(cwd, { recursive: true, force: true }));

function doctor(reportPath: string, probe = () => {}) {
  return runDoctor({
    cwd, policyPath: 'policy.yml', reportPath, outDir: 'build/cdn', log: false,
    spawnSync: () => {
      probe();
      return { stdout: '{"problems":[]}' };
    },
  });
}

test.each(['explicit', 'default'])('CLI protects the policy from the %s report path', mode => {
  const file = mode === 'default' ? 'doctor-report.json' : 'policy.yml';
  if (mode === 'default') fs.renameSync(input, path.join(cwd, file));
  const args = mode === 'default' ? [] : ['--report', input];
  const r = spawnSync(process.execPath, [cli, 'doctor', '--policy', file, ...args], { cwd, encoding: 'utf8' });
  expect(fs.readFileSync(path.join(cwd, file), 'utf8')).toBe(policy);
  expect(r.status).toBe(1);
  expect(r.stdout).toBe('');
  expect(r.stderr).toBe('[ERROR] DOCTOR_OUTPUT_PROTECTED\n');
});

test.each(['same', 'symlink', 'hardlink'])('API refuses a %s input destination', kind => {
  const file = path.join(cwd, 'report.json');
  if (kind === 'symlink') fs.symlinkSync(input, file);
  if (kind === 'hardlink') fs.linkSync(input, file);
  const result = doctor(kind === 'same' ? './policy.yml' : 'report.json');
  expect(fs.readFileSync(input, 'utf8')).toBe(policy);
  expect(result).toMatchObject({ exitCode: 1, report: { exitCode: 1 } });
  expect(result.report.checks).toContainEqual({ name: 'report_output', status: 'fail', detail: 'DOCTOR_OUTPUT_PROTECTED' });
});

test('API pins the input before checks and refuses a changed destination', () => {
  const moved = path.join(cwd, 'report.json');
  const result = doctor(moved, () => fs.renameSync(input, moved));
  expect(fs.readFileSync(moved, 'utf8')).toBe(policy);
  expect(result).toMatchObject({ exitCode: 1, report: { exitCode: 1 } });
  expect(result.report.checks.at(-1).detail).toBe('DOCTOR_OUTPUT_WRITE_FAILED');
});

test.each(['absolute', 'relative'])('API protects the file read through a directory alias and .. (%s)', mode => {
  fs.mkdirSync(path.join(cwd, 'sub'));
  fs.mkdirSync(path.join(cwd, 'different'));
  fs.symlinkSync(path.join(cwd, 'sub'), path.join(cwd, 'different/link'), 'dir');
  const policyPath = (mode === 'absolute' ? cwd + '/' : '') + 'different/link/../policy.yml';
  const other = path.join(cwd, 'different/policy.yml');
  fs.writeFileSync(other, 'different policy');
  const result = runDoctor({ cwd, policyPath, reportPath: input, log: false });
  expect(fs.readFileSync(input, 'utf8')).toBe(policy);
  expect(fs.readFileSync(other, 'utf8')).toBe('different policy');
  expect(result.report.checks.at(-1).detail).toBe('DOCTOR_OUTPUT_PROTECTED');
});

test.each(['doctor', 'readiness'])('%s protects a relative policy reached through a link and ..', command => {
  fs.mkdirSync(path.join(cwd, 'sub'));
  fs.mkdirSync(path.join(cwd, 'different'));
  fs.symlinkSync(path.join(cwd, 'sub'), path.join(cwd, 'different/link'), 'dir');
  const file = 'different/link/../policy.yml';
  const r = spawnSync(process.execPath, [cli, command, '--policy', file, '--report', file], { cwd, encoding: 'utf8' });
  expect(fs.readFileSync(input, 'utf8')).toBe(policy);
  expect(r.status).toBe(1);
  expect(r.stdout).toBe('');
  expect(r.stderr).toBe(`[ERROR] ${command.toUpperCase()}_OUTPUT_PROTECTED\n`);
});

test('a directory link and .. select the filesystem parent for output', () => {
  fs.mkdirSync(path.join(cwd, 'left'));
  fs.mkdirSync(path.join(cwd, 'right/sub'), { recursive: true });
  fs.symlinkSync(path.join(cwd, 'right/sub'), path.join(cwd, 'left/link'), 'dir');
  const other = path.join(cwd, 'left/report.json');
  fs.writeFileSync(other, 'unrelated');
  const result = doctor(`${cwd}/left/link/../report.json`);
  expect(fs.readFileSync(other, 'utf8')).toBe('unrelated');
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(fs.readFileSync(path.join(cwd, 'right/report.json'), 'utf8'))).toEqual(result.report);
});

test.each(['report/', 'report/.', 'report/sub/..'])('preserves a regular file for invalid output %s', name => {
  const file = path.join(cwd, 'report');
  fs.writeFileSync(file, 'keep');
  expect(doctor(name).exitCode).toBe(1);
  expect(fs.readFileSync(file, 'utf8')).toBe('keep');
});

test('worker threads can save a report and reject an input collision', async () => {
  const worker = new Worker(`
    const { workerData, parentPort } = require('node:worker_threads');
    const { runDoctor } = require(workerData.lib);
    const run = reportPath => runDoctor({
      cwd: workerData.cwd, policyPath: 'policy.yml', reportPath, log: false,
      spawnSync: () => ({ stdout: '{"problems":[]}' }),
    }).exitCode;
    parentPort.postMessage([run('policy.yml'), run('report.json')]);
  `, { eval: true, workerData: { lib: path.resolve('lib'), cwd } });
  const codes = await new Promise((resolve, reject) => {
    worker.once('message', resolve);
    worker.once('error', reject);
  });
  expect(codes).toEqual([1, 0]);
  expect(JSON.parse(fs.readFileSync(path.join(cwd, 'report.json'), 'utf8')).exitCode).toBe(0);
  expect(fs.readFileSync(input, 'utf8')).toBe(policy);
});

test('CLI returns only a fixed diagnostic when the output cannot be prepared', () => {
  const r = spawnSync(process.execPath, [cli, 'doctor', '--policy', input, '--report', 'missing/report.json'], { cwd, encoding: 'utf8' });
  expect(r.status).toBe(1);
  expect(r.stdout).toBe('');
  expect(r.stderr).toBe('[ERROR] DOCTOR_OUTPUT_WRITE_FAILED\n');
});

test('API replaces an ordinary report and honors outDir relative to cwd', () => {
  const file = path.join(cwd, 'report.json');
  fs.writeFileSync(file, 'previous');
  const result = doctor('report.json');
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(fs.readFileSync(file, 'utf8'))).toEqual(result.report);
  expect(fs.readFileSync(input, 'utf8')).toBe(policy);
  for (const leaf of ['edge', 'infra']) expect(fs.statSync(path.join(cwd, 'build/cdn', leaf)).isDirectory()).toBe(true);
});
