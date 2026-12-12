#!/usr/bin/env node

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const {
  runDoctor,
  collectReferencedEnvVars,
  checkNodeVersion,
  checkPolicyExists,
  checkPolicyParses,
  checkSchemaVersion,
  checkEnvVars,
  checkDistWritable,
  checkDependencies,
  tryParsePolicy,
  resolvePolicyPath,
  MIN_NODE_MAJOR,
  MIN_NODE_VERSION,
  SCHEMA_CURRENT_VERSION,
} = require('./cli-doctor.js');

function test(name: string, fn: () => void) {
  try {
    fn();
    console.log('OK:', name);
  } catch (e: unknown) {
    console.error('FAIL:', name);
    console.error(e instanceof Error && e.stack ? e.stack : String(e));
    process.exitCode = 1;
  }
}

function mktmp(prefix = 'doctor-unit-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix || 'doctor-unit-'));
}

const repoRoot = path.join(__dirname, '..');

function runWritableDoctor(tmp: string, extra: Record<string, unknown> = {}) {
  fs.mkdirSync(path.join(tmp, 'policy'), { recursive: true });
  fs.writeFileSync(path.join(tmp, 'policy', 'security.yml'), 'version: 2\nrequest:\n  allow_methods: [GET]\nresponse_headers: {}\n');
  return runDoctor({
    cwd: tmp,
    pkgRoot: repoRoot,
    envProvider: (): undefined => undefined,
    spawnSync: (): { stdout: string } => ({ stdout: JSON.stringify({ problems: [] }) }),
    log: false,
    reportPath: 'doctor-report.json',
    ...extra,
  });
}

// Without --out-dir, only an unusable default dist/infra directory is advisory; edge, explicit
// targets and probe-file errors (name collision, write, cleanup) fail closed.
function expectedOutputStatus(leaf: string, outDir: string | undefined) {
  return leaf === 'infra' && outDir === undefined ? 'warn' : 'fail';
}

const OUTPUT_MODES: Array<{ label: string; outDir: string | undefined }> = [
  { label: 'default dist', outDir: undefined },
  { label: '--out-dir', outDir: 'custom-out' },
];

// ---- collectReferencedEnvVars --------------------------------------------

test('collectReferencedEnvVars: returns [] for policy without env refs', () => {
  const doc = {
    version: 2,
    request: { allow_methods: ['GET'] },
    response_headers: {},
  };
  assert.deepStrictEqual(collectReferencedEnvVars(doc), []);
});

test('collectReferencedEnvVars: picks token_env, credentials_env, secret_env across routes', () => {
  const doc = {
    routes: [
      { name: 'admin', match: { path_prefixes: ['/admin'] }, auth_gate: { type: 'static_token', token_env: 'EDGE_ADMIN_TOKEN' } },
      { name: 'basic', match: { path_prefixes: ['/b'] }, auth_gate: { type: 'basic_auth', credentials_env: 'BASIC_AUTH_CREDS' } },
      { name: 'jwt', match: { path_prefixes: ['/api'] }, auth_gate: { type: 'jwt', algorithm: 'HS256', secret_env: 'JWT_SECRET' } },
      { name: 'signed', match: { path_prefixes: ['/d'] }, auth_gate: { type: 'signed_url', secret_env: 'URL_SIGNING_SECRET' } },
    ],
  };
  assert.deepStrictEqual(
    collectReferencedEnvVars(doc),
    ['BASIC_AUTH_CREDS', 'EDGE_ADMIN_TOKEN', 'JWT_SECRET', 'URL_SIGNING_SECRET']
  );
});

test('collectReferencedEnvVars: picks origin.auth.secret_env', () => {
  const doc = { origin: { auth: { type: 'custom_header', header: 'X-Edge-Secret', secret_env: 'ORIGIN_SECRET' } } };
  assert.deepStrictEqual(collectReferencedEnvVars(doc), ['ORIGIN_SECRET']);
});

test('collectReferencedEnvVars: dedups repeated env names', () => {
  const doc = {
    routes: [
      { name: 'a', match: {}, auth_gate: { type: 'jwt', algorithm: 'HS256', secret_env: 'JWT_SECRET' } },
      { name: 'b', match: {}, auth_gate: { type: 'jwt', algorithm: 'HS256', secret_env: 'JWT_SECRET' } },
    ],
    origin: { auth: { type: 'custom_header', header: 'X', secret_env: 'JWT_SECRET' } },
  };
  assert.deepStrictEqual(collectReferencedEnvVars(doc), ['JWT_SECRET']);
});

test('collectReferencedEnvVars: ignores empty string env names', () => {
  const doc = {
    routes: [
      { name: 'a', match: {}, auth_gate: { type: 'static_token', token_env: '' } },
    ],
  };
  assert.deepStrictEqual(collectReferencedEnvVars(doc), []);
});

// ---- checkNodeVersion ----------------------------------------------------

test('checkNodeVersion: pass at >= MIN_NODE_VERSION', () => {
  const r = checkNodeVersion(`v${MIN_NODE_VERSION}`);
  assert.strictEqual(r.status, 'pass');
});

test('checkNodeVersion: minimum version matches package.json engines.node', () => {
  const pkg = require(path.join(repoRoot, 'package.json'));
  const match = /^>=\s*(\d+\.\d+\.\d+)/.exec(pkg.engines.node);
  assert.ok(match, `unexpected engines.node format: ${pkg.engines.node}`);
  assert.strictEqual(MIN_NODE_VERSION, match![1]);
});

test('checkNodeVersion: fail below required major version', () => {
  const r = checkNodeVersion(`v${MIN_NODE_MAJOR - 2}.5.0`);
  assert.strictEqual(r.status, 'fail');
  assert.strictEqual(r.found, `v${MIN_NODE_MAJOR - 2}.5.0`);
});

test('checkNodeVersion: fail below required minor version', () => {
  const r = checkNodeVersion('v20.11.1');
  assert.strictEqual(r.status, 'fail');
  assert.strictEqual(r.required, `>=${MIN_NODE_VERSION}`);
});

test('checkNodeVersion: fail on unparseable version', () => {
  const r = checkNodeVersion('not-a-version');
  assert.strictEqual(r.status, 'fail');
});

// ---- checkPolicyExists ---------------------------------------------------

test('checkPolicyExists: pass when file exists', () => {
  const tmp = mktmp();
  const p = path.join(tmp, 'p.yml');
  fs.writeFileSync(p, 'version: 2\n');
  try {
    assert.strictEqual(checkPolicyExists(p).status, 'pass');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('checkPolicyExists: fail when file missing', () => {
  const tmp = mktmp();
  try {
    assert.strictEqual(checkPolicyExists(path.join(tmp, 'nope.yml')).status, 'fail');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---- tryParsePolicy + checkPolicyParses ----------------------------------

test('checkPolicyParses: pass on valid yaml object', () => {
  const tmp = mktmp();
  const p = path.join(tmp, 'p.yml');
  fs.writeFileSync(p, 'version: 2\nrequest:\n  allow_methods: [GET]\n');
  try {
    const parsed = tryParsePolicy(p);
    assert.ok(parsed.ok);
    assert.strictEqual(checkPolicyParses(parsed).status, 'pass');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('checkPolicyParses: fail on yaml syntax error', () => {
  const tmp = mktmp();
  const p = path.join(tmp, 'p.yml');
  fs.writeFileSync(p, '::: not yaml :\n  - [unclosed\n');
  try {
    const parsed = tryParsePolicy(p);
    assert.strictEqual(parsed.ok, false);
    assert.strictEqual(checkPolicyParses(parsed).status, 'fail');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('checkPolicyParses: fail on non-object top-level value', () => {
  const r = checkPolicyParses({ ok: true, doc: 'just a string' });
  assert.strictEqual(r.status, 'fail');
});

// ---- checkSchemaVersion --------------------------------------------------

test('checkSchemaVersion: pass when matches current', () => {
  assert.strictEqual(checkSchemaVersion({ version: SCHEMA_CURRENT_VERSION }).status, 'pass');
});

test('checkSchemaVersion: fail when version missing', () => {
  assert.strictEqual(checkSchemaVersion({}).status, 'fail');
});

test('checkSchemaVersion: fail when version mismatched', () => {
  const r = checkSchemaVersion({ version: SCHEMA_CURRENT_VERSION + 1 });
  assert.strictEqual(r.status, 'fail');
  assert.strictEqual(r.found, SCHEMA_CURRENT_VERSION + 1);
  assert.strictEqual(r.expected, SCHEMA_CURRENT_VERSION);
});

test('checkSchemaVersion: skip on null policyDoc', () => {
  assert.strictEqual(checkSchemaVersion(null).status, 'skip');
});

// ---- checkEnvVars --------------------------------------------------------

test('checkEnvVars: pass when policy references no env vars', () => {
  const env = (): undefined => undefined;
  const r = checkEnvVars({ routes: [] }, env);
  assert.strictEqual(r.status, 'pass');
});

test('checkEnvVars: fail when referenced env is missing', () => {
  const doc = {
    routes: [{ name: 'a', match: {}, auth_gate: { type: 'static_token', token_env: 'EDGE_ADMIN_TOKEN' } }],
  };
  const r = checkEnvVars(doc, (): undefined => undefined);
  assert.strictEqual(r.status, 'fail');
  assert.deepStrictEqual(r.missing, ['EDGE_ADMIN_TOKEN']);
});

test('checkEnvVars: fail when referenced env is empty string', () => {
  const doc = {
    routes: [{ name: 'a', match: {}, auth_gate: { type: 'static_token', token_env: 'EDGE_ADMIN_TOKEN' } }],
  };
  const r = checkEnvVars(doc, (name: string) => (name === 'EDGE_ADMIN_TOKEN' ? '' : undefined));
  assert.strictEqual(r.status, 'fail');
});

test('checkEnvVars: pass when all referenced env vars are set', () => {
  const doc = {
    routes: [{ name: 'a', match: {}, auth_gate: { type: 'jwt', algorithm: 'HS256', secret_env: 'JWT_SECRET' } }],
    origin: { auth: { type: 'custom_header', header: 'X', secret_env: 'ORIGIN_SECRET' } },
  };
  const env = (name: string) => ({ JWT_SECRET: 'x', ORIGIN_SECRET: 'y' } as Record<string, string>)[name];
  const r = checkEnvVars(doc, env);
  assert.strictEqual(r.status, 'pass');
  assert.deepStrictEqual(r.missing, []);
});

test('checkEnvVars: skip when policyDoc is null', () => {
  assert.strictEqual(checkEnvVars(null, () => 'x').status, 'skip');
});

// ---- checkDistWritable ---------------------------------------------------

test('checkDistWritable: pass when cwd is writable', () => {
  const tmp = mktmp();
  try {
    assert.strictEqual(checkDistWritable(tmp).status, 'pass');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

for (const leaf of ['edge', 'infra']) {
  for (const kind of ['file', 'symlink']) {
    test(`runDoctor: preserves existing ${leaf} fixed-name probe ${kind}`, () => {
      const tmp = mktmp();
      try {
        const dir = path.join(tmp, 'dist', leaf);
        fs.mkdirSync(dir, { recursive: true });
        const probe = path.join(dir, '.doctor-write-probe');
        const target = path.join(tmp, 'existing-output.txt');
        fs.writeFileSync(target, 'keep existing output');
        if (kind === 'symlink') fs.symlinkSync(target, probe);
        else fs.writeFileSync(probe, 'keep existing output');
        const result = runWritableDoctor(tmp);
        assert.strictEqual(result.exitCode, 0);
        assert.strictEqual(fs.readFileSync(probe, 'utf8'), 'keep existing output');
        assert.strictEqual(fs.readFileSync(target, 'utf8'), 'keep existing output');
        assert.strictEqual(fs.lstatSync(probe).isSymbolicLink(), kind === 'symlink');
        assert.deepStrictEqual(fs.readdirSync(dir), ['.doctor-write-probe']);
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });
  }

  test(`runDoctor: unwritable default dist/${leaf} is ${expectedOutputStatus(leaf, undefined)}${leaf === 'infra' ? ' and names --out-dir' : ''}`, () => {
    const tmp = mktmp();
    try {
      fs.mkdirSync(path.join(tmp, 'dist'));
      fs.writeFileSync(path.join(tmp, 'dist', leaf), 'keep obstructing file');
      const result = runWritableDoctor(tmp);
      const expected = expectedOutputStatus(leaf, undefined);
      assert.strictEqual(result.exitCode, expected === 'fail' ? 1 : 0);
      const check = result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`);
      assert.strictEqual(check?.status, expected);
      assert.ok(check.detail.includes(`dist/${leaf}/`));
      if (expected === 'warn') assert.ok(check.detail.includes('--out-dir'));
      assert.strictEqual(fs.readFileSync(path.join(tmp, 'dist', leaf), 'utf8'), 'keep obstructing file');
      const written = JSON.parse(fs.readFileSync(path.join(tmp, 'doctor-report.json'), 'utf8'));
      assert.strictEqual(written.checks.find((c: any) => c.name === `dist_${leaf}_writable`)?.status, expected);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test(`runDoctor: --out-dir fails when <out-dir>/${leaf} cannot be created`, () => {
    const tmp = mktmp();
    try {
      fs.mkdirSync(path.join(tmp, 'custom-out'));
      fs.writeFileSync(path.join(tmp, 'custom-out', leaf), 'keep obstructing file');
      const result = runWritableDoctor(tmp, { outDir: 'custom-out' });
      assert.strictEqual(result.exitCode, 1);
      const check = result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`);
      assert.strictEqual(check?.status, 'fail');
      assert.ok(check.detail.includes(`custom-out/${leaf}/`));
      assert.ok(check.detail.includes('build will fail'));
      assert.strictEqual(fs.readFileSync(path.join(tmp, 'custom-out', leaf), 'utf8'), 'keep obstructing file');
      assert.ok(!fs.existsSync(path.join(tmp, 'dist')), 'explicit --out-dir must not probe dist/');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
}

test('runDoctor: unwritable default dist/infra does not block a build to another --out-dir (repro)', () => {
  const tmp = mktmp();
  try {
    fs.mkdirSync(path.join(tmp, 'dist'));
    fs.writeFileSync(path.join(tmp, 'dist', 'infra'), 'regular file');
    const result = runWritableDoctor(tmp, { reportPath: null });
    assert.strictEqual(result.exitCode, 0);
    const infra = result.report.checks.find((c: any) => c.name === 'dist_infra_writable');
    assert.strictEqual(infra?.status, 'warn');
    assert.ok(infra.detail.includes('--out-dir'));
    assert.strictEqual(result.report.checks.filter((c: any) => c.status === 'fail').length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runDoctor: unwritable default dist/infra still fails --strict', () => {
  const tmp = mktmp();
  try {
    fs.mkdirSync(path.join(tmp, 'dist'));
    fs.writeFileSync(path.join(tmp, 'dist', 'infra'), 'regular file');
    const result = runWritableDoctor(tmp, { reportPath: null, strict: true });
    assert.strictEqual(result.exitCode, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

for (const outDir of ['custom-out', 'ABSOLUTE']) {
  test(`runDoctor: --out-dir (${outDir === 'ABSOLUTE' ? 'absolute' : 'relative'}) writable target passes and ignores broken dist/`, () => {
    const tmp = mktmp();
    try {
      fs.mkdirSync(path.join(tmp, 'dist'));
      fs.writeFileSync(path.join(tmp, 'dist', 'infra'), 'regular file');
      fs.writeFileSync(path.join(tmp, 'dist', 'edge'), 'regular file');
      const target = outDir === 'ABSOLUTE' ? path.join(tmp, 'abs-out') : outDir;
      const result = runWritableDoctor(tmp, { reportPath: null, outDir: target });
      assert.strictEqual(result.exitCode, 0);
      const resolved = path.isAbsolute(target) ? target : path.join(tmp, target);
      for (const leaf of ['edge', 'infra']) {
        const check = result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`);
        assert.strictEqual(check?.status, 'pass');
        assert.ok(check.detail.includes(path.join(resolved, leaf)));
        assert.deepStrictEqual(fs.readdirSync(path.join(resolved, leaf)), []);
      }
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
}

for (const mode of OUTPUT_MODES) {
  const base = mode.outDir || 'dist';
  const opts = mode.outDir ? { outDir: mode.outDir } : {};

  for (const kind of ['file', 'symlink']) {
    test(`runDoctor (${mode.label}): exclusive probe collision preserves existing ${kind} and fails closed`, () => {
      const tmp = mktmp();
      const originalUuid = crypto.randomUUID;
      try {
        const target = path.join(tmp, 'existing-output.txt');
        fs.writeFileSync(target, 'keep collision target');
        for (const leaf of ['edge', 'infra']) {
          const dir = path.join(tmp, base, leaf);
          fs.mkdirSync(dir, { recursive: true });
          const probe = path.join(dir, '.doctor-write-probe-collision');
          if (kind === 'symlink') fs.symlinkSync(target, probe);
          else fs.writeFileSync(probe, 'keep collision target');
        }
        crypto.randomUUID = () => 'collision';
        const result = runWritableDoctor(tmp, opts);
        assert.strictEqual(result.exitCode, 1);
        for (const leaf of ['edge', 'infra']) {
          assert.strictEqual(
            result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`)?.status,
            'fail'
          );
          const dir = path.join(tmp, base, leaf);
          const probe = path.join(dir, '.doctor-write-probe-collision');
          assert.strictEqual(fs.readFileSync(probe, 'utf8'), 'keep collision target');
          assert.strictEqual(fs.lstatSync(probe).isSymbolicLink(), kind === 'symlink');
          assert.deepStrictEqual(fs.readdirSync(dir), ['.doctor-write-probe-collision']);
        }
        assert.strictEqual(fs.readFileSync(target, 'utf8'), 'keep collision target');
      } finally {
        crypto.randomUUID = originalUuid;
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });
  }

  test(`runDoctor (${mode.label}): probe cleanup failures are reported on both rows`, () => {
    const tmp = mktmp();
    const originalUnlink = fs.unlinkSync;
    try {
      fs.unlinkSync = (file: string) => {
        if (path.basename(file).startsWith('.doctor-write-probe-')) throw new Error('simulated probe cleanup denial');
        return originalUnlink(file);
      };
      const result = runWritableDoctor(tmp, opts);
      assert.strictEqual(result.exitCode, 1);
      for (const leaf of ['edge', 'infra']) {
        const check = result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`);
        assert.strictEqual(check?.status, 'fail');
        assert.ok(check.detail.includes('simulated probe cleanup denial'));
        const files = fs.readdirSync(path.join(tmp, base, leaf));
        assert.strictEqual(files.length, 1);
        assert.ok(files[0].startsWith('.doctor-write-probe-'));
      }
    } finally {
      fs.unlinkSync = originalUnlink;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test(`runDoctor (${mode.label}): probe write failures are reported on both rows and clean up owned files`, () => {
    const tmp = mktmp();
    const originalWrite = fs.writeFileSync;
    try {
      fs.writeFileSync = (file: unknown, ...args: unknown[]) => {
        if (typeof file === 'number') throw new Error('simulated probe write denial');
        return originalWrite(file, ...args);
      };
      const result = runWritableDoctor(tmp, opts);
      assert.strictEqual(result.exitCode, 1);
      for (const leaf of ['edge', 'infra']) {
        const check = result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`);
        assert.strictEqual(check?.status, 'fail');
        assert.ok(check.detail.includes('simulated probe write denial'));
        assert.deepStrictEqual(fs.readdirSync(path.join(tmp, base, leaf)), []);
      }
    } finally {
      fs.writeFileSync = originalWrite;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
}

// ---- infra-only probe errors fail closed in every mode --------------------

function infraOnlyCheck(result: any, leaf: string) {
  return result.report.checks.find((c: any) => c.name === `dist_${leaf}_writable`);
}

for (const mode of OUTPUT_MODES) {
  const base = mode.outDir || 'dist';
  const opts = mode.outDir ? { outDir: mode.outDir, reportPath: null } : { reportPath: null };

  for (const kind of ['file', 'symlink']) {
    test(`runDoctor (${mode.label}): infra-only probe collision with existing ${kind} fails closed`, () => {
      const tmp = mktmp();
      const originalUuid = crypto.randomUUID;
      try {
        const target = path.join(tmp, 'user-file.txt');
        fs.writeFileSync(target, 'keep user data');
        const infraDir = path.join(tmp, base, 'infra');
        fs.mkdirSync(infraDir, { recursive: true });
        const probe = path.join(infraDir, '.doctor-write-probe-collision');
        if (kind === 'symlink') fs.symlinkSync(target, probe);
        else fs.writeFileSync(probe, 'keep user data');
        crypto.randomUUID = () => 'collision';
        const result = runWritableDoctor(tmp, opts);
        assert.strictEqual(result.exitCode, 1);
        assert.strictEqual(infraOnlyCheck(result, 'edge')?.status, 'pass');
        const infra = infraOnlyCheck(result, 'infra');
        assert.strictEqual(infra?.status, 'fail');
        assert.ok(infra.detail.includes('EEXIST'));
        assert.strictEqual(fs.readFileSync(probe, 'utf8'), 'keep user data');
        assert.strictEqual(fs.lstatSync(probe).isSymbolicLink(), kind === 'symlink');
        assert.strictEqual(fs.readFileSync(target, 'utf8'), 'keep user data');
        assert.deepStrictEqual(fs.readdirSync(infraDir), ['.doctor-write-probe-collision']);
        assert.deepStrictEqual(fs.readdirSync(path.join(tmp, base, 'edge')), []);
      } finally {
        crypto.randomUUID = originalUuid;
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });
  }

  test(`runDoctor (${mode.label}): infra-only probe cleanup failure fails closed`, () => {
    const tmp = mktmp();
    const originalUnlink = fs.unlinkSync;
    try {
      fs.unlinkSync = (file: string) => {
        if (path.basename(file).startsWith('.doctor-write-probe-') && path.basename(path.dirname(file)) === 'infra') {
          throw new Error('simulated infra cleanup denial');
        }
        return originalUnlink(file);
      };
      const result = runWritableDoctor(tmp, opts);
      assert.strictEqual(result.exitCode, 1);
      assert.strictEqual(infraOnlyCheck(result, 'edge')?.status, 'pass');
      assert.strictEqual(infraOnlyCheck(result, 'infra')?.status, 'fail');
    } finally {
      fs.unlinkSync = originalUnlink;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test(`runDoctor (${mode.label}): infra-only probe write failure fails closed`, () => {
    const tmp = mktmp();
    const originalWrite = fs.writeFileSync;
    let fdWrites = 0;
    try {
      fs.writeFileSync = (file: unknown, ...args: unknown[]) => {
        // edge is probed first, infra second.
        if (typeof file === 'number' && ++fdWrites === 2) throw new Error('simulated infra write denial');
        return originalWrite(file, ...args);
      };
      const result = runWritableDoctor(tmp, opts);
      assert.strictEqual(result.exitCode, 1);
      assert.strictEqual(infraOnlyCheck(result, 'edge')?.status, 'pass');
      assert.strictEqual(infraOnlyCheck(result, 'infra')?.status, 'fail');
      assert.deepStrictEqual(fs.readdirSync(path.join(tmp, base, 'infra')), []);
    } finally {
      fs.writeFileSync = originalWrite;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
}

const canTestReadOnlyDir = typeof process.getuid !== 'function' || process.getuid() !== 0;
if (canTestReadOnlyDir) {
  for (const mode of OUTPUT_MODES) {
    const base = mode.outDir || 'dist';
    const opts = mode.outDir ? { outDir: mode.outDir, reportPath: null } : { reportPath: null };
    test(`runDoctor (${mode.label}): read-only infra directory is ${expectedOutputStatus('infra', mode.outDir)}`, () => {
      const tmp = mktmp();
      const infraDir = path.join(tmp, base, 'infra');
      try {
        fs.mkdirSync(infraDir, { recursive: true });
        fs.chmodSync(infraDir, 0o555);
        const result = runWritableDoctor(tmp, opts);
        const expected = expectedOutputStatus('infra', mode.outDir);
        assert.strictEqual(result.exitCode, expected === 'fail' ? 1 : 0);
        assert.strictEqual(infraOnlyCheck(result, 'infra')?.status, expected);
        assert.strictEqual(infraOnlyCheck(result, 'edge')?.status, 'pass');
      } finally {
        fs.chmodSync(infraDir, 0o755);
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    });
  }
}

// ---- checkDependencies ---------------------------------------------------

test('checkDependencies: pass when npm ls has no problems', () => {
  const fakeSpawn = (): { stdout: string } => ({ stdout: JSON.stringify({ problems: [] }) });
  assert.strictEqual(checkDependencies('/tmp', fakeSpawn).status, 'pass');
});

test('checkDependencies: fail when npm ls reports problems', () => {
  const fakeSpawn = (): { stdout: string } => ({
    stdout: JSON.stringify({ problems: ['missing: ajv@^8.0.0, required by cdn-security-framework@1.0.0'] }),
  });
  assert.strictEqual(checkDependencies('/tmp', fakeSpawn).status, 'fail');
});

test('checkDependencies: warn when npm is absent / empty stdout', () => {
  const fakeSpawn = (): { stdout: string } => ({ stdout: '' });
  assert.strictEqual(checkDependencies('/tmp', fakeSpawn).status, 'warn');
});

test('checkDependencies: warn when npm output is not valid JSON', () => {
  const fakeSpawn = (): { stdout: string } => ({ stdout: 'not json' });
  assert.strictEqual(checkDependencies('/tmp', fakeSpawn).status, 'warn');
});

// ---- resolvePolicyPath ---------------------------------------------------

test('resolvePolicyPath: honours explicit relative path', () => {
  const tmp = mktmp();
  const resolved = resolvePolicyPath(tmp, 'policy/x.yml');
  assert.strictEqual(resolved, path.join(tmp, 'policy/x.yml'));
});

test('resolvePolicyPath: honours explicit absolute path', () => {
  const tmp = mktmp();
  const abs = path.join(tmp, 'some', 'abs.yml');
  assert.strictEqual(resolvePolicyPath('/cwd', abs), abs);
});

test('resolvePolicyPath: prefers security.yml over base.yml', () => {
  const tmp = mktmp();
  fs.mkdirSync(path.join(tmp, 'policy'));
  fs.writeFileSync(path.join(tmp, 'policy', 'security.yml'), 'version: 2');
  fs.writeFileSync(path.join(tmp, 'policy', 'base.yml'), 'version: 2');
  try {
    assert.strictEqual(resolvePolicyPath(tmp), path.join(tmp, 'policy', 'security.yml'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('resolvePolicyPath: falls back to base.yml when only base exists', () => {
  const tmp = mktmp();
  fs.mkdirSync(path.join(tmp, 'policy'));
  fs.writeFileSync(path.join(tmp, 'policy', 'base.yml'), 'version: 2');
  try {
    assert.strictEqual(resolvePolicyPath(tmp), path.join(tmp, 'policy', 'base.yml'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('resolvePolicyPath: defaults to base.yml path when no policy file exists', () => {
  const tmp = mktmp();
  try {
    assert.strictEqual(resolvePolicyPath(tmp), path.join(tmp, 'policy', 'base.yml'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---- runDoctor end-to-end ------------------------------------------------

test('runDoctor: clean pass with valid policy + env vars set, writes report', () => {
  const tmp = mktmp();
  const policyDir = path.join(tmp, 'policy');
  fs.mkdirSync(policyDir);
  const policyPath = path.join(policyDir, 'security.yml');
  fs.writeFileSync(policyPath, `
version: 2
request:
  allow_methods: [GET]
response_headers:
  hsts: "max-age=1"
routes:
  - name: admin
    match: { path_prefixes: ["/admin"] }
    auth_gate: { type: static_token, header: "X-Admin-Token", token_env: "ADMIN_TOKEN_FOR_TEST" }
`);
  const result: any = runDoctor({
    cwd: tmp,
    pkgRoot: repoRoot,
    envProvider: (n: string) => (n === 'ADMIN_TOKEN_FOR_TEST' ? 'ci-test' : undefined),
    spawnSync: (): { stdout: string } => ({ stdout: JSON.stringify({ problems: [] }) }),
    log: false,
    reportPath: 'doctor-report.json',
  });
  try {
    assert.strictEqual(result.exitCode, 0);
    const envCheck = result.report.checks.find((c: any) => c.name === 'env_vars_referenced_by_policy');
    assert.strictEqual(envCheck.status, 'pass');
    const written = JSON.parse(fs.readFileSync(path.join(tmp, 'doctor-report.json'), 'utf8'));
    assert.strictEqual(written.exitCode, 0);
    assert.strictEqual(written.strict, false);
    assert.ok(Array.isArray(written.checks));
    const names = written.checks.map((c: any) => c.name);
    assert.strictEqual(names.indexOf('dist_infra_writable'), names.indexOf('dist_edge_writable') + 1);
    for (const leaf of ['edge', 'infra']) {
      assert.strictEqual(written.checks.find((c: any) => c.name === `dist_${leaf}_writable`)?.status, 'pass');
      assert.deepStrictEqual(fs.readdirSync(path.join(tmp, 'dist', leaf)), []);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runDoctor: fails when referenced env var is missing', () => {
  const tmp = mktmp();
  fs.mkdirSync(path.join(tmp, 'policy'));
  fs.writeFileSync(path.join(tmp, 'policy', 'security.yml'), `
version: 2
request:
  allow_methods: [GET]
response_headers: {}
routes:
  - name: api
    match: { path_prefixes: ["/api"] }
    auth_gate: { type: jwt, algorithm: HS256, secret_env: MISSING_JWT_SECRET_XYZ }
`);
  const result: any = runDoctor({
    cwd: tmp,
    pkgRoot: repoRoot,
    envProvider: (): undefined => undefined,
    spawnSync: (): { stdout: string } => ({ stdout: JSON.stringify({ problems: [] }) }),
    log: false,
    reportPath: null,
  });
  try {
    assert.strictEqual(result.exitCode, 1);
    const envCheck = result.report.checks.find((c: any) => c.name === 'env_vars_referenced_by_policy');
    assert.strictEqual(envCheck.status, 'fail');
    assert.deepStrictEqual(envCheck.missing, ['MISSING_JWT_SECRET_XYZ']);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runDoctor: fails when policy is missing', () => {
  const tmp = mktmp();
  const result: any = runDoctor({
    cwd: tmp,
    pkgRoot: repoRoot,
    envProvider: (): undefined => undefined,
    spawnSync: (): { stdout: string } => ({ stdout: JSON.stringify({ problems: [] }) }),
    log: false,
    reportPath: null,
  });
  try {
    assert.strictEqual(result.exitCode, 1);
    const existsCheck = result.report.checks.find((c: any) => c.name === 'policy_exists');
    assert.strictEqual(existsCheck.status, 'fail');
    const parseCheck = result.report.checks.find((c: any) => c.name === 'policy_parses');
    assert.strictEqual(parseCheck.status, 'skip');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runDoctor: reportPath: null skips file write', () => {
  const tmp = mktmp();
  fs.mkdirSync(path.join(tmp, 'policy'));
  fs.writeFileSync(path.join(tmp, 'policy', 'security.yml'), 'version: 2\nrequest:\n  allow_methods: [GET]\nresponse_headers: {}\n');
  const result: any = runDoctor({
    cwd: tmp,
    pkgRoot: repoRoot,
    envProvider: (): undefined => undefined,
    spawnSync: (): { stdout: string } => ({ stdout: JSON.stringify({ problems: [] }) }),
    log: false,
    reportPath: null,
  });
  try {
    // Writability diagnostics legitimately create dist/edge and dist/infra; only
    // assert that no JSON report file appears when reportPath is null.
    const files = fs.readdirSync(tmp);
    assert.ok(!files.includes('doctor-report.json'), 'report file should not be written');
    assert.strictEqual(result.exitCode, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runDoctor: strict mode fails on warning checks', () => {
  const tmp = mktmp();
  fs.mkdirSync(path.join(tmp, 'policy'));
  fs.writeFileSync(path.join(tmp, 'policy', 'security.yml'), 'version: 2\nrequest:\n  allow_methods: [GET]\nresponse_headers: {}\n');
  const result: any = runDoctor({
    cwd: tmp,
    pkgRoot: repoRoot,
    envProvider: (): undefined => undefined,
    spawnSync: (): { stdout: string } => ({ stdout: '' }),
    log: false,
    reportPath: null,
    strict: true,
  });
  try {
    assert.strictEqual(result.exitCode, 1);
    assert.strictEqual(result.report.strict, true);
    const dependencyCheck = result.report.checks.find((c: any) => c.name === 'npm_dependencies');
    assert.strictEqual(dependencyCheck.status, 'warn');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

if (process.exitCode) {
  process.exit(process.exitCode);
}
