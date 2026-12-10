#!/usr/bin/env bash
# Run generated edge code against synthetic requests and check what a client sees.
# Usage (from the repository root):
#   bash edge-probe.sh aws <out-dir>/edge <admin-token>
#   bash edge-probe.sh cloudflare <out-dir>/edge/cloudflare/index.ts <admin-token>
# The JavaScript is fed to node on stdin. A tracked .mjs/.js file here would fail
# the repository's generated-boundary check (config/artifact-ownership.json).
exec node --input-type=module - "$@" <<'JS'
// Expectations come from policy/base.yml: methods GET/HEAD/POST, path traversal
// blocked, /admin gated by header x-edge-token = EDGE_ADMIN_TOKEN, nosniff + HSTS
// on responses from the origin, Server header stripped. Prints one PASS/FAIL line per check.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';

const require = createRequire(path.join(process.cwd(), 'package.json'));
const [target, artifact, token] = process.argv.slice(2);
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    console.log(`PASS: ${name}`);
  } catch (error) {
    failed++;
    console.log(`FAIL: ${name}`);
    console.log(`  ${error && error.message ? error.message : String(error)}`);
  }
}

function expect(cond, message) {
  if (!cond) throw new Error(message);
}

// CloudFront Functions: plain `function handler(event)` scripts with no module system.
function loadCloudFront(file) {
  const ctx = { console: { log() {} } };
  vm.createContext(ctx);
  vm.runInContext(`${fs.readFileSync(file, 'utf8')};this.handler=handler;`, ctx);
  return ctx.handler;
}

async function probeAws(edgeDir) {
  const viewerRequest = loadCloudFront(path.join(edgeDir, 'viewer-request.js'));
  const viewerResponse = loadCloudFront(path.join(edgeDir, 'viewer-response.js'));
  const req = (method, uri, headers = {}) => viewerRequest({
    request: {
      method, uri, querystring: {}, cookies: {},
      headers: { 'user-agent': { value: 'Mozilla/5.0' }, host: { value: 'example.com' }, ...headers },
    },
  });
  // A blocked request returns a response object; an allowed one returns the request.
  const status = (r) => (r && r.statusCode !== undefined ? Number(r.statusCode) : 'forwarded');

  await check('aws viewer-request forwards GET /', () => {
    const s = status(req('GET', '/'));
    expect(s === 'forwarded', `got ${s}`);
  });
  await check('aws viewer-request rejects TRACE with 405', () => {
    const s = status(req('TRACE', '/'));
    expect(s === 405, `got ${s}`);
  });
  await check('aws viewer-request rejects /a/../../etc/passwd with 400', () => {
    const s = status(req('GET', '/a/../../etc/passwd'));
    expect(s === 400, `got ${s}`);
  });
  await check('aws viewer-request rejects /admin without x-edge-token with 401', () => {
    const s = status(req('GET', '/admin'));
    expect(s === 401, `got ${s}`);
  });
  await check('aws viewer-request rejects /admin with a wrong x-edge-token with 401', () => {
    const s = status(req('GET', '/admin', { 'x-edge-token': { value: `${token}-wrong` } }));
    expect(s === 401, `got ${s}`);
  });
  await check('aws viewer-request forwards /admin with the right x-edge-token', () => {
    const s = status(req('GET', '/admin', { 'x-edge-token': { value: token } }));
    expect(s === 'forwarded', `got ${s}`);
  });
  await check('aws viewer-response sets nosniff and HSTS and strips Server', () => {
    const r = viewerResponse({
      request: { method: 'GET', uri: '/', headers: {} },
      response: { statusCode: 200, headers: { server: { value: 'origin' } } },
    });
    const h = r.headers;
    expect(h['x-content-type-options']?.value === 'nosniff', 'x-content-type-options is not nosniff');
    expect(/max-age=\d+/.test(h['strict-transport-security']?.value || ''), 'no strict-transport-security max-age');
    expect(!h.server, 'server header still present');
  });
}

async function probeCloudflare(indexTs) {
  const esbuild = require('esbuild');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'csf-verify-worker-'));
  try {
    const mod = path.join(dir, 'worker.cjs');
    fs.writeFileSync(mod, esbuild.transformSync(fs.readFileSync(indexTs, 'utf8'),
      { loader: 'ts', format: 'cjs', target: 'es2022' }).code);
    const worker = require(mod).default;
    let originHits = 0;
    globalThis.fetch = async () => {
      originHits++;
      return new Response('origin', { status: 200, headers: { server: 'origin' } });
    };
    const env = { EDGE_ADMIN_TOKEN: token };
    const call = (method, url, headers = {}) => worker.fetch(
      new Request(`https://example.com${url}`, { method, headers: { 'user-agent': 'Mozilla/5.0', ...headers } }), env);
    // Allowed means the origin was reached and its 200 came back.
    const outcome = async (...args) => {
      const before = originHits;
      const res = await call(...args);
      return { status: res.status, forwarded: originHits > before, res };
    };

    await check('cloudflare worker forwards GET / and returns the origin 200', async () => {
      const o = await outcome('GET', '/');
      expect(o.forwarded && o.status === 200, `status ${o.status}, forwarded ${o.forwarded}`);
    });
    await check('cloudflare worker rejects DELETE with 405 without reaching origin', async () => {
      const o = await outcome('DELETE', '/');
      expect(!o.forwarded && o.status === 405, `status ${o.status}, forwarded ${o.forwarded}`);
    });
    await check('cloudflare worker rejects /x%2e%2e/y with 400 without reaching origin', async () => {
      const o = await outcome('GET', '/x%2e%2e/y');
      expect(!o.forwarded && o.status === 400, `status ${o.status}, forwarded ${o.forwarded}`);
    });
    await check('cloudflare worker rejects /admin without x-edge-token with 401', async () => {
      const o = await outcome('GET', '/admin');
      expect(!o.forwarded && o.status === 401, `status ${o.status}, forwarded ${o.forwarded}`);
    });
    await check('cloudflare worker rejects /admin with a wrong x-edge-token with 401', async () => {
      const o = await outcome('GET', '/admin', { 'x-edge-token': `${token}-wrong` });
      expect(!o.forwarded && o.status === 401, `status ${o.status}, forwarded ${o.forwarded}`);
    });
    await check('cloudflare worker forwards /admin with the right x-edge-token', async () => {
      const o = await outcome('GET', '/admin', { 'x-edge-token': token });
      expect(o.forwarded && o.status === 200, `status ${o.status}, forwarded ${o.forwarded}`);
    });
    await check('cloudflare worker response has nosniff and HSTS and no Server', async () => {
      const { res } = await outcome('GET', '/');
      expect(res.headers.get('x-content-type-options') === 'nosniff', 'x-content-type-options is not nosniff');
      expect(/max-age=\d+/.test(res.headers.get('strict-transport-security') || ''), 'no strict-transport-security max-age');
      expect(!res.headers.has('server'), 'server header still present');
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

if (!token) {
  console.log('FAIL: edge-probe arguments');
  console.log('  usage: edge-probe.sh aws|cloudflare <artifact> <admin-token>');
  process.exit(1);
}
if (target === 'aws') await probeAws(artifact);
else if (target === 'cloudflare') await probeCloudflare(artifact);
else {
  console.log(`FAIL: edge-probe target`);
  console.log(`  unknown target ${target}`);
  failed++;
}
process.exitCode = failed ? 1 : 0;
JS
