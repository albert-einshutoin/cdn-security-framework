// Pins the Construct / Status / Model result cells of docs/auth-cache-supported-subset{,.ja}.md to the internal
// auth/cache model. Rows come from running the shipped model. Providers, phases and effects come from the model's
// own MODEL_VOCABULARY and auth gate types from policy/schema.json, so a new value there needs a new table row.
// The Notes column is not checked.
import fs from 'node:fs';
import path from 'node:path';
import { expect, test } from 'vitest';
import {
  MODEL_VOCABULARY, compareAuthCacheModels, projectAuthCache, verifyAuthCache, type ExecutionModel,
} from '../../src/contract/verification/auth-cache';
import type { SecurityContractInputV1 } from '../../src/contract/security-ir';
import type { CDNSecurityFrameworkPolicy } from '../../src/types/policy';
import { contract as baseContract, policy as basePolicy } from '../fixtures/auth-cache/input';

type Provider = ExecutionModel['provider'];
type Phase = NonNullable<ExecutionModel['associations']>[number]['phase'];
type Status = 'Supported' | 'Partial' | 'UNKNOWN' | 'Error' | 'Out of model';
interface MatrixRow { id: string; status: Status; result: string }
interface Scenario { contract: SecurityContractInputV1; policy: CDNSecurityFrameworkPolicy; model: ExecutionModel }

const DOCS = ['docs/auth-cache-supported-subset.md', 'docs/auth-cache-supported-subset.ja.md'] as const;
const BEGIN = '<!-- auth-cache-subset:begin -->';
const END = '<!-- auth-cache-subset:end -->';
const HOST = 'admin.example.test';
const OTHER_HOST = 'other.example.test';
const BEFORE_CACHE: Record<Provider, Phase> = { aws: 'viewer-request', cloudflare: 'worker-before-cache' };
const AFTER_CACHE: Record<Provider, Phase> = { aws: 'origin-request', cloudflare: 'worker-after-cache' };
// Accepted phases plus one phase from the other provider, which the model must reject.
const CROSS_PROVIDER_PHASE: Record<Provider, Phase> = { aws: 'worker-before-cache', cloudflare: 'viewer-request' };
const PHASES = (provider: Provider): Phase[] => [...MODEL_VOCABULARY.phases[provider], CROSS_PROVIDER_PHASE[provider]];
const SCHEMA_AUTH_GATE_TYPES: string[] = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../policy/schema.json'), 'utf8'))
  .properties.routes.items.properties.auth_gate.properties.type.enum;
const AUTH_GATE_FIXTURES: Record<string, NonNullable<NonNullable<CDNSecurityFrameworkPolicy['routes']>[number]['auth_gate']>> = {
  static_token: { type: 'static_token', header: 'x-edge-token', token_env: 'MVP_TOKEN' },
  basic_auth: { type: 'basic_auth', credentials_env: 'MVP_BASIC' },
  jwt: { type: 'jwt', algorithm: 'HS256', secret_env: 'MVP_JWT' },
  signed_url: { type: 'signed_url', secret_env: 'MVP_SIGNING' },
};

function baseModel(provider: Provider, phase: Phase = BEFORE_CACHE[provider]): ExecutionModel {
  return {
    version: 2, provider, hosts: [HOST], cacheNamespace: 'namespace.example.test', location: 'edge-1', nowMs: 2000,
    flow: 'standard', originResponds: true, effects: [], associations: [{ rule: 0, phase }],
    cache: {
      enabled: true, cacheable: true, ttlMs: 5000, key: { host: 'namespace', credential: 'shared' },
      fills: [{ request: { method: 'GET', host: HOST, path: '/api/admin/users', credential: 'valid' }, storedAtMs: 1000, location: 'edge-1' }],
    },
  };
}
function scenario(provider: Provider, change: (s: Scenario) => void = () => undefined, phase?: Phase): Scenario {
  const s = { contract: structuredClone(baseContract), policy: structuredClone(basePolicy), model: baseModel(provider, phase) };
  change(s);
  return s;
}
function errorCode(error: unknown): string {
  return error instanceof Error && /^[A-Z0-9_]+$/.test(error.message) ? error.message : 'INVALID_INPUT';
}
function classify(cells: { verdict: string; reason: string }[]): Pick<MatrixRow, 'status' | 'result'> {
  const unknown = cells.filter(c => c.verdict === 'UNKNOWN').length;
  const status: Status = unknown === 0 ? 'Supported' : unknown === cells.length ? 'UNKNOWN' : 'Partial';
  return { status, result: [...new Set(cells.map(c => `${c.verdict} ${c.reason}`))].sort().join('; ') };
}
function probe(id: string, s: Scenario): MatrixRow {
  try {
    return { id, ...classify(verifyAuthCache(projectAuthCache(s.contract, s.policy, s.model)).semantic.cells) };
  } catch (error) {
    return { id, status: 'Error', result: `Error ${errorCode(error)}` };
  }
}
function compareProbe(id: string, aws: Scenario, cloudflare: Scenario): MatrixRow {
  const { semantic } = compareAuthCacheModels(
    projectAuthCache(aws.contract, aws.policy, aws.model),
    projectAuthCache(cloudflare.contract, cloudflare.policy, cloudflare.model),
  );
  const status: Status = semantic.verdict === 'UNKNOWN' ? 'Partial' : 'Supported';
  return { id, status, result: `${semantic.verdict} gateCoverageEqual=${String(semantic.gateCoverageEqual)}` };
}

function providerRows(): MatrixRow[] {
  const legacy = scenario('aws', s => { (s.model as { version: number }).version = 1; });
  const other = scenario('aws', s => { (s.model as { provider: string }).provider = 'other'; });
  return [
    ...MODEL_VOCABULARY.providers.map(provider => probe(`provider:${provider}`, scenario(provider))),
    probe('provider:other', other),
    probe('model:version-1', legacy),
  ];
}
function authGateRows(): MatrixRow[] {
  return SCHEMA_AUTH_GATE_TYPES.flatMap(kind => MODEL_VOCABULARY.providers.map(provider =>
    probe(`auth-gate:${kind}:${provider}`, scenario(provider, s => { s.policy.routes![0].auth_gate = structuredClone(AUTH_GATE_FIXTURES[kind]); }))));
}
function phaseRows(): MatrixRow[] {
  return MODEL_VOCABULARY.providers.flatMap(provider =>
    PHASES(provider).map(phase => probe(`phase:${provider}:${phase}`, scenario(provider, undefined, phase))));
}
function cacheRows(): MatrixRow[] {
  const afterCache = (change: (s: Scenario) => void) => scenario('aws', change, AFTER_CACHE.aws);
  return [
    probe('cache:resident-shared-hit', afterCache(() => undefined)),
    probe('cache:disabled', afterCache(s => { s.model.cache = { enabled: false }; })),
    probe('cache:not-cacheable', afterCache(s => { s.model.cache!.cacheable = false; })),
    probe('cache:ttl-expired', afterCache(s => { s.model.cache!.ttlMs = 1000; })),
    probe('cache:key-credential-partitioned', afterCache(s => { s.model.cache!.key!.credential = 'partitioned'; })),
    probe('cache:key-missing', afterCache(s => { delete s.model.cache!.key; })),
    probe('cache:state-absent', afterCache(s => { delete s.model.cache; })),
    probe('cache:fill-in-future', afterCache(s => { s.model.cache!.fills![0].storedAtMs = 3000; })),
  ];
}
function completenessRows(): MatrixRow[] {
  return [
    probe('model:flow-omitted', scenario('aws', s => { delete s.model.flow; })),
    probe('model:associations-omitted', scenario('aws', s => { delete s.model.associations; })),
    probe('model:effects-omitted', scenario('aws', s => { delete s.model.effects; })),
    probe('model:origin-response-omitted', scenario('aws', s => { delete s.model.originResponds; s.model.cache = { enabled: false }; }, 'unassociated')),
    ...MODEL_VOCABULARY.effects.map(kind => probe(`effect:${kind}`, scenario('aws', s => { s.model.effects = [{ kind }]; }))),
  ];
}
function inputDomainRows(): MatrixRow[] {
  return [
    probe('policy:case-insensitive-path', scenario('aws', s => { s.policy.request!.normalize!.path!.case_insensitive = true; })),
    probe('policy:block-header-present', scenario('aws', s => { s.policy.request!.block = { ...s.policy.request!.block, header_present: ['x-debug'] }; })),
    probe('policy:host-outside-allowlist', scenario('aws', s => { s.model.hosts = [HOST, OTHER_HOST]; })),
    probe('request:host-outside-test-tld', scenario('aws', s => { s.model.hosts = ['admin.example.com']; s.model.cache = { enabled: false }; })),
    probe('request:path-template', scenario('aws', s => { s.contract.operations[0].path = '/api/admin/{id}'; })),
    probe('contract:coverage-incomplete', scenario('aws', s => { s.contract.capabilities.authentication = 'partial'; })),
    probe('contract:exposure-unknown', scenario('aws', s => {
      s.contract.operations[0].exposure = 'unknown'; s.contract.operations[0].auth = { mode: 'unknown', alternatives: [] };
    })),
  ];
}
function comparisonRows(): MatrixRow[] {
  const aws = (phase: Phase) => scenario('aws', undefined, phase);
  const cf = (phase: Phase) => scenario('cloudflare', undefined, phase);
  return [
    compareProbe('compare:both-before-cache', aws('viewer-request'), cf('worker-before-cache')),
    compareProbe('compare:aws-after-cache-only', aws('origin-request'), cf('worker-before-cache')),
    compareProbe('compare:both-after-cache', aws('origin-request'), cf('worker-after-cache')),
    compareProbe('compare:one-side-unknown', aws('viewer-request'), cf('unknown')),
  ];
}
function outOfModelRows(): MatrixRow[] {
  const { semantic } = compareAuthCacheModels(projectAuthCache(baseContract, basePolicy, baseModel('aws')),
    projectAuthCache(baseContract, basePolicy, baseModel('cloudflare')));
  const fixed = (id: string, value: string): MatrixRow => ({ id, status: 'Out of model', result: `always ${value}` });
  const limitation = (id: string, needle: string): MatrixRow[] =>
    semantic.limitations.some(text => text.includes(needle)) ? [{ id, status: 'Out of model', result: 'stated limitation' }] : [];
  return [
    fixed('out:runtime', semantic.runtime),
    fixed('out:deployment', semantic.deployment),
    fixed('out:waf-execution', semantic.wafExecution),
    ...limitation('out:cryptography', 'cryptographic'),
    ...limitation('out:authorization', 'authorization'),
    ...limitation('out:performance', 'performance'),
    ...limitation('out:aws-cache-lifecycle', 'actual AWS cache lifecycle'),
    ...limitation('out:native-equivalence', 'no native/runtime/deployment equivalence'),
  ];
}
function modelRows(): MatrixRow[] {
  return [...providerRows(), ...authGateRows(), ...phaseRows(), ...cacheRows(), ...completenessRows(),
    ...inputDomainRows(), ...comparisonRows(), ...outOfModelRows()];
}

const ROW = /^\| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \| .+ \|$/;
function docRows(relativePath: string): MatrixRow[] {
  const text = fs.readFileSync(path.resolve(__dirname, '../..', relativePath), 'utf8');
  const start = text.indexOf(BEGIN), end = text.indexOf(END);
  expect(start, `${relativePath} matrix markers`).toBeGreaterThanOrEqual(0);
  expect(end, `${relativePath} matrix markers`).toBeGreaterThan(start);
  return text.slice(start, end).split('\n').filter(line => line.startsWith('| `')).map(line => {
    const match = ROW.exec(line);
    expect(match, `${relativePath} malformed matrix row: ${line}`).not.toBeNull();
    return { id: match![1], status: match![2] as Status, result: match![3] };
  });
}
const byId = (rows: MatrixRow[]) => Object.fromEntries(rows.map(r => [r.id, { status: r.status, result: r.result }]));

test('every auth_gate type in policy/schema.json has a probe fixture', () => {
  expect(Object.keys(AUTH_GATE_FIXTURES).sort()).toEqual([...SCHEMA_AUTH_GATE_TYPES].sort());
});

test('model probes have unique row ids', () => {
  const ids = modelRows().map(r => r.id);
  expect(new Set(ids).size).toBe(ids.length);
});

test.each(DOCS)('%s matrix rows match the shipped model exactly', relativePath => {
  const rows = docRows(relativePath);
  expect(new Set(rows.map(r => r.id)).size, `${relativePath} duplicate row ids`).toBe(rows.length);
  expect(byId(rows)).toEqual(byId(modelRows()));
});

test('English and Japanese matrices list the same rows in the same order', () => {
  expect(docRows(DOCS[1])).toEqual(docRows(DOCS[0]));
});
