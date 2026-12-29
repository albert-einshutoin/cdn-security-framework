import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { load } from 'js-yaml';
import { loadApproval, selectApproval, verifyBinding, verifyReleaseDiff, verifyPublishTarget, verifyH01Evidence, describeH01EvaluatorClass } from './release-binding';
import { verifyTarball } from './single-pack';
import { evaluateGateExpression, findReleaseDispatchers, gateTruthTable, normalizeExpression, RELEASE_BOT } from './release-workflow-guards';

type Input = Parameters<typeof verifyBinding>[0];
const final = {
  source: 'a'.repeat(40), tree: 'b'.repeat(40), run: '123', attempt: '1',
  sha256: 'c'.repeat(64), lockSha256: 'd'.repeat(64),
};
const rcPackage = { name: 'cdn-security-framework', version: '2.0.0-rc.0', dependencies: { ajv: '8.0.0' }, scripts: { test: 'node test.js' }, exports: { '.': './index.js' } };
const finalPackage = { ...rcPackage, version: '2.0.0' };
const rcLock = { name: rcPackage.name, version: rcPackage.version, packages: { '': { name: rcPackage.name, version: rcPackage.version }, 'node_modules/ajv': { version: '8.0.0' } } };
const finalLock = { ...rcLock, version: finalPackage.version, packages: { ...rcLock.packages, '': { ...rcLock.packages[''], version: finalPackage.version } } };
const releasePaths = ['package.json', 'package-lock.json', 'CHANGELOG.md', 'CHANGELOG.ja.md'];
function input(): Input {
  return {
    approval: {
      version: 1, decision: 'GO', rc: { ...final, source: 'e'.repeat(40), run: '100', sha256: 'f'.repeat(64) },
      final: { ...final }, tag: 'v2.0.0', packageVersion: '2.0.0', distTag: 'latest', registry: 'https://registry.npmjs.org/',
      h01Evidence: 'https://github.com/albert-einshutoin/cdn-security-framework/issues/890#issuecomment-123',
      changedPaths: [...releasePaths],
    },
    approvalAuthor: 'albert-einshutoin', repository: 'albert-einshutoin/cdn-security-framework',
    environment: { can_admins_bypass: false, protection_rules: [{ type: 'required_reviewers', prevent_self_review: true, reviewers: [{}] }] },
    rcRun: { path: '.github/workflows/policy-lint.yml', event: 'push', head_branch: 'main', head_sha: 'e'.repeat(40),
      run_attempt: 1, status: 'completed', conclusion: 'success' },
    run: { path: '.github/workflows/policy-lint.yml', event: 'push', head_branch: 'main', head_sha: final.source,
      run_attempt: 1, status: 'completed', conclusion: 'success' },
    jobs: [
      'full-validation', 'package-producer', 'package-acceptance', 'full-release-matrix',
      ...['20.17.0', '22', '24', '18.20.8', '20.16.0'].map((row) => `package-consumer (${row})`),
    ].map((name) => ({ name, status: 'completed', conclusion: 'success' })),
    checkout: final.source, checkoutTree: final.tree, rcTree: final.tree,
    tagCommit: final.source, tag: 'v2.0.0', packageVersion: '2.0.0',
    changedPaths: [...releasePaths], rcArtifact: { ...final, source: 'e'.repeat(40), run: '100', sha256: 'f'.repeat(64) },
    artifact: { ...final },
  };
}

verifyBinding(input());
const rejects: Array<[string, (value: Input) => void]> = [
  ['untrusted approval', (v) => { v.approvalAuthor = 'random-user'; }],
  ['NO-GO decision', (v) => { v.approval.decision = 'NO_GO'; }],
  ['missing H01 evidence', (v) => { v.approval.h01Evidence = ''; }],
  ['reviewed RC source mismatch', (v) => { v.rcRun.head_sha = '0'.repeat(40); }],
  ['wrong final workflow', (v) => { v.run.path = '.github/workflows/other.yml'; }],
  ['unprotected environment', (v) => { v.environment.protection_rules = []; }],
  ['self-review permitted', (v) => { v.environment.protection_rules![0].prevent_self_review = false; }],
  ['admin bypass enabled', (v) => { v.environment.can_admins_bypass = true; }],
  ['admin bypass unreported', (v) => { delete v.environment.can_admins_bypass; }],
  ['tag mismatch', (v) => { v.tag = 'v2.0.1'; }],
  ['package version mismatch', (v) => { v.packageVersion = '2.0.1'; }],
  ['release checkout mismatch', (v) => { v.checkout = '0'.repeat(40); }],
  ['release tree mismatch', (v) => { v.checkoutTree = '0'.repeat(40); }],
  ['reviewed RC tree mismatch', (v) => { v.rcTree = '0'.repeat(40); }],
  ['tag commit mismatch', (v) => { v.tagCommit = '0'.repeat(40); }],
  ['unapproved final diff', (v) => { v.changedPaths.push('src/other.ts'); }],
  ['owner approved source change', (v) => { v.changedPaths.push('src/other.ts'); v.approval.changedPaths.push('src/other.ts'); }],
  ['owner approved workflow change', (v) => { v.changedPaths.push('.github/workflows/release-npm.yml'); v.approval.changedPaths.push('.github/workflows/release-npm.yml'); }],
  ['owner approved generated runtime change', (v) => { v.changedPaths.push('bin/cli.js'); v.approval.changedPaths.push('bin/cli.js'); }],
  ['another artifact run', (v) => { v.artifact.run = '124'; }],
  ['substituted reviewed RC digest', (v) => { v.rcArtifact.sha256 = '0'.repeat(64); }],
  ['another artifact attempt', (v) => { v.artifact.attempt = '2'; }],
  ['substituted artifact digest', (v) => { v.artifact.sha256 = '0'.repeat(64); }],
  ['2.1 candidate', (v) => { v.run.head_branch = 'dev/2.1-source-aware'; }],
  ['PR validation', (v) => { v.run.event = 'pull_request'; }],
  ['cancelled main run', (v) => { v.run.conclusion = 'cancelled'; }],
  ['missing job', (v) => { v.jobs.pop(); }],
  ['skipped job', (v) => { v.jobs[0].conclusion = 'skipped'; }],
  ['failed consumer', (v) => { v.jobs[4].conclusion = 'failure'; }],
  ['duplicate job', (v) => { v.jobs.push({ ...v.jobs[0] }); }],
  ['prerelease/latest confusion', (v) => { v.approval.tag = 'v2.0.0-rc.1'; v.tag = 'v2.0.0-rc.1'; v.approval.packageVersion = '2.0.0-rc.1'; v.packageVersion = '2.0.0-rc.1'; }],
];
for (const [name, change] of rejects) {
  const value = input();
  change(value);
  assert.throws(() => verifyBinding(value), { name: 'AssertionError' }, name);
}
const prerelease = input();
prerelease.approval.tag = 'v2.0.0-rc.1'; prerelease.tag = 'v2.0.0-rc.1';
prerelease.approval.packageVersion = '2.0.0-rc.1'; prerelease.packageVersion = '2.0.0-rc.1';
prerelease.approval.distTag = 'next';
verifyBinding(prerelease);
const buildMetadata = input();
buildMetadata.approval.tag = 'v2.0.0+build-1'; buildMetadata.tag = 'v2.0.0+build-1';
buildMetadata.approval.packageVersion = '2.0.0+build-1'; buildMetadata.packageVersion = '2.0.0+build-1';
verifyBinding(buildMetadata);

verifyReleaseDiff(releasePaths, rcPackage, finalPackage, rcLock, finalLock);
for (const [label, paths, pkg, lock] of [
  ['source', [...releasePaths, 'src/index.ts'], finalPackage, finalLock],
  ['workflow', [...releasePaths, '.github/workflows/release-npm.yml'], finalPackage, finalLock],
  ['generated runtime', [...releasePaths, 'bin/cli.js'], finalPackage, finalLock],
  ['dependencies', releasePaths, { ...finalPackage, dependencies: { ajv: '9.0.0' } }, finalLock],
  ['exports', releasePaths, { ...finalPackage, exports: { '.': './other.js' } }, finalLock],
  ['scripts', releasePaths, { ...finalPackage, scripts: { test: 'node other.js' } }, finalLock],
  ['lock dependency', releasePaths, finalPackage, { ...finalLock, packages: { ...finalLock.packages, 'node_modules/ajv': { version: '9.0.0' } } }],
] as const) {
  assert.throws(() => verifyReleaseDiff(paths, rcPackage, pkg, rcLock, lock), { name: 'AssertionError' }, label);
}
verifyPublishTarget(finalPackage, finalPackage, {}, 'https://registry.npmjs.org/');
const workflow = fs.readFileSync('.github/workflows/release-npm.yml', 'utf8');
const releaseWorkflow = load(workflow) as {
  permissions: Record<string, string>;
  jobs: { publish: { permissions?: Record<string, string> } };
};
// Job permissions replace workflow permissions; the verifier and artifact download need these reads.
const publishPermissions = releaseWorkflow.jobs.publish.permissions ?? releaseWorkflow.permissions;
for (const scope of ['contents', 'actions', 'issues']) {
  assert.equal(publishPermissions[scope], 'read', `release evidence requires ${scope}: read`);
}
assert.equal(publishPermissions['id-token'], 'write', 'npm provenance requires id-token: write');
// release-npm.yml must run only when release-request.yml dispatched it: the job is skipped otherwise
// (before npm-release approval), and its first step fails closed as a second layer.
const releaseTriggers = (releaseWorkflow as unknown as { on: Record<string, { inputs?: Record<string, { required?: boolean }> } | null> }).on;
assert.deepEqual(Object.keys(releaseTriggers), ['workflow_dispatch'], 'release workflow must be dispatch-only (no tag push trigger)');
assert.equal(releaseTriggers.workflow_dispatch?.inputs?.tag?.required, true, 'release dispatch requires a tag input');
const publishJob = (releaseWorkflow as unknown as { jobs: { publish: { if?: string; steps: Array<{ name?: string; if?: string; run?: string }> } } }).jobs.publish;
const releaseGate = publishJob.steps[0];
const JOB_GATE = "github.actor == 'github-actions[bot]' && github.triggering_actor == 'github-actions[bot]' && github.ref == 'refs/heads/main'";
const STEP_GATE = "github.actor != 'github-actions[bot]' || github.triggering_actor != 'github-actions[bot]' || github.ref != 'refs/heads/main'";
assert.equal(normalizeExpression(publishJob.if ?? ''), JOB_GATE, 'publish job must run only for a github-actions[bot] dispatch and re-run on main');
assert.equal(releaseGate?.name, 'Require release-request dispatch on main', 'release gate must be the first publish step');
assert.equal(normalizeExpression(releaseGate.if ?? ''), STEP_GATE, 'release gate step must fail any run the job gate would skip');
assert.match(releaseGate.run ?? '', /^\s*echo [^\n]*\n\s*exit 1\s*$/, 'release gate must fail closed');
const gateRows = gateTruthTable(publishJob.if ?? '', releaseGate.if ?? '', 'albert-einshutoin');
assert.equal(gateRows.length, 8, 'release gate truth table covers actor x triggering_actor x ref');
for (const row of gateRows) {
  const allowed = row['github.actor'] === RELEASE_BOT && row['github.triggering_actor'] === RELEASE_BOT && row['github.ref'] === 'refs/heads/main';
  assert.equal(row.jobRuns, allowed, `publish job gate wrong for ${JSON.stringify(row)}`);
  assert.equal(row.stepFails, !allowed, `release gate step wrong for ${JSON.stringify(row)}`);
}
const swapped = gateTruthTable(JOB_GATE.replace(' && github.ref', ' || github.ref'), STEP_GATE, 'albert-einshutoin');
assert.ok(swapped.some((row) => row.jobRuns && row['github.ref'] !== 'refs/heads/main'), 'truth table must expose an operator swap');
assert.throws(() => evaluateGateExpression("contains(github.actor, 'bot')", gateRows[0]), /unsupported/, 'gate evaluator must reject unsupported expressions');
// Trust assumption of the gate: no workflow other than release-request.yml can start a workflow run.
const workflowFiles = (function listYaml(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.posix.join(dir, entry.name);
    if (entry.isDirectory()) return listYaml(full);
    return /\.ya?ml$/.test(entry.name) ? [full] : [];
  });
})('.github').map((file) => ({ path: file, text: fs.readFileSync(file, 'utf8') }));
assert.ok(workflowFiles.some((file) => file.path === '.github/workflows/release-npm.yml'), 'dispatcher scan must see the workflows');
assert.deepEqual(findReleaseDispatchers(workflowFiles), [], 'only release-request.yml may dispatch workflows');
for (const [label, text] of [
  ['gh cli', 'run: gh workflow run release-npm.yml -f tag=v1.0.0'],
  ['gh cli by id', 'run: gh workflow run 123456 --ref main'],
  ['rest api', 'run: gh api -X POST repos/o/r/actions/workflows/release-npm.yml/dispatches -f ref=main'],
  ['octokit', 'script: github.rest.actions.createWorkflowDispatch({ workflow_id: "release-npm.yml" })'],
  ['marketplace action', 'uses: benc-uk/workflow-dispatch@v1'],
  ['reusable call', 'uses: ./.github/workflows/release-npm.yml'],
]) {
  assert.equal(findReleaseDispatchers([{ path: '.github/workflows/fixture.yml', text }]).length > 0, true, `dispatcher scan missed: ${label}`);
}
assert.deepEqual(findReleaseDispatchers([{ path: '.github/workflows/release-request.yml', text: 'run: gh workflow run release-npm.yml' }]), [], 'release-request.yml is the allowed dispatcher');
const requestSource = fs.readFileSync('.github/workflows/release-request.yml', 'utf8');
const requestWorkflow = load(requestSource) as {
  on: Record<string, { inputs?: Record<string, { required?: boolean }> } | null>;
  permissions: Record<string, string>;
  jobs: Record<string, { permissions?: unknown; steps: Array<{ name?: string; if?: string; run?: string; env?: Record<string, string> }> }>;
};
assert.deepEqual(Object.keys(requestWorkflow.on), ['workflow_dispatch'], 'release request must be dispatch-only');
assert.equal(requestWorkflow.on.workflow_dispatch?.inputs?.tag?.required, true, 'release request requires a tag input');
assert.deepEqual(requestWorkflow.permissions, { actions: 'write', contents: 'read' }, 'release request permissions must be exactly actions: write, contents: read');
const requestJobs = Object.values(requestWorkflow.jobs);
assert.equal(requestJobs.length, 1, 'release request must have one job');
assert.equal(requestJobs[0].permissions, undefined, 'release request job must not widen permissions');
const requestSteps = requestJobs[0].steps;
const ownerGateAt = requestSteps.findIndex((step) => step.name === 'Require repository owner on main');
const dispatchAt = requestSteps.findIndex((step) => step.name === 'Dispatch release-npm.yml with GITHUB_TOKEN');
assert.ok(ownerGateAt === 0 && dispatchAt > ownerGateAt, 'owner gate must run before any other step');
assert.match(requestSteps[ownerGateAt].if ?? '', /github\.actor != github\.repository_owner/, 'owner gate must reject a non-owner actor');
assert.match(requestSteps[ownerGateAt].if ?? '', /github\.triggering_actor != github\.repository_owner/, 'owner gate must reject a non-owner re-run');
assert.match(requestSteps[ownerGateAt].if ?? '', /github\.ref != 'refs\/heads\/main'/, 'owner gate must reject a non-main ref');
assert.match(requestSteps[ownerGateAt].run ?? '', /exit 1/, 'owner gate must fail closed');
assert.equal(requestSteps[dispatchAt].env?.GH_TOKEN, '${{ github.token }}', 'release request dispatches with GITHUB_TOKEN only');
assert.match(requestSteps[dispatchAt].run ?? '', /gh workflow run release-npm\.yml --repo "\$\{GITHUB_REPOSITORY\}" --ref main -f "tag=\$\{RELEASE_TAG\}"/, 'release request must dispatch release-npm.yml on main with the validated tag');
assert.ok(!requestSource.includes('secrets.'), 'release request must not use repository secrets');
assert.ok(!requestSteps.some((step) => step.run?.includes('${{ inputs.tag }}')), 'release request tag input must not be interpolated into shell source');
for (const command of ['npm view', 'npm publish', 'npm pack', 'npm install --no-save', 'npm audit signatures']) {
  const line = workflow.split('\n').find((entry) => !entry.trim().startsWith('#') && entry.includes(command));
  assert.ok(line?.includes('--registry=https://registry.npmjs.org/'), `release command has no pinned registry: ${command}`);
}
for (const [label, checkout, packed, env, configured] of [
  ['checkout publishConfig', { ...finalPackage, publishConfig: { registry: 'https://other.example/' } }, finalPackage, {}, 'https://registry.npmjs.org/'],
  ['packed publishConfig', finalPackage, { ...finalPackage, publishConfig: { registry: 'https://other.example/' } }, {}, 'https://registry.npmjs.org/'],
  ['npm env', finalPackage, finalPackage, { NPM_CONFIG_REGISTRY: 'https://other.example/' }, 'https://registry.npmjs.org/'],
  ['npm config', finalPackage, finalPackage, {}, 'https://other.example/'],
  ['packed name', finalPackage, { ...finalPackage, name: 'other-package' }, {}, 'https://registry.npmjs.org/'],
] as const) {
  assert.throws(() => verifyPublishTarget(checkout, packed, env, configured), { name: 'AssertionError' }, label);
}
const h01 = {
  id: 123, issue_url: 'https://api.github.com/repos/albert-einshutoin/cdn-security-framework/issues/890', author_association: 'OWNER', user: { login: 'albert-einshutoin' },
  body: `CSF_H01_ASSESSED_V1\n${JSON.stringify({ rcSource: 'e'.repeat(40), rcSha256: 'f'.repeat(64), finalSource: final.source, finalSha256: final.sha256, finalChangedPaths: releasePaths, en: 'assessed', ja: 'assessed', finalDiffImpact: 'assessed', evaluatorClass: 'maintainer' })}`,
};
verifyH01Evidence(input().approval, h01, 'albert-einshutoin/cdn-security-framework');
verifyH01Evidence(input().approval, { ...h01, body: h01.body.replace(JSON.stringify(releasePaths), JSON.stringify([...releasePaths].reverse())) }, 'albert-einshutoin/cdn-security-framework');
assert.throws(() => verifyH01Evidence(input().approval, { ...h01, body: 'EN/JA preparation complete' }, 'albert-einshutoin/cdn-security-framework'), { name: 'AssertionError' });
assert.throws(() => verifyH01Evidence(input().approval, { ...h01, body: h01.body.replace(JSON.stringify(releasePaths), JSON.stringify([...releasePaths, releasePaths[0]])) }, 'albert-einshutoin/cdn-security-framework'), { name: 'AssertionError' });
assert.throws(() => verifyH01Evidence(input().approval, { ...h01, issue_url: 'https://api.github.com/repos/albert-einshutoin/cdn-security-framework/issues/895' }, 'albert-einshutoin/cdn-security-framework'), { name: 'AssertionError' });
assert.throws(() => verifyH01Evidence(input().approval, { ...h01, body: h01.body.replace('assessed', 'pending') }, 'albert-einshutoin/cdn-security-framework'), { name: 'AssertionError' });
assert.throws(() => verifyH01Evidence(input().approval, { ...h01, body: h01.body.replace(final.sha256, '0'.repeat(64)) }, 'albert-einshutoin/cdn-security-framework'), { name: 'AssertionError' });
const h01WithClass = (evaluatorClass: unknown) => {
  const record = JSON.parse(h01.body.slice('CSF_H01_ASSESSED_V1\n'.length));
  if (evaluatorClass === undefined) delete record.evaluatorClass; else record.evaluatorClass = evaluatorClass;
  return { ...h01, body: `CSF_H01_ASSESSED_V1\n${JSON.stringify(record)}` };
};
assert.equal(verifyH01Evidence(input().approval, h01WithClass('maintainer'), 'albert-einshutoin/cdn-security-framework'), 'maintainer');
assert.equal(verifyH01Evidence(input().approval, h01WithClass('novice'), 'albert-einshutoin/cdn-security-framework'), 'novice');
const ai = h01WithClass('ai');
const { approval, repository } = input();
assert.equal(verifyH01Evidence(approval, ai, repository), 'ai');
for (const other of [{ tag: 'v2.0.1' }, { packageVersion: '2.0.1' }]) {
  assert.throws(() => verifyH01Evidence({ ...approval, ...other }, ai, repository), /AI.*2\.0\.0/);
}
assert.throws(() => verifyH01Evidence(approval, { ...ai, user: { login: 'other' } }, repository), /owner-confirmed/);
assert.throws(() => verifyH01Evidence(approval, { ...ai, author_association: 'MEMBER' }, repository), /repository owner/);
for (const field of ['en', 'ja', 'finalDiffImpact', 'rcSource', 'rcSha256', 'finalSource', 'finalSha256', 'finalChangedPaths']) {
  const record = JSON.parse(ai.body.slice('CSF_H01_ASSESSED_V1\n'.length));
  delete record[field];
  const incomplete = { ...ai, body: `CSF_H01_ASSESSED_V1\n${JSON.stringify(record)}` };
  assert.throws(() => verifyH01Evidence(approval, incomplete, repository), { name: 'AssertionError' }, field);
}
for (const [label, value] of [
  ['missing evaluator class', undefined], ['null evaluator class', null], ['unknown evaluator class', 'expert'],
  ['uppercase AI class', 'AI'], ['padded AI class', 'ai '], ['AI walkthrough class (long form)', 'ai-walkthrough'], ['implementer rehearsal class', 'rehearsal'],
  ['case variant class', 'Novice'], ['padded class', ' novice'], ['array class', ['novice']],
] as const) {
  assert.throws(() => verifyH01Evidence(input().approval, h01WithClass(value), 'albert-einshutoin/cdn-security-framework'),
    /evaluator class is missing or not accepted/, label);
}
const h01WithRawTail = (tail: string) => {
  const record = JSON.parse(h01.body.slice('CSF_H01_ASSESSED_V1\n'.length));
  delete record.evaluatorClass;
  return { ...h01, body: `CSF_H01_ASSESSED_V1\n${JSON.stringify(record).slice(0, -1)},${tail}}` };
};
assert.equal(verifyH01Evidence(input().approval, h01WithRawTail('"evaluatorClass": "novice"'), 'albert-einshutoin/cdn-security-framework'), 'novice');
for (const [label, tail] of [
  ['maintainer then novice', '"evaluatorClass":"maintainer","evaluatorClass":"novice"'],
  ['ai then novice', '"evaluatorClass":"ai","evaluatorClass":"novice"'],
  ['novice then maintainer', '"evaluatorClass":"novice","evaluatorClass":"maintainer"'],
  ['novice then ai', '"evaluatorClass":"novice","evaluatorClass":"ai"'],
  ['escaped duplicate key', '"evaluatorClass":"maintainer", "evaluator\\u0043lass" :"novice"'],
  ['duplicate non-class key', '"evaluatorClass":"maintainer","en":"assessed"'],
  ['nested duplicate class', '"evaluatorClass":"maintainer","notes":{"evaluatorClass":"maintainer","evaluatorClass":"novice"}'],
  ['duplicate in array element object', '"evaluatorClass":"maintainer","sessions":[1,"x",{"lang":"en","lang":"ja"}]'],
  ['deep nested duplicate', '"evaluatorClass":"maintainer","a":{"b":[{"c":{"d":[{"e":1,"e":2}]}}]}'],
  ['nested escaped duplicate with whitespace', '"evaluatorClass":"maintainer","notes":{ "evaluatorClass" :\n"novice",\t"evaluator\\u0043lass"\r: "maintainer"}'],
] as const) {
  assert.throws(() => verifyH01Evidence(input().approval, h01WithRawTail(tail), 'albert-einshutoin/cdn-security-framework'),
    /duplicate key/, label);
}
for (const [label, tail] of [
  ['same key in different objects', '"evaluatorClass":"maintainer","notes":{"evaluatorClass":"novice"},"more":[{"evaluatorClass":"ai"},{"evaluatorClass":"novice"}]'],
  ['key reused after a nested object closes', '"evaluatorClass":"maintainer","a":{"k":{"k":1},"j":[{"k":2}]},"k":3'],
  ['key-like text inside string values', '"evaluatorClass":"maintainer","n":{"x":"}{\\"x\\":[","y":"\\\\"},"x":"\\"evaluatorClass\\":"'],
] as const) {
  assert.equal(verifyH01Evidence(input().approval, h01WithRawTail(tail), 'albert-einshutoin/cdn-security-framework'), 'maintainer', label);
}
for (const body of ['null', '[]', '"novice"']) {
  assert.throws(() => verifyH01Evidence(input().approval, { ...h01, body: `CSF_H01_ASSESSED_V1\n${body}` }, 'albert-einshutoin/cdn-security-framework'),
    /invalid H01 assessment record/, `non-object record ${body}`);
}
assert.match(describeH01EvaluatorClass('ai'), /^H01_EVALUATOR_CLASS=ai: .*Human comprehension.*ten-minute.*unmeasured/);
assert.match(describeH01EvaluatorClass('maintainer'), /^H01_EVALUATOR_CLASS=maintainer: .*not novice evidence/);
assert.match(describeH01EvaluatorClass('novice'), /^H01_EVALUATOR_CLASS=novice: /);

const go = input().approval;
const comment = (id: number, decision: 'GO' | 'NO_GO') => ({
  id, body: `CSF_RELEASE_APPROVAL_V1\n${JSON.stringify({ ...go, decision })}`,
  user: { login: 'albert-einshutoin' }, author_association: 'OWNER',
});
const manyComments = Array.from({ length: 101 }, (_, id) => ({
  id, body: 'historical discussion', user: { login: 'albert-einshutoin' }, author_association: 'OWNER',
}));
assert.equal(selectApproval([...manyComments, comment(101, 'GO')], 'v2.0.0').approval.decision, 'GO');
assert.throws(() => selectApproval([...manyComments, comment(101, 'GO'), comment(102, 'NO_GO')], 'v2.0.0'),
  /not GO/, 'a later approval page must be able to revoke GO');

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'csf-release-binding-'));
try {
  fs.mkdirSync(path.join(directory, 'consumer'));
  const tarball = path.join(directory, 'candidate.tgz');
  const lockfile = path.join(directory, 'consumer/package-lock.json');
  fs.writeFileSync(tarball, 'synthetic tarball');
  fs.writeFileSync(lockfile, 'synthetic lock');
  const hash = (file: string) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  const metadata = { schemaVersion: 1, ...final, sha256: hash(tarball), lockSha256: hash(lockfile), size: fs.statSync(tarball).size,
    harness: final.source };
  fs.writeFileSync(path.join(directory, 'metadata.json'), JSON.stringify(metadata));
  verifyTarball(directory, { source: final.source, run: final.run, attempt: final.attempt, sha256: metadata.sha256 });
  fs.writeFileSync(tarball, 'substituted bytes');
  assert.throws(() => verifyTarball(directory, {
    source: final.source, run: final.run, attempt: final.attempt, sha256: metadata.sha256,
  }), /tarball digest mismatch/);
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
(async () => {
  const pages: number[] = [];
  const loaded = await loadApproval('albert-einshutoin/cdn-security-framework', 'synthetic-token', 'v2.0.0', async (page) => {
    pages.push(page);
    return page === 1 ? manyComments.slice(0, 100) : [manyComments[100], comment(101, 'GO')];
  });
  assert.equal(loaded.approval.decision, 'GO');
  assert.deepEqual(pages, [1, 2]);
  await assert.rejects(loadApproval('albert-einshutoin/cdn-security-framework', 'synthetic-token', 'v2.0.0',
    async (page) => page === 1 ? manyComments.slice(0, 100) : [comment(101, 'GO'), comment(102, 'NO_GO')]), /not GO/);
  await assert.rejects(loadApproval('albert-einshutoin/cdn-security-framework', 'synthetic-token', 'v2.0.0',
    async () => manyComments.slice(0, 100)), /page limit/);
  console.log(`[release-binding-unit] PASS: one stable, one prerelease and ${rejects.length + 3} rejection cases`);
})().catch((error: unknown) => { console.error(error); process.exitCode = 1; });
