# EN novice walkthrough — unpublished schema 2 candidate

**The owner performs the pre-release 2.0.0 walkthrough.** Time EN and JA separately on the same candidate and record `maintainer`. Track novice evaluation after release in #545.

For a novice evaluation, give this sheet to a person who did not implement the candidate. The owner or another implementer may run it only as a maintainer walkthrough (see **Evaluator class** below). A maintainer supplies a trusted **final main push source/harness/tree/run/attempt, Actions ZIP digest, tgz SHA-256 and consumer-lock SHA-256** from the same candidate acceptance record. Leave the result fields blank until a real person performs the walkthrough. Do not substitute an AI or an implementer's rehearsal for a novice result.

**Evaluator class.** The owner's `CSF_H01_ASSESSED_V1` record on [#890](https://github.com/albert-einshutoin/cdn-security-framework/issues/890) must state `"evaluatorClass"`, and the release verifier accepts only two values. Use `novice` only for a person who did not implement the candidate, as above. Use `maintainer` when the owner or another implementer performs the timed walkthrough on the exact candidate: this is a maintainer walkthrough, not novice evidence, and novice Finding comprehension and the novice ten-minute target stay unconfirmed (tracked in [#545](https://github.com/albert-einshutoin/cdn-security-framework/issues/545)). A missing value or any other value, including an AI walkthrough or an implementer's rehearsal, fails the gate, as does a record in which any one object, at any depth, repeats a key (for example two `evaluatorClass` entries in the same object); the same key in two different objects is allowed. An AI walkthrough may be attached only as supplementary evidence outside the record. The verifier cannot prove who performed a session: `novice` is the owner's statement and carries no stronger provenance than the owner record itself.

This evaluates the local first-run path from an empty consumer through a useful Contract Diff finding and local GitHub Summary. It does not deploy, call GitHub APIs, use cloud credentials, or accept the release. Use synthetic examples only. Node.js must be **20.17.0, 22, or 24**; record the exact `node --version` and `npm --version`. Node 18.20.8 and 20.16.0 are expected to be rejected. Published 1.4.0 uses schema1; this unpublished candidate displays `--version` **2.0.0-rc.0** and requires Policy schema2. Version alone is insufficient: verify the main artifact identity before evaluation.

## Facilitator preparation — outside the ten-minute clock

Use a disposable POSIX directory, Node 20.17.0/22/24, npm, `gh`, and `unzip`. Follow the [English Quickstart section 1](../../docs/quickstart.md#1-install-the-unpublished-schema2-candidate-in-an-empty-consumer), using the trusted main-run handoff record. Execute through the `Verified main source/harness/tree/run/attempt, Actions ZIP, tgz and consumer lock.` message, then stop **before** `cd candidate/consumer` and `npm ci`. This verifies GitHub run/commit/artifact and actual ZIP/tgz/lock against the separate record; metadata's self-consistency alone is insufficient. Remain in outer `consumer`, with `candidate/consumer` free of `node_modules`, Policy and reports.

Prepare a dedicated npm cache using the producer's verified common lock. This online preparation is outside the human ten-minute clock:

```bash
mkdir .npm-cache
( cd candidate/consumer && npm ci --ignore-scripts --no-audit --no-fund --cache ../../.npm-cache )
rm -rf candidate/consumer/node_modules
```

The timed `npm ci` uses the same verified producer lock/tgz as Quickstart section 1, adding `--offline` and the prepared cache to exclude download variance. Record the different flags; this is not byte-for-byte execution of the online command. No repository source, global install, `NODE_PATH`, or development `node_modules` is permitted. `npm --offline` alone does not prove all child-process networking is blocked; CI uses an OS network namespace.

## Evaluator instructions — start the clock at the first command

**Start in the outer `consumer` directory.** The first command enters `candidate/consumer` once. Do not change directories beforehand. The facilitator has completed the preparation in the [English Quickstart](../../docs/quickstart.md). Record each step's start and end times, exit code, uncertainty and assistance. Use only the synthetic values below.

**Reading the diff**  `--guide en` shows the first finding by severity. Check the rule ID and route, compare Expected with Actual and follow the Evidence references. Record when you understand the first useful finding. Stop the clock after reading the Summary, then run the final hash check.

```bash
cd candidate/consumer
npm ci --offline --ignore-scripts --no-audit --no-fund --cache ../../.npm-cache
./node_modules/.bin/cdn-security --help
./node_modules/.bin/cdn-security init --platform aws --profile balanced
export EDGE_ADMIN_TOKEN=docs-fixture-token-not-for-deploy
node node_modules/cdn-security-framework/scripts/policy-lint.js policy/security.yml
./node_modules/.bin/cdn-security build --policy policy/security.yml --target aws --out-dir dist/aws
cp node_modules/cdn-security-framework/examples/openapi/openapi.yaml openapi.yaml
node - <<'JS'
const fs = require('node:fs');
const crypto = require('node:crypto');
const files = ['openapi.yaml', 'policy/security.yml'];
const hashes = Object.fromEntries(files.map(file => [file, crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')]));
fs.writeFileSync('input-before.json', JSON.stringify(hashes));
JS
./node_modules/.bin/cdn-security openapi inspect --input openapi.yaml --workspace-root .
./node_modules/.bin/cdn-security openapi generate-policy --input openapi.yaml \
  --workspace-root . --profile balanced --out policy/openapi.candidate.yml
node node_modules/cdn-security-framework/scripts/policy-lint.js policy/openapi.candidate.yml
./node_modules/.bin/cdn-security build --policy policy/openapi.candidate.yml \
  --target aws --out-dir dist/candidate
./node_modules/.bin/cdn-security contract diff --openapi openapi.yaml \
  --policy policy/security.yml --target aws --workspace-root . --guide en --fail-on never
mkdir reports
./node_modules/.bin/cdn-security contract diff --openapi openapi.yaml \
  --policy policy/security.yml --target aws --workspace-root . --format json \
  --fail-on never --out reports/contract-diff.json
./node_modules/.bin/cdn-security contract diff --openapi openapi.yaml \
  --policy policy/security.yml --target aws --workspace-root . --format sarif \
  --fail-on never --out reports/cdn-security.sarif
./node_modules/.bin/cdn-security contract diff --openapi openapi.yaml \
  --policy policy/security.yml --target aws --workspace-root . --format github-summary --guide en \
  --fail-on never --out reports/github-summary.md
cat reports/github-summary.md
node - <<'JS'
const fs = require('node:fs');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const before = JSON.parse(fs.readFileSync('input-before.json', 'utf8'));
for (const [file, digest] of Object.entries(before)) {
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'), digest);
}
console.log('Active OpenAPI and Policy SHA-256 unchanged.');
JS
```

All commands above should exit 0. Use `--fail-on never` only for this review demo. Keep the production gate enabled. Expect five operations from `openapi inspect`. The candidate and its `.meta.json` are separate review files. The active policy and OpenAPI input stay unchanged. Both `dist/aws/edge` and `dist/aws/infra` contain local output. Steps 9 and 20 compare the SHA-256 of the original files. The full diff displays digests of the analyzed inputs.

**Review the evidence**  `reports/github-summary.md` shows counts and up to ten findings. Open its sibling links in a Markdown viewer. In a terminal, open `reports/contract-diff.json` and `reports/cdn-security.sarif` directly. Find the text finding's `instanceId` in JSON and match it to `securityContractFinding/v1` under SARIF `partialFingerprints`. Compare the rule, route and JSON `evidence` against SARIF `locations` and `relatedLocations`. Omitted or unknown comparisons cannot establish safety.

To observe the real finding gate after the timed walkthrough, repeat the Text diff **without** `--fail-on never`; on this fixture `--fail-on error` should exit 1. Do not put this expected rejection inside an unconditional `set -e` script. Migration preview/save/backup and isolated published-1.4.0 rollback are [separate Quickstart sections](../../docs/quickstart.md) and separate time fields; no production rollback or deploy is approved here.

## Blank observation form — one person, one language, one candidate

| Field | Human entry |
|---|---|
| Evaluator ID (pseudonym), date, language (EN) | **Not performed** |
| Evaluator class for the owner record: `novice` or `maintainer` | **Not performed** |
| Developer/security background and prior use of this tool | **Not performed** |
| Source / harness / tree / main run / attempt / ZIP / tgz / consumer-lock SHA-256; Node/npm; OS/filesystem | **Not performed** |
| Facilitator online dependency preparation start/end/duration | **Not performed** |
| Timed walkthrough start/end; total through local Summary | **Not performed** |
| Offline install, init/build, inspect, candidate/lint/build, Text finding, JSON/SARIF/Summary: step durations and exit codes | **Not performed** |
| First useful Finding: elapsed time, rule/route/evidence, evaluator's explanation and manual review action | **Not performed** |
| Stuck steps, reason, documentation ambiguity, exact assistance offered and when | **Not performed** |
| Ten-minute first-run target: measured PASS/FAIL, or unmeasured | **Unmeasured** |
| Migration/rollback optional rehearsal time and result (outside first-run clock) | **Not performed** |
| Input Policy/OpenAPI hash before/after, generated files, privacy observations | **Not performed** |

Submit a Markdown copy of the completed table and a short sanitized command/exit log to the maintainer for review; do not submit raw Policy/OpenAPI contents, tokens, Authorization values, URLs with userinfo/query/fragment, personal names, or machine absolute paths. The evaluator should describe any blocker in their own words. Blank fields remain **not performed**, never PASS.
