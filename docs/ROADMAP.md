# Roadmap

This roadmap is the canonical summary of release and product adoption order. The
implementation source of truth is the code, tests, package, and linked Issues;
this document does not replace their acceptance criteria.

## 1. Product thesis

`cdn-security-framework` is an **Application-aware Edge Security Compiler**.
It compares declared API, implemented source, allowed policy surface, and
observed runtime evidence, then compiles only reviewed policy into CDN/edge/WAF
artifacts.

The framework does not reimplement a CDN, WAF, DDoS, bot, or CAPTCHA engine.
The product loop is **Generate → Diff → Review → Apply**. AI may explain a
finding, but it never decides Allow/Block/Severity/Exit.

This is the product direction; the status table below bounds the current comparison paths and planned capabilities.

## 2. Four truths and evidence

| View | Source | Meaning |
| --- | --- | --- |
| Declared API | OpenAPI | API the team declares |
| Implemented API | Source AST | API statically found in source |
| Allowed API | Security Policy / CDN / WAF | Surface the edge is configured to allow |
| Observed Evidence | Runtime security event | Security decisions observed at runtime |

These views are not silently merged or ordered. A mismatch is a deterministic
finding. Runtime absence is not proof that a route can be deleted or enforced,
and an absent guard is not proof of public access.

## 3. Current release and main status

The technical baseline checked on 2026-10-26 is main `31975ebcf9862ba040905c1a693fe17714b5a5fd`. Published **1.4.0 / Policy schema 1**, unpublished **2.0.0-rc.0 / Policy schema 2**, and future stable **2.0.0** are separate states. Use [main-artifact handoff verification](quickstart.md#1-install-the-unpublished-schema2-candidate-in-an-empty-consumer); the maintainer pins final source/harness/tree/run/attempt/tgz/lock identity outside the package in [#1024](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024). Bundled docs do not pin their own final tgz hash.

The links below to 2026-09-22/main111f995 are historical foundation evidence. The bounded model and local artifact additions have their own accepted scope in #1119/#1123. They do not establish completion of their phases, live Cloud verification, H01, RC GO or publication.

The table covers main. Additions since the technical baseline above are unpublished and fall outside that earlier verification.

| Area | Status | Evidence / boundary |
| --- | --- | --- |
| Released package | v1.4.0 | [v1.4.0 tag](https://github.com/albert-einshutoin/cdn-security-framework/releases/tag/v1.4.0) |
| Contract / trust foundation (#271–#275) | Implemented | [Contract tests](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/contract/) / [Public contract](./programmatic-api.md) |
| OpenAPI-aware policy (#276–#284) | Implemented | [OpenAPI tests](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/openapi/) / [OpenAPI guide](./openapi-integration.md) |
| Declared ↔ allowed drift (#285–#293) | Implemented | [Drift tests](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/contract/contract-drift.test.ts) / [Reporters](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/reporters/) |
| NestJS Source Analyzer core (#294–#300) | Implemented / Experimental | [Source guide](./source-analysis-nestjs.md); programmatic/static only |
| Source-aware standard CLI | Planned v2.1.0 | [#531](https://github.com/albert-einshutoin/cdn-security-framework/issues/531) |
| Policy schema 2 / migration | Implemented on main / unpublished | [#1023](https://github.com/albert-einshutoin/cdn-security-framework/issues/1023) / [PR #1033](https://github.com/albert-einshutoin/cdn-security-framework/pull/1033) |
| Auth/cache verification model | Implemented bounded/internal core on main; unpublished | [#1119](https://github.com/albert-einshutoin/cdn-security-framework/issues/1119) / [PR #1122](https://github.com/albert-einshutoin/cdn-security-framework/pull/1122); model-only verdict and independent witness, no deployed auth proof |
| Cloudflare artifact HTTP verification | Implemented bounded/local MVP on main; unpublished | [#1123](https://github.com/albert-einshutoin/cdn-security-framework/issues/1123) / [PR #1124](https://github.com/albert-einshutoin/cdn-security-framework/pull/1124); bound artifact/runtime and independent local HTTP oracle with synthetic site cases [#1145](https://github.com/albert-einshutoin/cdn-security-framework/pull/1145). No live Cloud or AWS cache proof |
| Next.js advisory guard and diagnostics | Experimental / opt-in | [Next.js advisory scope](./openapi-policy-candidates.md) for a single npm application. Only CVE-2025-29927 can generate a guard for affected self-hosted deployments. Five other catalog entries are diagnostic only. See [#1120](https://github.com/albert-einshutoin/cdn-security-framework/issues/1120) and [#1125](https://github.com/albert-einshutoin/cdn-security-framework/issues/1125). [#1121](https://github.com/albert-einshutoin/cdn-security-framework/pull/1121) [#1126](https://github.com/albert-einshutoin/cdn-security-framework/pull/1126) [#1183](https://github.com/albert-einshutoin/cdn-security-framework/pull/1183) |
| Cloudflare Free preflight | Experimental / opt-in | [WAF compiler](./architecture.md) checks local limits with `--cloudflare-free`. Saved inventory is optional. No live account lookup. [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141) |
| Cloudflare Free static-site profile | Experimental / opt-in | `firewall.waf.cloudflare_static_site` requires the Free WAF compiler. No Worker or AWS target. [#1147](https://github.com/albert-einshutoin/cdn-security-framework/pull/1147) |
| Cloudflare event review | Experimental / opt-in | [CLI samples](./cli.md) separate default monitor input from `analyze --format cloudflare-events`. The latter accepts synthetic fixtures only and never applies changes. [#1151](https://github.com/albert-einshutoin/cdn-security-framework/pull/1151) [#1156](https://github.com/albert-einshutoin/cdn-security-framework/pull/1156) |
| Build output checks | Implemented | `doctor --out-dir <dir>` checks both output directories. Only implicit `dist/infra/` access failures can warn instead of failing. Probe errors still fail. [#1154](https://github.com/albert-einshutoin/cdn-security-framework/pull/1154) [#1181](https://github.com/albert-einshutoin/cdn-security-framework/pull/1181) |
| Auth/cache regression gate | Experimental / opt-in | [AWS / Cloudflare model subset](./auth-cache-supported-subset.md) compared across two commits. The internal script blocks on an UNKNOWN verdict for required coverage. No automatic product CI gate. [#1157](https://github.com/albert-einshutoin/cdn-security-framework/pull/1157) [#1158](https://github.com/albert-einshutoin/cdn-security-framework/pull/1158) [#1185](https://github.com/albert-einshutoin/cdn-security-framework/pull/1185) |
| Saved deployment evidence | Internal / experimental | [Saved fixtures](./architecture.md) bind receipts to an artifact and compare saved Cloudflare custom rules with generated rules at plan, apply and observe. Live state remains unknown. [#1139](https://github.com/albert-einshutoin/cdn-security-framework/pull/1139) [#1149](https://github.com/albert-einshutoin/cdn-security-framework/pull/1149) |
| Local Edge benchmark | Opt-in / development only | [Local budgets and CPU capture](./benchmarks/cloudflare-edge-pilot.md) cover separate measurements. The workerd rerun had a runtime mismatch. Real-Edge CPU data is incomplete. Both are INCONCLUSIVE. [#1184](https://github.com/albert-einshutoin/cdn-security-framework/pull/1184) [#1187](https://github.com/albert-einshutoin/cdn-security-framework/pull/1187) [#1188](https://github.com/albert-einshutoin/cdn-security-framework/pull/1188) [#1196](https://github.com/albert-einshutoin/cdn-security-framework/pull/1196) |
| v2.0 release preparation | Operational hardening / not RC GO | [#529](https://github.com/albert-einshutoin/cdn-security-framework/issues/529) / [#895](https://github.com/albert-einshutoin/cdn-security-framework/issues/895) |

## 4. Version release train

Phases are not release versions. Versions and dates after v2.1 are not adopted and cannot be inferred from old milestone names. [#270](https://github.com/albert-einshutoin/cdn-security-framework/issues/270) and [#872](https://github.com/albert-einshutoin/cdn-security-framework/issues/872) own product Entry, compatibility, pilot/cost and Midpoint/RC decisions.

| Release / phase | Canonical owner | Outcome | Entry / status |
| --- | --- | --- | --- |
| v2.0.0 | [#529](https://github.com/albert-einshutoin/cdn-security-framework/issues/529) | Contract Foundation / schema 2 / safe migration | Operational hardening; H01 / #1024 / #542 / #895 / #571 gates remain |
| v2.1.0 | [#531](https://github.com/albert-einshutoin/cdn-security-framework/issues/531) | Source-aware Contract Diff MVP | Planned product; #545 Entry, pilot and release gates remain. [PR #1090](https://github.com/albert-einshutoin/cdn-security-framework/pull/1090) is merged into dev/2.1-source-aware, not main |
| A | [#533](https://github.com/albert-einshutoin/cdn-security-framework/issues/533) | Verification Core / accuracy and onboarding hardening | Bounded #1119 core implemented; product adoption and remaining hardening planned after #531 post-release review |
| B | [#534](https://github.com/albert-einshutoin/cdn-security-framework/issues/534) | Runtime / Artifact & Deployment Verification | Local artifact MVP, synthetic event review and saved fixtures implemented. Remaining event and deployment work requires Phase A adoption |
| C | [#1118](https://github.com/albert-einshutoin/cdn-security-framework/issues/1118) | Security Equivalence, common AWS/Cloudflare subset | Planned; adopted A/B model and evidence contracts; equivalence is not safety |
| D | [#536](https://github.com/albert-einshutoin/cdn-security-framework/issues/536) | CI Regression Guard / composition and governance | Planned; adopted A → B → C; no silent weakening or automatic apply |
| GA | [#537](https://github.com/albert-einshutoin/cdn-security-framework/issues/537) | Public Contract / Provider maturity | Planned after A → B → C → D; version not adopted |
| Optional after GA | [#539](https://github.com/albert-einshutoin/cdn-security-framework/issues/539) | Editor / LSP / VS Code | Not adopted; real demand and GA Entry; not a GA prerequisite |

#1119/#1123 are technical deliverables accepted on main within explicit bounded scopes. They do not waive product adoption order, H01 or publication gates, or complete #533/#534 pilot, accuracy/onboarding, event/deployment and other remaining AC. Independent prototypes may proceed within explicitly authorized scopes; verifier completion is not a new release prerequisite for #529/#531.

## 5. Version dependency graph

```mermaid
flowchart LR
  CF["#529 Contract Foundation"] --> PUB["#571 Publication"]
  PUB --> POST["#545 Post-release"]
  POST --> SA["#531 Source-aware MVP / post-release"]
  SA --> A["#533 A: Verification Core"]
  A --> B["#534 B: Artifact / Deployment"]
  B --> C["#1118 C: Equivalence"]
  C --> D["#536 D: Regression / Governance"]
  D --> GA["#537 GA"]
  GA --> ED["#539 Optional Editor"]
```

## 6. Review cadence and release gates

### Scope of 2.0.0

API developers should be able to inspect a local OpenAPI 3.0/3.1 specification, generate a candidate without changing the active Policy, and review differences between declared operations and what the Policy allows. Builds cover the supported subset for AWS and Cloudflare.

| Review order before RC selection | What a user should be able to verify | Evidence |
| --- | --- | --- |
| 1. Diagnostics and CI decisions | Trace the affected route and method to evidence and a suggested fix. Distinguish global `request.allow_methods` from per-route constraints and identify gaps in coverage. An exit code of 0 with `--fail-on never` gives no assurance of safety. | #890 / #1024 |
| 2. Candidate review and remediation | Review the candidate and omissions in `.meta.json` before choosing a fix or a time-limited exception. Preserve the original inputs. Check counts and suppression handling across text, JSON, SARIF and GitHub Summary. | #890 / #1024 |
| 3. Onboarding and migration | Try the examples in a clean environment using the English and Japanese guides and check both targets' limits. Match package versions to the guides, back up schema 1, migrate to schema 2 and rehearse an isolated rollback to 1.4.0. | #890 / #1024 / #542 |

New per-route method enforcement, automatic application, new CDNs, additional CVE coverage and guarantees about live cloud behavior are outside this release. Experimental features in section 3 retain that status. See [#531](https://github.com/albert-einshutoin/cdn-security-framework/issues/531) for the standard source-aware CLI and [#539](https://github.com/albert-einshutoin/cdn-security-framework/issues/539) for editor integration.

### First-use evaluation (H01) and acceptance

Run the English and Japanese walkthroughs with human evaluators on the same RC. Exclude dependency preparation from timing. For each language, record time from a clean install to the first useful finding, the evaluator's explanation of the rule, route and evidence, any assistance, total time to the local summary and the result against the ten-minute goal. Automated tests and AI walkthroughs are supplementary evidence only.

- Reserve `evaluatorClass=novice` for a measured run by a novice who did not implement the candidate.
- Record a measured run by the owner or an implementer as `evaluatorClass=maintainer` per [PR #1182](https://github.com/albert-einshutoin/cdn-security-framework/pull/1182). The verifier accepts this value. Novice comprehension and the ten-minute novice goal remain unverified.

**2.0.0 acceptance decision (2026-12-26)** — The owner performs both timed walkthroughs and records them as `maintainer`. Use this decision to reconcile the earlier novice requirement in [#529](https://github.com/albert-einshutoin/cdn-security-framework/issues/529), [#890](https://github.com/albert-einshutoin/cdn-security-framework/issues/890), [#1024](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024), [#542](https://github.com/albert-einshutoin/cdn-security-framework/issues/542) and [#895](https://github.com/albert-einshutoin/cdn-security-framework/issues/895). Track novice understanding and the ten-minute goal after publication in [#545](https://github.com/albert-einshutoin/cdn-security-framework/issues/545). Independent technical audits may proceed. Final completion of #890, #1024 and #542 and RC GO must wait for both observations.

### From candidate selection to follow-up

1. **Identify the RC.** Carry forward the checks from [#541](https://github.com/albert-einshutoin/cdn-security-framework/issues/541). After fixes land, record the successful main push run and attempt, source, harness, tree and SHA-256 hashes of the tgz and consumer lock in #1024. Match the audits in [#887](https://github.com/albert-einshutoin/cdn-security-framework/issues/887), [#889](https://github.com/albert-einshutoin/cdn-security-framework/issues/889) and [#891](https://github.com/albert-einshutoin/cdn-security-framework/issues/891), the automated checks in #890 and H01 to this candidate.
2. **Decide whether to prepare the release.** The owner records the exact RC and rationale in #895. GO requires completion of #1024, a PASS on #542, zero open pre-release P0 or P1 items in #529 and verification of required checks and branch protection. If a stop condition in #895 applies, fix the blocker or narrow the scope and reassess. Any remaining limitation must preserve the primary journey and product, security and compatibility requirements, require no unsafe workaround and appear in the docs and release notes with a tracked follow-up.
3. **Check the final version.** After GO, limit [#571](https://github.com/albert-einshutoin/cdn-security-framework/issues/571) to changing the version from 2.0.0-rc.0 to 2.0.0 in `package.json` and `package-lock.json` and updating `CHANGELOG.md` and `CHANGELOG.ja.md`. Any change beyond those permitted edits requires a new RC and a review of what to reassess.
4. **Approve publication separately.** After the final main push succeeds, the owner links both candidate identities, the EN and JA assessments and the final diff assessment in `CSF_H01_ASSESSED_V1` on #890 and records `CSF_RELEASE_APPROVAL_V1` on #895. Follow the [publication procedure](./supply-chain.md) and stop before tagging if any prerequisite is unmet.
5. **Check outcomes.** Verify the npm version, integrity and provenance and test the CLI and API after a clean install in #571. Then measure onboarding time, CI adoption, retention, false positives and migration problems in #545 to inform the entry decision for #531.

[#1013](https://github.com/albert-einshutoin/cdn-security-framework/issues/1013) Decision A adopted major reclassification. Stable v1.5.0 NO-GO ([#544](https://github.com/albert-einshutoin/cdn-security-framework/issues/544)) and old audit [#555](https://github.com/albert-einshutoin/cdn-security-framework/issues/555) remain historical evidence, not acceptance of the new candidate. #895 GO, #571 version changes/release PR, tag/npm publication, and Issue close are separate states. Schema2 on main alone does not mean ready to publish.

## 7. Status definitions

- **Implemented**: acceptance criteria and code/test/package evidence exist for the stated scope. A bounded/internal implementation does not complete its parent phase or establish publication.
- **Operational hardening**: core behavior exists, but release/package/docs or pilot evidence is incomplete.
- **Experimental**: reachable interface with deliberately limited compatibility guarantees.
- **Planned**: implementation of the stated scope is incomplete; distinct from implemented but unpublished.
- **Research**: feasibility or adoption is not decided.

Closing an Issue alone never changes its status.

## 8. Enabling lanes and historical track mapping

| Historical work | Current destination |
| --- | --- |
| Cloudflare/auth and compiler test tracks | Current implemented foundation and operational hardening |
| Issue-to-docs alignment | Current docs/status governance |
| Monitor/observability and multi-CDN parity | A hardening and B Runtime Evidence |
| Overlay/inheritance and governance helpers | D Policy Governance |
| Stable API/provider direction | GA; version not adopted |
| Rust/WASM and additional CDN research | Research backlog |

The old Track A–G layout is historical context, not a second release plan.

Historical labels do not adopt future release versions. Each Epic retains its uncompleted acceptance criteria.

| Historical version label | Current responsibility |
| --- | --- |
| v2.2.0 | #533 A and remaining accuracy/onboarding hardening |
| v2.3.0 | #534 B |
| v2.4.0 | #536 D |
| v3.0.0 | #537 GA |
| v3.1.0 | #539 optional |

## 9. Common release contract

Each release work item follows the [#529 release train](https://github.com/albert-einshutoin/cdn-security-framework/issues/529): one Issue = one PR, explicit input/output/error contracts, normal/boundary/error/malicious tests, privacy and resource limits, EN/JA documentation, compatibility evidence, and rollback instructions.

Release evidence must show:

- deterministic Contract/Finding/Report output;
- no secret, raw request body/query, PII, or developer absolute path in reports or packages;
- provider capability differences and unknown/partial results explicitly preserved;
- clean npm install, supported Node matrix, API/CLI/package smoke, and hosted CI;
- migration and rollback for any breaking schema or public API decision.

## 10. Status update rules

Code, tests and package evidence with their linked Issues establish implementation status. Update this roadmap
only after the corresponding Issue/PR/test/package evidence exists. Keep the
English and Japanese files semantically equivalent, link every release gate to
its owner, and never promote a future or experimental feature to Released.
