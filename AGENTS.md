# Repository validation commands

TypeScript under `src/` is authoritative; do not edit generated JavaScript.

| Purpose | Command |
|---|---|
| TypeScript build / types | `npm run build:ts` / `npm run typecheck` |
| Complete validation, independent of impact planner | `npm run test:ci` |
| Native Cloudflare HTTP / JWKS E2E, also included in complete validation | `npm run test:cloudflare-http-e2e` |
| PR impact plan / execution | `npm run impact:analyze -- --base <base> --head <head> --output <analysis>` / `npm run impact:run -- --analysis <analysis> --output <report>` |
| Required PR comparison and regression tests | `npm run impact:compare -- --analysis <analysis> --selective <report> --full <shadow-report> --output <comparison>` / `npm run test:impact` |
| Package artifact gate tests | `node scripts/single-pack-unit-tests.js` after build |
| Opt-in internal finite auth/cache model regression gate | `node scripts/auth-cache-regression.js <repo-root> <base-commit> <head-commit> <bundle-relative-path>` after build; exact SHA1 commits, head must be repo HEAD; exit 0 PASS / 1 required VIOLATED or UNKNOWN / 2 Error; no Cloud or automatic product CI wiring |
| Next.js advisory check (local or scheduled consumer CI) | `node bin/cli.js advisory check --package-json package.json --package-lock package-lock.json --deployment self-hosted --workspace-root .` after build; requires a matching direct production Next.js dependency and HTTPS to GitHub |
| Release approval, workflow permissions and artifact binding checks | `node scripts/release-binding-unit-tests.js` after build; does not publish |
| Single-pack producer / consumer / aggregate | `node scripts/single-pack.js produce <artifact-dir>` / `consume <artifact-dir> <row> <result>` / `aggregate <artifact-dir> <results-dir> <summary>` |

Single-pack commands require the fixed `CSF_SOURCE`, `GITHUB_RUN_ID`, and `GITHUB_RUN_ATTEMPT`. Consumers and aggregate also require the producer's `CSF_TGZ_SHA256`. The aggregate requires successful producer/consumer job states. See the EN/JA Node support sections for evidence and offline preparation. Existing parent approval and safety rules continue to apply.

The opt-in model gate requires Git with `--no-lazy-fetch` support and a committed bundle v1 containing both explicit model v2 providers. Missing promisor objects fail without fetching. Git/model work shares a 2-second budget; model evaluation uses a bounded Worker and resource exhaustion is Error 2. This does not change existing CI or public CLI exit contracts.

# Development loop rules

Approved by the owner 2026-12-06; revised 2026-12-07.

## Roles

- **Writer:** makes the change.
- **Verifier:** must be a different agent from the writer. Runs the repo's verification skill the way a user would against the current head and reports `PASS`, `PASS+NOTES`, or `FAIL`. Never changes code.
- **Skeptic:** only for high-blast-radius changes, such as security, authentication, or other changes that hurt when broken. Reports only real bugs or regressions. A finding counts only if re-running a command reproduces the failure. Keep rejected findings with the reason. "No findings" is a valid result.

## Verification skill

A repo's verification skill lives inside the repository. Agents read it as files, because a skill may not be callable by name.

The verification skill is `.cursor/skills/verify-cdn-security-framework/` (added in #1167). Start at its `SKILL.md`; per-feature notes are in `features/` and the runnable checks are in `scripts/`. Agents read it as a file, not by skill name.

## pstack

pstack (Lauren Tan, MIT) is not vendored here; use the pstack copy kept with the dev-loop rules outside this repo. Agents read its files directly, even when they cannot call a skill by name:

- `skills/poteto-mode/SKILL.md` and its `playbooks/` (feature, bug-fix, investigation, shipping, babysit)
- `skills/poteto-mode/worker.md` for writing PRs
- `skills/create-verification-skill/` and `skills/maintain-verification-skill/`
- `skills/interrogate/` for the skeptic

Where these rules and pstack differ, these rules win: stop at draft, never auto-merge because time has passed, and ask a human about merge condition 4.

## Briefing an agent

Write the brief in English with five points: goal / done means (a condition that yields pass or fail) / show me (evidence wanted) / known (symptoms, repro, logs, links, what was tried) / constraints.

- Do not put a cause hypothesis in "known" at first; it narrows the search.
- Do not list skill names or steps. Name them only to override a default or to fix the shape of the evidence.
- If the cause is unknown, say "investigate without changing code".
- For bugs, say "reproduce first, then fix, then verify". If it cannot be reproduced, do not fix it.

## Pull requests

- Title: `type(scope): subject`.
- Body: at most 40 lines, with the sections Why / What changed / Scope / Tradeoffs / Blast Radius / Verification, in that order.
- Verification records the commands run with results, the verifier's verdict, and the head SHA it applies to. Put long logs in a file or comment and link them; do not paste them into the body.

## Retry limits

- After `FAIL`, the writer fixes and the verifier re-checks the new head.
- Block only on problems a run can show, not on problems already present on the base.
- Rerun a flaky check once, on a fresh build.
- If a fix based on the same premise fails the same gate twice, write the premise down and re-check it.
- If main forces a 3rd rebase, stop and report.
- Never loosen a gate, even when stopped.

## Merge conditions

All of these must hold:

1. The verifier gave `PASS` or `PASS+NOTES` on the current head; keep the NOTES in the PR. Green CI alone is not enough.
2. All CI checks are green.
3. No review findings are unresolved.
4. The change is not a breaking change, a major dependency update, release work, or a security-configuration change (including audit exceptions).
5. Right before merge, bring in main; if it affects the PR, rebase and wait for CI. After any rebase or added commit, confirm with `git patch-id` that the diff matches what was verified.
6. After merging, read back `state=merged` and `base=main`.

If all hold: squash merge pinned to the verified head SHA, with the owner's explicit approval for each merge. If any is missing: keep the PR draft, report what is missing, and ask the owner. Never auto-merge because time has passed.
