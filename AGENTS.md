# Repository validation commands

TypeScript under `src/` is authoritative; do not edit generated JavaScript.

| Purpose | Command |
|---|---|
| TypeScript build / types | `npm run build:ts` / `npm run typecheck` |
| Complete validation, independent of impact planner | `npm run test:ci` |
| Native Cloudflare HTTP / JWKS E2E, also included in complete validation | `npm run test:cloudflare-http-e2e` |
| PR impact plan / execution | `npm run impact:analyze -- --base <base> --head <head> --output <analysis>` / `npm run impact:run -- --analysis <analysis> --output <report>` |
| Package artifact gate tests | `node scripts/single-pack-unit-tests.js` after build |
| Opt-in internal finite auth/cache model regression gate | `node scripts/auth-cache-regression.js <repo-root> <base-commit> <head-commit> <bundle-relative-path>` after build; exact SHA1 commits, head must be repo HEAD; exit 0 PASS / 1 required VIOLATED or UNKNOWN / 2 Error; no Cloud or automatic product CI wiring |
| Next.js advisory check (local or scheduled consumer CI) | `node bin/cli.js advisory check --package-json package.json --package-lock package-lock.json --deployment self-hosted --workspace-root .` after build; requires a matching direct production Next.js dependency and HTTPS to GitHub |
| Release approval, workflow permissions and artifact binding checks | `node scripts/release-binding-unit-tests.js` after build; does not publish |
| Single-pack producer / consumer / aggregate | `node scripts/single-pack.js produce <artifact-dir>` / `consume <artifact-dir> <row> <result>` / `aggregate <artifact-dir> <results-dir> <summary>` |

Single-pack commands require the fixed `CSF_SOURCE`, `GITHUB_RUN_ID`, and `GITHUB_RUN_ATTEMPT`. Consumers and aggregate also require the producer's `CSF_TGZ_SHA256`. The aggregate requires successful producer/consumer job states. See the EN/JA Node support sections for evidence and offline preparation. Existing parent approval and safety rules continue to apply.

The opt-in model gate requires Git with `--no-lazy-fetch` support and a committed bundle v1 containing both explicit model v2 providers. Missing promisor objects fail without fetching. Git/model work shares a 2-second budget; model evaluation uses a bounded Worker and resource exhaustion is Error 2. This does not change existing CI or public CLI exit contracts.

# Development loop rules

Approved by the owner 2026-12-06.

## Roles

- **Writer:** makes the change.
- **Verifier:** must be a different agent from the writer. Runs the repo's verification skill the way a user would against the current head and reports `PASS`, `PASS+NOTES`, or `FAIL`. Never changes code.
- **Skeptic:** only for high-blast-radius changes, such as security, authentication, or other changes that hurt when broken. Reports only real bugs or regressions.

No verification skill exists in this repo yet; when one is added, record its path here and agents must read it as a file, not call it by skill name.

## Briefing an agent

Write the brief in English with five points: goal / done means (a condition that yields pass or fail) / show me (evidence wanted) / known (links, what was tried) / constraints. Do not list skill names or step-by-step procedures.

- If the cause is unknown, say "investigate without changing code".
- For bugs, say "reproduce first, then fix, then verify". If it cannot be reproduced, do not fix it.

## Pull requests

- Title: `type(scope): subject`.
- Body: at most 40 lines, with the sections Why / What changed / Scope / Impact / Verification, in that order.
- Verification records the commands run with results, the verifier's verdict, and the head SHA it applies to.

## Merge conditions

All of these must hold:

1. The verifier gave `PASS` on the current head; green CI alone is not enough.
2. All CI checks are green.
3. No review findings are unresolved.
4. The change is not a breaking change, a major dependency update, release work, or a security-configuration change (including audit exceptions).
5. After any rebase or added commit, `git patch-id` confirms the diff is the same one that was verified.
6. After merging, read back `state=merged` and `base=main`.

If all hold: squash merge pinned to the verified head SHA, with the owner's explicit approval for each merge. If any is missing: keep the PR draft, report what is missing, and ask the owner. Never auto-merge because time has passed.
