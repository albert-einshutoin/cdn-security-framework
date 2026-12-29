# Release candidate binding (pre-publication gate)

For #571, evaluate the unpublished 2.0.0-rc.0, record the RC decision on #895, then verify the final version separately. RC acceptance alone never authorizes publication.

The owner requests publication via `release-request.yml` on main. Only the bot can start the protected `release-npm.yml` job. The `npm-release` environment requires an owner reviewer, self-review prevention and admin bypass disabled. The workflow declares read access to contents, Actions and Issues and write access to the OIDC token. Stop on missing permissions or protection. Never start these workflows to test approval. See the [publication procedure](../docs/supply-chain.md).

After H01 is completed and the final versioned candidate is produced and fully validated on `main`, the repository owner may append a machine-readable decision to #895. The latest owner-authored record for the tag is authoritative. A later `NO_GO` record revokes an earlier GO. The record begins with `CSF_RELEASE_APPROVAL_V1` on its own line, followed by JSON with:

- `version: 1`, `decision: "GO"` or `"NO_GO"`;
- `rc` and `final`: exact `source`, `tree`, `run`, `attempt`, tgz `sha256`, and common `lockSha256`;
- `tag`, `packageVersion`, `registry: "https://registry.npmjs.org/"`, and `distTag` (`latest` for stable, `next` for prerelease; build metadata alone is stable);
- `h01Evidence`: the #890 owner assessment comment URL, not a preparation or blank-form link;
- `changedPaths`: exactly `package.json`, `package-lock.json`, `CHANGELOG.md`, and `CHANGELOG.ja.md` for #571.

The cited #890 comment must be authored by the repository owner on #890 and start with `CSF_H01_ASSESSED_V1` on its own line. Its JSON must bind `rcSource`/`rcSha256` to the assessed candidate, `finalSource`/`finalSha256`/`finalChangedPaths` to the specific final candidate, and record `en`, `ja`, and `finalDiffImpact` as `"assessed"`.

Set `evaluatorClass` to exactly one value for both languages. The verifier rejects missing or unknown values, rehearsals and duplicate keys within any object. It reports the owner's selection as `H01_EVALUATOR_CLASS=<class>` in the log and job summary.

- `ai` is available only for tag `v2.0.0` with `packageVersion` equal to `2.0.0`. The owner must review both AI walkthroughs on the assessed RC. Human comprehension and the ten-minute goal remain unmeasured. Track novice evaluation in #545.
- `novice` is for measured sessions by a novice who did not implement the candidate. Use `maintainer` for sessions performed by the owner or an implementer.

Review timing, first finding and evidence, assistance, input preservation and the final candidate's changes. The verifier checks the owner record and candidate identity. It cannot verify who performed the sessions. An automated test pass, empty form or Issue body cannot serve as the owner's assessment comment.

The RC-to-final verifier checks the actual file list and parsed package/lock content. Only the package's own version may change in `package.json` and the root package versions in `package-lock.json`; dependencies, exports, scripts, workflow, source, and generated runtime changes fail even if their paths appear in an owner record. A product change requires a new RC with technical validation and H01 impact assessment. The RC and final commit, tree and tarball hashes normally differ after the version change and are separately bound to their own successful main runs.

The verifier compares that record with the tag checkout, `main` ancestry, both actual main CI runs, all mandatory final jobs, and the downloaded **RC and final** single-pack tarballs' bytes and locks. A new final candidate needs its own main run and an updated owner decision. Approval of the RC does **not** grant an unchanged hash to the versioned final candidate. Before approving the protected environment, its reviewer must inspect the #895 owner record and its cited H01/final-candidate evidence; GitHub pauses the job **before** these verification steps, so the reviewer cannot rely on their output at approval time. After approval, the workflow performs the machine checks and fails closed on a mismatch. A dispatch value, commit author text, or local review ALLOW is not that approval.

The eventual publish command targets the verified `candidate.tgz` path with `--ignore-scripts`, `--provenance`, the approved dist-tag, and the pinned npmjs registry. It does not invoke a second pack. The verifier checks package name/version in the tarball, rejects `publishConfig` and conflicting npm registry configuration, and the registry-facing commands pin `https://registry.npmjs.org/`. The postpublication step fetches from that same registry and compares the tarball SHA-256, including the already-published-version path, then checks provenance. No tag, npm publish, GitHub Release, or release workflow dispatch is part of this PR's validation.
