# 変更履歴

このプロジェクトの主な変更をこのファイルに記録します。

形式は [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) に基づき、
バージョン付け後は [Semantic Versioning](https://semver.org/lang/ja/) に従います。

---

## [Unreleased]

## [2.0.0]

### 1.4.0 からの移行

1. **複製した環境で始めます。** v1 ポリシーの原本、ロックファイル、ワークフローを保存し、Node.js 20.17.0 以降を使います。公開前は検証済みの 2.0.0 の tarball を使ってください。[クイックスタート](docs/quickstart.ja.md)の検証は旧候補 `2.0.0-rc.0` 専用で、今回の tarball は拒否されます。公開後は `cdn-security-framework@2.0.0` に固定します。
2. **ポリシーを移行します。** 継承先を含めて schema 2 が必要です。`./node_modules/.bin/cdn-security --version` が `2.0.0` を返すことを確認します。`./node_modules/.bin/cdn-security migrate --policy policy/security.yml --target aws`（または `--target cloudflare`）でプレビューし、[手動で判断する項目](docs/schema-migration.ja.md)を確認します。`--write` を加えると元のバイト列を新規の `.v1.bak` に保存します。従来の difficulty 5/6 は 1〜4 から明示的に選び直します。AWS は `csp_nonce: true`（オリジンでの nonce 管理か Cloudflare に移行）、`jwt`、`signed_url` を拒否します。キャッシュ参照前の認証を確保し、保護対象の古いキャッシュを無効化するまでアクセスを遮断してください。難易度の自動引き下げや保護の自動解除はありません。切り替え前に `node node_modules/cdn-security-framework/scripts/policy-lint.js policy/security.yml` を実行し、対象環境向けにビルドします。
3. **契約を確認します。** 必要に応じて `openapi inspect` を実行し、`openapi generate-policy` が別に作成した候補を確認して、既存ポリシーに対して `contract diff` を実行します。[指摘](docs/finding-reference.ja.md)を確認し、必要な場合に限り別ファイルで期限付きの例外を定義します。終了コードは 0 がしきい値未満、1 がしきい値以上、2 が入力・設定不正、3 が予期しない失敗です。[GitHub Actions のチェック](docs/ci-integration.ja.md)を試してから `--fail-on error` で必須にします。SARIF は通常は成果物として保存し、コードスキャンへの送信時のみ信頼できるジョブに `security-events: write` を付与します。
4. **元に戻す場合**は、従来のワークフローとレポート読取処理を復元し、隔離環境で `cdn-security-framework@1.4.0` に固定して保存済みの v1 原本を戻します。旧版の Cloudflare ビルドには `esbuild@0.28.0` も必要です。デプロイ前に保護を再確認してください。自動逆変換はありません。

### 既知の制約

- [公開 API](docs/programmatic-api.ja.md) は 1.4.0 の公開パス 6 件を維持し、12 件を追加します。Security IR、Finding、Contract Diff レポートのスキーマは Policy schema 2 と独立してバージョン 1 を維持します。[信頼境界](docs/adr/0003-security-contract-trust-model.ja.md)と [OpenAPI 入力制限](docs/openapi-threat-model.ja.md)を確認してください。宣言やローカル検査だけでは本番の挙動やプロバイダー間の同等性を確認できません。ポリシーの自動適用・デプロイはありません。
- NestJS の Source 解析は**実験的な API** です。Source 対応の標準 CLI は 2.1 で計画中です。内部のモデルや HTTP 検査は実環境での強制を証明しません。ポリシー合成やエディター連携は 2.0.0 の範囲外です。[ロードマップ](docs/ROADMAP.ja.md)も参照してください。

### Upgrade notes

- `doctor` と `runDoctor` で入力ポリシーへの上書きを防ぎ、安全にレポートを保存できない場合は終了コード1を返します。保存が不要なら `--no-report` または `reportPath: null` を指定してください。TypeScript の公開型にも `outDir` を追加しました。[#1024](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024)

- **Cloudflare WAF: 非ASCIIのUser-Agent literalでbuildが止まります。** 通常・Free両方のCloudflare WAF生成で、非ASCIIを含む `ua_contains` literalは `CLOUDFLARE_WAF_UNKNOWN: UA_UNICODE_CASE_UNSUPPORTED`、control文字を含むliteralは `CLOUDFLARE_WAF_UNKNOWN: UA_LITERAL_ENCODING_UNSUPPORTED` で失敗します。理由: [Cloudflareの`lower()`](https://developers.cloudflare.com/ruleset-engine/rules-language/functions/#lower)はASCIIだけを変換するため、compilerは大文字小文字変換前の元literalを確認し、UnicodeからASCIIになる場合も拒否します。1.4.0でbuildできた非ASCIIの `ua_contains` を含むpolicyは、Cloudflare buildで失敗するようになります。ASCIIのliteralを使ってください。printable ASCIIのliteralは、両modeでCloudflareのquoted-string規則に従いdouble quoteとbackslashをescapeします。Terraform template markerの扱いはmodeで異なります。通常modeはTerraform JSONでliteralとして保持し（`${` → `$${`、`%{` → `%%{`）、明示Free mode（`--cloudflare-free`）は `${` または `%{` を含む出力式を `EXPRESSION_TEMPLATE_UNSUPPORTED` で拒否します。[architecture](docs/architecture.ja.md)を参照。[#1153](https://github.com/albert-einshutoin/cdn-security-framework/pull/1153) [#1143](https://github.com/albert-einshutoin/cdn-security-framework/pull/1143) [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141)
- **`doctor` に `dist_infra_writable` 検査を追加。** 既定では `dist/edge/` と `dist/infra/` を順に検査し、作成したディレクトリは残します。既定の `dist/infra/` を作成できない場合や、そこで検査ファイルを開けない場合は、WARN と `--out-dir` の案内を表示します。ほかに失敗がなければ終了コードは 0 です。`--strict` では警告も失敗になります。別の出力先を使う場合は `build` と同じ `--out-dir <dir>` を指定してください。明示した出力先の `edge/` または `infra/` が使えない場合は失敗します。検査ファイル名の衝突、書き込み、削除のエラーは常に失敗（終了コード 1）です。 [#1154](https://github.com/albert-einshutoin/cdn-security-framework/pull/1154) [#1181](https://github.com/albert-einshutoin/cdn-security-framework/pull/1181)
- `analyze` はJSONL recordを検証して入力診断を返し、部分的・不正・空の入力ではexit 1になります。[#1029](https://github.com/albert-einshutoin/cdn-security-framework/pull/1029)
- CLIは未対応のNode.jsを実行時に `ERR_CSF_UNSUPPORTED_NODE` で拒否します（`engines`: `>=20.17.0`）。[#1039](https://github.com/albert-einshutoin/cdn-security-framework/pull/1039)
- 以下の破壊的変更もupgrade時に対応が必要です: policy schema 2 [#1033](https://github.com/albert-einshutoin/cdn-security-framework/pull/1033)、Cloudflare WAF近似のfail-closed [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)、AWS `jwt` / `signed_url` の拒否 [#1017](https://github.com/albert-einshutoin/cdn-security-framework/pull/1017)、Cloudflare rate-limit profileの明示 [#1103](https://github.com/albert-einshutoin/cdn-security-framework/pull/1103)、Cloudflare v1 rate-limit移行での手動判断 [#1104](https://github.com/albert-einshutoin/cdn-security-framework/pull/1104)。

### Added

- `openapi inspect` がOpenAPI文書のsecurity関連surfaceを報告します（`openapi-inspection-v1` schema）。[#380](https://github.com/albert-einshutoin/cdn-security-framework/pull/380)
- `openapi generate-policy` は既存fileを壊さずに候補policyとmetadata sidecarを書き出します。上書きには `--force` が必要です。[#383](https://github.com/albert-einshutoin/cdn-security-framework/pull/383)
- `contract diff` がOpenAPI・policy・target capabilityをAllowed Surfaceと比較し、`text`、`json`、`sarif`（SARIF 2.1.0）、`github-summary` で報告します。終了コードは `--fail-on error|warning|never` で制御します。[#369](https://github.com/albert-einshutoin/cdn-security-framework/pull/369) [#371](https://github.com/albert-einshutoin/cdn-security-framework/pull/371) [#385](https://github.com/albert-einshutoin/cdn-security-framework/pull/385) [#386](https://github.com/albert-einshutoin/cdn-security-framework/pull/386) [#387](https://github.com/albert-einshutoin/cdn-security-framework/pull/387) [#389](https://github.com/albert-einshutoin/cdn-security-framework/pull/389) [#390](https://github.com/albert-einshutoin/cdn-security-framework/pull/390) [#391](https://github.com/albert-einshutoin/cdn-security-framework/pull/391) [#1000](https://github.com/albert-einshutoin/cdn-security-framework/pull/1000) [#1001](https://github.com/albert-einshutoin/cdn-security-framework/pull/1001) [#1002](https://github.com/albert-einshutoin/cdn-security-framework/pull/1002)
- 管理されたfinding例外（`contract diff --exceptions`）はowner・理由・期限を必須とします。[#388](https://github.com/albert-einshutoin/cdn-security-framework/pull/388)
- package export subpath `./contract`、`./contract/security-ir`、`./openapi`、`./recommendation`、`./source-analysis`、`./source/nestjs` と、これらのreportのJSON schema。[#371](https://github.com/albert-einshutoin/cdn-security-framework/pull/371) [#373](https://github.com/albert-einshutoin/cdn-security-framework/pull/373) [#377](https://github.com/albert-einshutoin/cdn-security-framework/pull/377) [#396](https://github.com/albert-einshutoin/cdn-security-framework/pull/396)
- `readiness --fail-on-weak-waf-baseline` と `firewall.waf.logging.missing` finding。[#160](https://github.com/albert-einshutoin/cdn-security-framework/pull/160)
- readiness reportに読み取り専用の `wafRecommendations`。[#161](https://github.com/albert-einshutoin/cdn-security-framework/pull/161)
- `visualize --format mermaid|html`。[#163](https://github.com/albert-einshutoin/cdn-security-framework/pull/163)
- fixtureをpolicyに対して評価する `playground`（`--fixture`、`--target all`、`--json`）。[#165](https://github.com/albert-einshutoin/cdn-security-framework/pull/165)
- semantic policy review用の `diff --semantic --baseline --json`。[#164](https://github.com/albert-einshutoin/cdn-security-framework/pull/164) [#166](https://github.com/albert-einshutoin/cdn-security-framework/pull/166)
- policy file向けの `yaml-language-server` schema hint。[#171](https://github.com/albert-einshutoin/cdn-security-framework/pull/171) [#208](https://github.com/albert-einshutoin/cdn-security-framework/pull/208)
- `extends` によるpolicy継承とoverlay: objectはdeep merge、配列は親→子の順に連結します。[#172](https://github.com/albert-einshutoin/cdn-security-framework/pull/172)
- `analyze` がmonitor JSONLを集計します（`--min-count` 既定5、`--top` 既定20、`--json`）。既定mode用の合成sample（`sample-monitor.jsonl`）を同梱。[#174](https://github.com/albert-einshutoin/cdn-security-framework/pull/174) [#1156](https://github.com/albert-einshutoin/cdn-security-framework/pull/1156)
- `observability.sample_rate`（既定0）による決定論的なallowログsampling。[#259](https://github.com/albert-einshutoin/cdn-security-framework/pull/259)

### Added (opt-in, experimental)

- `advisory check` が `package.json` / `package-lock.json` を読みNext.jsのadvisoryを報告します。影響を受けるself-hosted Next.jsには `request.block.header_present: [x-middleware-subrequest]`（CVE-2025-29927）を候補として提示します。追加の5件は診断のみです（`nextjs-advisory-v2` catalog）。[#1121](https://github.com/albert-einshutoin/cdn-security-framework/pull/1121) [#1126](https://github.com/albert-einshutoin/cdn-security-framework/pull/1126)
- NestJSのsource解析（TypeScript loader、route、認証metadata）と、Source↔OpenAPI・Source↔Policyのdrift finding。[#392](https://github.com/albert-einshutoin/cdn-security-framework/pull/392) [#394](https://github.com/albert-einshutoin/cdn-security-framework/pull/394) [#395](https://github.com/albert-einshutoin/cdn-security-framework/pull/395) [#396](https://github.com/albert-einshutoin/cdn-security-framework/pull/396) [#401](https://github.com/albert-einshutoin/cdn-security-framework/pull/401) [#402](https://github.com/albert-einshutoin/cdn-security-framework/pull/402) [#403](https://github.com/albert-einshutoin/cdn-security-framework/pull/403)
- Cloudflare Free preflight: `node scripts/compile-cloudflare-waf.js --cloudflare-free [--cloudflare-free-inventory <file>]` がFreeの上限（custom rule 5件、rate-limit rule 1件、ruleset 1件）を強制します。`--allow-waf-approximation` では回避できません。[#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141)
- Cloudflare Free static-site profile: `firewall.waf.cloudflare_static_site` と `policy/archetypes/cloudflare-free-static-site.yml`。`--cloudflare-free` が必要で、AWS・Worker targetと `readiness` は拒否します。[#1147](https://github.com/albert-einshutoin/cdn-security-framework/pull/1147)
- 合成Cloudflare event JSONL向けの `analyze --format cloudflare-events`（上限1 MiB、1行8 KiB、1,000 event。部分的またはUNKNOWNの入力はexit 1）と、同梱の合成sample。[#1151](https://github.com/albert-einshutoin/cdn-security-framework/pull/1151)
- `node scripts/auth-cache-regression.js <repo-root> <base> <head> <bundle>`: 内部opt-inのauth/cache model回帰gate（exit 0 PASS、1 VIOLATEDまたはUNKNOWN、2 Error。Gitの `--no-lazy-fetch` が必要）。product CIには組み込んでいません。[#1122](https://github.com/albert-einshutoin/cdn-security-framework/pull/1122) [#1157](https://github.com/albert-einshutoin/cdn-security-framework/pull/1157) [#1158](https://github.com/albert-einshutoin/cdn-security-framework/pull/1158)
- 内部auth/cacheモデルの対応サブセット表（`docs/auth-cache-supported-subset.ja.md`、EN/JA）：Supported・Partial・UNKNOWN・Error・モデル外の構成要素を一覧し、出荷済みモデルとの一致をdrift testで検査します。公開APIと実行時の動作は変わりません。[#1185](https://github.com/albert-einshutoin/cdn-security-framework/pull/1185)
- 保存済みCloudflare deployment・eventの内部比較（deployment fixture receipt、phase別WAF設定比較: MATCHED / DIFFERENT / UNKNOWN）。公開CLIやschemaはありません。[#1139](https://github.com/albert-einshutoin/cdn-security-framework/pull/1139) [#1149](https://github.com/albert-einshutoin/cdn-security-framework/pull/1149)
- 開発用の任意チェック `npm run benchmark:edge:check` で、ローカルの workerd の処理時間を基準環境の予算と比較し、拒否対象の応答とオリジンへの未到達を確認します。[計測記録](docs/benchmarks/cloudflare-edge-pilot.ja.md)では、workerd のバージョンが異なる再計測と、リクエストごとの CPU データが不完全な実環境の計測はともに **INCONCLUSIVE** です。 [#1187](https://github.com/albert-einshutoin/cdn-security-framework/pull/1187) [#1188](https://github.com/albert-einshutoin/cdn-security-framework/pull/1188) [#1196](https://github.com/albert-einshutoin/cdn-security-framework/pull/1196)

### Changed

- **破壊的変更:** Policy schema2をcanonicalとし、v1は明示migration adapterだけで受理します。既定previewで設定を保持し、difficulty5/6・AWS未対応auth/nonceは手動判断を要求。保存時は原本bytesのbackupを必須にします。[移行・rollback](docs/schema-migration.ja.md)。[#1033](https://github.com/albert-einshutoin/cdn-security-framework/pull/1033) [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- パス正規化の既定を secure-by-default に変更（slash 圧縮・dot 解決・認証の大文字小文字無視・曖昧エンコード拒否）。明示的な `false` で無効化可能。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Cloudflare WAF の近似/未対応マッピングは既定で fail-closed。調査用途は `--allow-waf-approximation`。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- runtime依存: `js-yaml` 5 [#223](https://github.com/albert-einshutoin/cdn-security-framework/pull/223)、`esbuild` [#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)、`typescript` [#396](https://github.com/albert-einshutoin/cdn-security-framework/pull/396)、`@types/node` [#1010](https://github.com/albert-einshutoin/cdn-security-framework/pull/1010)、`semver` [#1121](https://github.com/albert-einshutoin/cdn-security-framework/pull/1121)。
- 生成edge handler、GraphQL走査、path処理、compiler起動の処理量を削減。[#1106](https://github.com/albert-einshutoin/cdn-security-framework/pull/1106) [#1107](https://github.com/albert-einshutoin/cdn-security-framework/pull/1107) [#1108](https://github.com/albert-einshutoin/cdn-security-framework/pull/1108) [#1109](https://github.com/albert-einshutoin/cdn-security-framework/pull/1109) [#1110](https://github.com/albert-einshutoin/cdn-security-framework/pull/1110) [#1111](https://github.com/albert-einshutoin/cdn-security-framework/pull/1111)
- CIはjob間で単一のpacked artifactを検証してrelease承認をそれに結び付け、native Cloudflare HTTP/JWKSと生成artifact HTTPの回帰をgateします。[#1039](https://github.com/albert-einshutoin/cdn-security-framework/pull/1039) [#1049](https://github.com/albert-einshutoin/cdn-security-framework/pull/1049) [#1112](https://github.com/albert-einshutoin/cdn-security-framework/pull/1112) [#1124](https://github.com/albert-einshutoin/cdn-security-framework/pull/1124)
- policy例付きのEN/JA security-controls文書。[#1155](https://github.com/albert-einshutoin/cdn-security-framework/pull/1155)
- EN/JAのOpenAPI policy候補文書に採用したNext.js advisory範囲を記載。CVE-2025-29927のguardと`advisory check`はexperimental・opt-inで、入力はnpmの単一applicationのみ、安定版`next`に解決される有効な入力について`nextjs-advisory-v2`の6 IDをローカルでguard（`mitigation-generated`）/ `unknown` / `upgrade-required` / `not-applicable` / `not-affected-version`に分類し、防御率（%）は記載しません。[#1183](https://github.com/albert-einshutoin/cdn-security-framework/pull/1183)

### Security

- 最適化後の CloudFront Functions 10 KiB 制限を強制し、secret を含み得る AWS edge code を workflow artifact に upload しないよう変更。[#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)
- Lambda@Edge がカスタム環境変数を使えないため、origin auth の credential を build 時に埋め込むよう修正。[#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258) [#1017](https://github.com/albert-einshutoin/cdn-security-framework/pull/1017)
- **破壊的変更:** CloudFrontのcache hitではorigin-request認証が省略されるため、AWSの `jwt` / `signed_url` buildを拒否。readiness・capability・Allowed Surfaceにも制限を反映。Cloudflare認証とAWSのstatic/basic認証は引き続き対応。[移行手順](docs/auth.ja.md#awsの認証対応範囲と移行)を参照。[#1017](https://github.com/albert-einshutoin/cdn-security-framework/pull/1017)
- AWS の未対応 CSP nonce を拒否し、Cloudflare は暗号学的 nonce を origin 描画前に渡すとともに response DLP の本文読取量を制限。[#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)
- 認証ゲートのパス表記ゆれ迂回（`//admin`、`/Admin`、`/%61dmin`、matrix、`/./admin` 等）を AWS/Cloudflare 双方で封鎖。`%2f`/`%5c` と危険な二重エンコードは認証前に 400。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094) [#1101](https://github.com/albert-einshutoin/cdn-security-framework/pull/1101)
- Cloudflare rate-limit Terraformに必須`cf.colo.id`を付与。mitigation 10秒だけでは300秒計測をFree適合と扱いません。[#1103](https://github.com/albert-einshutoin/cdn-security-framework/pull/1103)
- Breaking: Cloudflare rate-limitは`free`/`business`の明示指定が必要です。Freeは10秒・閾値を明示し合計1ルール、Businessは既存300秒の既定と合計5ルールまで。IP/block/単純path式だけに限定し、未対応設定は近似許可でもbuild/API/直接compilerで拒否。AWSは300秒を維持。[rate-limitプロファイル](docs/cloudflare-waf-parity.ja.md#cloudflare-rate-limit-の設定プロファイル)を参照。[#1103](https://github.com/albert-einshutoin/cdn-security-framework/pull/1103)
- Cloudflareのv1 rate-limit移行はプラン・期間・閾値の手動判断へ保存前に止め、v2のtarget指定noopにも同じvalidatorを適用します。AWS rateは保持。[#1104](https://github.com/albert-einshutoin/cdn-security-framework/pull/1104)
- AWS edgeの書き込みで、一時file（staging）は排他的作成かつ0600、成果物は0600で作成し、捕捉した失敗ではowned tmpだけcleanup。write/descriptor/cleanup失敗を秘密値なしの診断で返します。ファイル単位で、複数file transactionやcrash cleanupは保証しません。[#1105](https://github.com/albert-einshutoin/cdn-security-framework/pull/1105)
- Cloudflare JWT の未知 `kid` 処理で JWKS キャッシュを先消ししないよう変更。各JWKS URLはisolateごとに5秒間で最大2回まで再取得し、実行中fetchの共有、fetch/本文2秒の期限、redirect拒否、URL単位のネガティブキャッシュを適用します。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094) [#1101](https://github.com/albert-einshutoin/cdn-security-framework/pull/1101)
- `analyze` の出力で機密値をredactします。[#1025](https://github.com/albert-einshutoin/cdn-security-framework/pull/1025)
- 通常modeの生成Terraform JSONで `${` と `%{` をescapeし、policy文字列がtemplate補間にならないようにしました。明示Free modeでは代わりに拒否します（Upgrade notes参照）。[#1143](https://github.com/albert-einshutoin/cdn-security-framework/pull/1143) [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141)
- 依存関係のsecurity修正（`fast-uri`、`source-map-js`、criticalな `npm audit` 指摘）。[#1014](https://github.com/albert-einshutoin/cdn-security-framework/pull/1014) [#1093](https://github.com/albert-einshutoin/cdn-security-framework/pull/1093) [#1166](https://github.com/albert-einshutoin/cdn-security-framework/pull/1166)
- 2.0.0 の日英導入評価に限り、オーナーが確認したAI評価を `CSF_H01_ASSESSED_V1` の `evaluatorClass=ai` として受理します。人間の理解度と10分目標は未測定です。実測用の `novice` と `maintainer` を維持し、区分の欠落・未知の値・同一オブジェクト内の重複キーを拒否します。公開承認は別途必要です。[#895](https://github.com/albert-einshutoin/cdn-security-framework/issues/895)
- npmリリースはowner専用の `release-request.yml` から要求し、`GITHUB_TOKEN` で `release-npm.yml` をdispatchします。tagのpushではリリースは開始しません。`release-npm.yml` は `github.actor` と `github.triggering_actor` が `main` 上の `github-actions[bot]` でない限り `publish` jobをskipし、最初のstepも失敗させるため、直接起動や人間による再実行は `npm-release` の承認を求めません。unit testは`.github/`配下の他のYAMLにある既知の5つのdispatchパターンを検出しますが、YAMLから呼ぶscriptやactionは検査しないため、他のdispatcherを追加しない運用を前提とします。`npm-release` jobを承認する人間は1人です。release verifierは、environmentが `can_admins_bypass: false` を報告しない限りfail closedで停止します。[#1186](https://github.com/albert-einshutoin/cdn-security-framework/pull/1186)

### Fixed

- npm package に `esbuild` を同梱し、Commander を Node 20 対応へ揃え、template replacement token を保持し、`wrangler.toml` を生成して deployment tool を固定。[#258](https://github.com/albert-einshutoin/cdn-security-framework/pull/258)
- CloudFront Function の atomic write: サイズ超過失敗時に未最小化の秘密入りファイルが `dist/` に残らないよう修正。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- Cloudflare guided init が AWS 専用の `scope: REGIONAL` や hygiene lint を出さないよう修正。AWS BotControl の hygiene 警告は AWS WAF だけに限定。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- レガシー `(?i)\.{2}/` が裸の `..` に展開され `release-1..2.txt` を誤検知する問題を修正。[#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- `npm audit` の high（`source-map-js`）を解消し `test:ci` 先頭が通るように修正。[#1093](https://github.com/albert-einshutoin/cdn-security-framework/pull/1093) [#1094](https://github.com/albert-einshutoin/cdn-security-framework/pull/1094)
- `readiness --report` が入力policyを上書きしないよう修正。[#1032](https://github.com/albert-einshutoin/cdn-security-framework/pull/1032)
- AWS monitorが認証境界を維持したまま解析不能な応答を扱うよう修正。[#1128](https://github.com/albert-einshutoin/cdn-security-framework/pull/1128)
- `contract diff` が共有drift比較にpolicyのcase設定を反映し、Allowed Surfaceはcase flagの明示を必須にしました。[#1130](https://github.com/albert-einshutoin/cdn-security-framework/pull/1130)
- ポリシーlint（`scripts/policy-lint.js`）が `scope` 省略時もWAF managed-rule警告を維持するよう修正。[#1132](https://github.com/albert-einshutoin/cdn-security-framework/pull/1132)
- 開発用の Edge ベンチマークで CPU 計測値をクライアントのリクエスト ID 集合と照合し、計測値に欠落があれば `UNKNOWN` を返すようにしました。 [#1184](https://github.com/albert-einshutoin/cdn-security-framework/pull/1184)

## [1.4.0] - 2026-06-07

### セキュリティ

- origin に結び付いたリクエスト署名のため、HMAC origin 認証に対応。
- JavaScript challenge、GraphQL の深さ・複雑度ガード、response DLP ガードの edge security primitive を追加。
- JWT/JWKS の挙動を強化（HS256 secret の fail-closed 処理、RS256 JWK の `alg` 処理、JWKS の耐障害性）。
- 正規化で元の入力形が失われる前に、エンコード済み traversal、CRLF の兆候、header の複数値、query の object 値、CloudFront の cookie map を検査する raw request anomaly check を追加。
- `Vary: Origin` の扱いにより CORS レスポンスの挙動を厳格化。

### 追加

- guided `init` wizard、deployment workflow template、production readiness report を追加。
- target capability report と、代表的な deployment archetype 向けの policy recipe 文書を追加。
- ローカル CI/test helper の coverage、CODEOWNERS の設定、security baseline の release check を追加。

### 変更

- npm 依存関係を更新し、ローカル build/test に必要な secret の前提を文書化。
- OSS 利用者向けに source と生成 artifact の境界を明確化。

### 修正

- body-hash の扱いと CloudFront request-anomaly の event 形状について、merge 後レビューの指摘に対応。

## [1.3.0] - 2026-05-01

### 追加

- `emit-waf --format cloudformation` で AWS CloudFormation WAFv2 出力に対応。
- ポリシー作成 DX として `explain`、`diff`、`doctor --strict` を追加。
- コンパイラの設定注入を構造化し、テンプレートマーカーの欠落や重複を検知できる共通 helper を追加。
- compiler を parser / validator / emitter の phase module に分割し、programmatic API の裏側で利用する構成にした。
- `src/types/policy.d.ts` の schema 由来型生成と drift check を追加。
- 注入後 AST 検証と template injection contract のドキュメントを追加。
- compiler phase の strict typecheck と、CI report 対応の初期 Vitest contract test suite を追加。
- 将来の plugin-safe emitter path に向けた ADR 0001 と isolated esbuild virtual-module prototype を追加。

## [1.2.0] - 2026-04-29

### セキュリティ

- 署名付き URL の検証を、パスと期限だけでなく正規化済みクエリ文字列全体にバインドするようにした。署名後に未署名の selector パラメータを追加する改ざんは、AWS Lambda@Edge / Cloudflare Workers の双方で拒否される。
- Cloudflare Workers の認証失敗レスポンス本文を汎用化した。詳細な `block_reason` は構造化ログに残しつつ、クライアントには詳細を漏らさない。
- プロダクトレビューで見つかった edge/runtime の挙動、fixture、package smoke の不整合を修正し、リリース前品質を強化。
- AWS CloudFront Functions で `response_headers.csp_nonce` が有効な場合、暗号学的 RNG が使えないため nonce 生成に関する警告を出すようにした。

### 追加

- 構造化された結果を返す `lib/` の programmatic API を追加し、CLI は公開 API 経由で処理する構成にした。
- AWS / Cloudflare の疑似 edge 挙動を検証する edge container attack harness を追加。
- Cloudflare WAF パリティの明示的な警告と、近似変換を失敗扱いにできる `--fail-on-waf-approximation` ガードレールを追加。
- runtime、Cloudflare integration、compiler unit、infra/WAF、fingerprint candidate、coverage、drift、package smoke のテストを拡充。

### 変更

- TypeScript ソース移行を完了し、public API、shared scripts、unit tests、CLI の各領域でより厳格な TypeScript チェックを有効化。
- Node.js engine の下限を `>=20.17.0` に更新。
- `inquirer` を v13 に更新し、CommonJS interop を調整。
- OSS リリース準備として package 内容とプロダクトドキュメントを整理。

### 修正

- package smoke と runtime fixture を生成物に合わせて修正。
- npm release workflow を冪等にした。

## [1.1.0] - 2026-04-23

### セキュリティ / 破壊的変更

- `request.block.path_patterns` を型付け: 従来のリテラル文字列配列（レガシー互換）に加え、`contains:` / `regex:` を持つオブジェクト形式を正式サポート。配列中に正規表現らしきエントリが混入した場合は、substring マッチへの暗黙フォールバックをせずビルド失敗とする。`strict` プロファイルはオブジェクト形式に移行済み。
- `static_token` / `basic_auth` ゲートはビルド時に対応する環境変数を必須化した。従来の `BUILD_TIME_INJECTION` サイレントフォールバックは廃止。環境変数未設定のままビルドすると失敗し、`--allow-placeholder-token` 指定時のみ `INSECURE_PLACEHOLDER__REBUILD_WITH_REAL_TOKEN` を明示的に埋め込み、警告を出力する。
- CloudFront Functions / Cloudflare Workers の `static_token` および `basic_auth` 照合を constant-time 比較に置き換え、タイミング攻撃耐性を確保。
- レガシーの `CFG.adminGate` 二重評価経路を削除。認証は `CFG.authGates` に一本化。
- `policy-lint` は `policy/schema.json` を ajv で強制するようになり、従来のクロスフィールド検証（JWT / 署名付き URL など）と併用する。
- **edge-auth マーカーのスプーフィング対策**: AWS CloudFront Functions ハンドラおよび Cloudflare Workers ハンドラの双方で、クライアントから送られてきた `x-edge-authenticated` ヘッダをリクエスト入口 / オリジン転送前に必ず剥ぎ取るようにした。従来はクライアントが未認証リクエストにこのヘッダを付与するだけで、下流が認証済みと誤認する余地があった。
- **`path_patterns.contains` の大文字小文字正規化**: `contains` エントリをビルド時に小文字化するようにした。ランタイム側は URI を `toLowerCase()` してから `includes()` で比較するため、ポリシーに `%2E%2E` のような大文字エントリを書いても絶対にマッチしない silent downgrade が発生していた。regex 拒否と同種の silent-downgrade を両形式で塞ぐ。
- **`auth_gate.header` の小文字化**: CloudFront Functions ではヘッダキーが小文字でしか見えないため、生成コードの `tokenHeaderName` を強制的に小文字化する。ポリシーで `header: X-Edge-Token` と書かれていた場合、従来は `req.headers[...]` のルックアップが常に undefined となり、正規リクエストまで拒否される不具合があった。
- **JWT alg 混同攻撃対策**: `verifyJwtRS256` / `verifyJwtHS256`（AWS）および `verifyJwt`（Cloudflare）は、署名検証を走らせる前に JWT の `header.alg` をゲートごとのホワイトリストと照合するようにした。`alg=none` は常に拒否し、デフォルトではそのゲートに設定された `algorithm` のみを受け付ける。`auth_gate.allowed_algorithms: [...]` は、すべてのエントリが `auth_gate.algorithm` で選ばれる単一の verifier と一致する場合のみ受け付ける。`algorithm: RS256` + `allowed_algorithms: ["HS256"]` のように verifier が検証できないアルゴリズムを混ぜるとビルドを明示的にエラーで落とす（silent に誤った verifier に流れて全リクエストが認証失敗する事故を防ぐ）。従来は偽造された `alg=none` や、RS256 → HS256 への alg 差し替え（公開鍵を HMAC 秘密鍵として扱わせるクラシックな攻撃）で署名検証を迂回できる余地があった。
- **JWT clock skew 許容幅**: `exp` / `nbf` チェックで許容する時刻ずれを `auth_gate.clock_skew_sec` で設定可能にした（デフォルト 30 秒、0〜600 秒にクランプ）。従来は数秒のずれで有効トークンが境界上で弾かれる余地があった。
- **X-Forwarded-For スプーフィング対策**: CloudFront Functions、Lambda@Edge origin-request、Cloudflare Workers のいずれも、クライアント由来の `x-forwarded-for` ヘッダをデフォルトで剥ぎ取るようにした。実際のクライアント IP は CDN が付与するヘッダ（`cloudfront-viewer-address` / `cf-connecting-ip`）から取得できるため、入力値を信頼すると下流のレートリミット、IP allowlist、監査ログを汚染される。信頼できるリバースプロキシ配下で運用する場合は `request.trust_forwarded_for: true` で明示的にオプトインする。
- **Host ヘッダ allowlist（オプション）**: `request.allowed_hosts: [...]` により、エッジで Host ヘッダの allowlist を強制できる。完全一致および `*.example.com` の wildcard prefix をサポートし、大文字小文字を区別せず、ポート番号は無視する。未設定時は従来通り Host をチェックしない。

### 追加

- Edge と WAF の切り分けのための脅威モデル（`docs/threat-model.md`）と判断マトリクス（`docs/decision-matrix.md`）。
- ポリシープロファイル `policy/profiles/balanced.yml`。クイックスタートでは `cp policy/profiles/balanced.yml policy/base.yml` を使用。
- デプロイ例: `examples/aws-cloudfront/`, `examples/cloudflare/` と README（英語 + 日本語）。
- CONTRIBUTING.md, CODE_OF_CONDUCT.md、および `.github` の Issue/PR テンプレート。
- OSS 公開準備の監査: `docs/OSS-READINESS-AUDIT.ja.md`（日本語）。
- Lambda@Edge origin-request のランタイム対応を追加（JWT 認証: RS256/HS256、署名付き URL 検証、origin auth 注入）。
- `scripts/compile.js` の主要ロジック（`parsePathPatterns`, `regexesLiteralCode`, `getAuthGates`, `validateAuthGates`）に単体テストを追加。
- Cloudflare Workers で JWT（`HS256`/`RS256`）・署名付き URL・origin custom header 認証をポリシー生成で利用可能にした。
- コミット済み golden 生成物（`tests/golden/base/*`）とのドリフト検知（`npm run test:drift`）を追加し、CI に統合。
- `firewall.waf.ja3_fingerprints` から JA3 フィンガープリント WAF ブロックルールを生成する機能を追加。
- `firewall.waf.ja4_fingerprints` と `firewall.waf.fingerprint_action`（`count`/`block`）による JA4 対応と段階導入モードを追加。
- `scripts/fingerprint-candidates.js` を追加（WAF JSONL ログから JA3/JA4 候補を抽出）。
- `scripts/security-baseline-check.js` を追加し、`npm run test:security-baseline` として CI に統合。

### 変更

- README のリポジトリ構成を実態に合わせて更新（`base.yml`, `profiles/`, `docs/quickstart.md`, `examples/`）。
- クイックスタートの手順を既存パスに統一: `policy/base.yml`, `policy/profiles/balanced.yml`、デプロイは `runtimes/` または `examples/` を参照。
- 全ランタイムのコード・コメント（CloudFront Functions, Lambda@Edge, Cloudflare Workers）を英語に統一。
- ポリシー `policy/base.yml` のコメントおよび `.ja` ファイル: `.ja` ファイルにのみ日本語；それ以外のファイルとコードは英語のみ。
- CI の品質ゲートにコンパイラ単体テストを追加（policy lint / build / runtime test に加えて実行）。
- ランタイムテストに Cloudflare ターゲット検証を追加し、CI ゲートを runtime + unit + drift に拡張。

### 修正

- README から存在しないファイル（`base.yaml`, `threat-model.md`, `decision-matrix.md`、空の `examples/`）への参照を削除・修正。
- `package.json` のリポジトリ情報（`repository`, `homepage`, `bugs`）を実際の GitHub リポジトリに修正。

---

## [0.1.0] – 初回（テンプレート）

- CloudFront Functions: Viewer Request / Viewer Response。
- Lambda@Edge: Origin Request（テンプレート；JWT/署名は TODO）。
- Cloudflare Workers: 入口遮断・正規化・ヘッダー付与の fetch ハンドラ。
- ポリシー: `policy/base.yml`（人間が読める形式；コンパイラ導入まではランタイムは手動同期）。
- ドキュメント: README, architecture, quick start（英語 + 日本語）；SECURITY（英語 + 日本語）。

---

[Unreleased]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.4.0...v2.0.0
[1.4.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/albert-einshutoin/cdn-security-framework/compare/v1.0.0...v1.1.0
[0.1.0]: https://github.com/albert-einshutoin/cdn-security-framework/releases/tag/v0.1.0
