# CDN セキュリティフレームワーク

> **言語:** [English](./README.md) · 日本語

CDN Security Framework は、YAMLで記述したポリシーからAWS・Cloudflare向けのエッジコードとWAF設定を生成します。

## 公開版1.4.0を試す

Node.js 20.17.0以上とnpmを使って、静的サイト用のポリシーをビルドします。新しいディレクトリを作成できたときだけ処理が進むので、既存プロジェクトのポリシーはそのまま残ります。

```bash
mkdir cdn-security-1.4-demo && (
  set -e
  cd cdn-security-1.4-demo
  npm init -y
  npm install --save-dev --save-exact cdn-security-framework@1.4.0
  ./node_modules/.bin/cdn-security init --platform aws --archetype spa-static-site
  ./node_modules/.bin/cdn-security build --target aws
)
```

`cdn-security-1.4-demo/` の中で、入力したスキーマ1の `policy/security.yml` と、生成された `dist/edge/viewer-request.js`、`dist/infra/waf-rules.tf.json` を見比べてください。ビルドはローカルで完結します。同じディレクトリで再び `init` を実行すると、既存ポリシーを検出して停止します。

## 2.0候補版で、CDNが拒否するAPI操作を見つける

注文APIの `GET /orders` に `POST /orders` を追加したのに、CDNのポリシーが `GET` だけを許可している例です。[2.0.0-rc.0のソース](https://github.com/albert-einshutoin/cdn-security-framework/tree/98009478bc349e9d64132c1c0909bb66890d035a)を取得し、リポジトリのルートから実行してください。この未公開候補版はポリシースキーマ2を使います。候補版のtarballを受け取った場合は[パッケージの検証手順](docs/quickstart.ja.md)を参照してください。

```bash
npm ci
demo_dir=$(mktemp -d)
cp examples/github-actions/fixtures/policy.yml "${demo_dir:?}/policy.yml"
cat > "$demo_dir/openapi.yml" <<'YAML'
openapi: 3.1.0
info: {title: Orders, version: 1.0.0}
security: []
paths:
  /orders:
    get:  {responses: {'200': {description: OK}}}
    post: {responses: {'201': {description: Created}}}
YAML

check_orders() {
  node bin/cli.js contract diff --workspace-root "$demo_dir" --target aws \
    --openapi "$demo_dir/openapi.yml" --policy "$1" --fail-on error
}
check_orders "$demo_dir/policy.yml"
```

終了コードは **1**。CLIは `ERROR SC-EXPOSURE-002 [deterministic] POST /orders Declared operation blocked by Policy` と表示し、ポリシーの `/request/allow_methods` を指します。この例のAPIは1パスだけなので、新しい操作を許可するためにポリシー全体の許可メソッドに `POST` を加えます。同じシェルで同じOpenAPIファイルと再比較します。

```bash
sed 's/allow_methods: \[GET\]/allow_methods: [GET, POST]/' \
  "$demo_dir/policy.yml" > "$demo_dir/reviewed.yml"
check_orders "$demo_dir/reviewed.yml"
```

修正後は終了コード **0**、出力は `Summary: total=0 error=0 warning=0 info=0 suppressed=0` です。メソッドの不一致は解消し、レポートには比較対象外・判定不能の7項目が引き続き表示されます。

## プロダクト境界とリリース状態

**CDN Security Framework** は **Application-aware Edge Security Compiler** です。
アプリケーションが宣言した意図とレビュー済みの security policy を、provider
別の Edge / WAF artifact に変換します。CDN、WAF、bot-management service、
アプリケーションの認証認可層そのものを再実装するものではありません。

プロダクトの流れは **Generate → Diff → Review → Apply** です。対応済み入力では
deterministic finding を優先し、未対応または比較不能な部分は推測せず報告します。
OpenAPI、source analysis、policy、runtime evidence は別々の Truth であり、どれか
1つが他の証明になるわけではありません。

公開済みは **1.4.0 / Policy schema 1**。2026-10-26に照合したmain `31975ebcf9862ba040905c1a693fe17714b5a5fd`の技術基準は、明示migrationを持つ**未公開2.0.0-rc.0 / Policy schema 2**です。[候補の証拠](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024)。H01 EN/JAは未実施で、RC GOと公開は未達です。

### Capability status

この表には、上記の技術基準を確認した後に main に加わった未公開の機能も含みます。

| Capability | Status | Interface | Limit |
| --- | --- | --- | --- |
| OpenAPI inspect | Implemented | CLI/API | local refs only |
| OpenAPI policy candidate | Implemented | CLI/API | review-only; never auto-applied |
| OpenAPI↔Policy drift | Implemented | CLI/JSON/SARIF/GHA | no source needed |
| NestJS Source Analyzer core | Experimental/Implemented core | Programmatic | no app execution; metadata is not enforcement proof |
| Source-aware contract diff CLI | Planned v2.1 | — | — |
| Next.js advisory guard and diagnostics | Experimental / opt-in | Policy candidate and `advisory check` | guard for CVE-2025-29927 only, diagnostics for five other catalog entries |
| Cloudflare Free preflight | Experimental / opt-in | `compile-cloudflare-waf.js --cloudflare-free` | local limits and optional saved inventory only |
| Cloudflare Free static-site profile | Experimental / opt-in | `firewall.waf.cloudflare_static_site` | WAF only, requires `--cloudflare-free` |
| Cloudflare event review | Experimental / opt-in | `analyze --format cloudflare-events` | synthetic JSONL only, no automatic changes |
| Build output checks | Implemented | `doctor --out-dir <dir>` | checks both `edge/` and `infra/` under the selected directory |
| Auth/cache model verification (#1119) | Implemented bounded core | Internal harness | model-only; no deployed authentication proof |
| Auth/cache regression gate | Experimental / opt-in | Internal `scripts/auth-cache-regression.js` | compares AWS and Cloudflare model inputs at two commits outside product CI |
| Cloudflare artifact HTTP verification (#1123) | Implemented local MVP | Internal native HTTP harness | bound artifact/runtime; no live Cloud or AWS cache proof |
| Saved deployment evidence | Internal / experimental | Artifact receipts and Cloudflare WAF comparison | saved fixtures only, no live verification |
| Local Edge benchmark | Opt-in / development only | `npm run benchmark:edge:check` | local workerd timings and deny responses only |
| Runtime / Deployment Evidence (#534) | Planned beyond local and saved evidence | — | Phase B; release version not adopted |
| Policy Composition / Regression Guard (#536) | Planned | — | Phase D; release version not adopted |
| LSP/VS Code (#539) | Optional after GA | — | release version not adopted |

有界verifierはmain実装済み・未公開で、親Phase Epic全体の完了ではありません。`dev/2.1-source-aware`のSource-aware統合はmainの標準CLIと別です。[#1119](https://github.com/albert-einshutoin/cdn-security-framework/issues/1119)、[#1123](https://github.com/albert-einshutoin/cdn-security-framework/issues/1123)、[採用順](docs/ROADMAP.ja.md#4-version-release-train)を参照してください。

実行可能な導入手順は [OpenAPI 導入ガイド](docs/openapi-integration.ja.md)、
[NestJS Source Analysis](docs/source-analysis-nestjs.ja.md)、
[CLI リファレンス](docs/cli.ja.md)、[プログラマティック API](docs/programmatic-api.ja.md)
を参照してください。[Version roadmap](./docs/ROADMAP.ja.md) が release status の正本です。

生成 artifact が完全に安全であること、Guard や Analyzer の結果が runtime の
enforcement を証明すること、未対応 provider の control が利用できることは主張しません。
candidate と provider capability finding は適用前にレビューしてください。

---

## なぜこのフレームワークが必要か

多くの CDN セキュリティは、以下のような問題を抱えがちです。

* 各プロジェクトで **同じような Edge ルールを毎回手書き**している
* CloudFront / Cloudflare ごとに **設計が分断**されている
* 「WAF と Edge Functions の責務分離」が曖昧
* 人によって **セキュリティの初期品質に差**が出る

本フレームワークは、これらを **"ポリシー駆動" + "ランタイム分離"** で解決します。

---

## 設計思想（重要）

### 1. Edge は「侵入させない最前線」

* Origin やアプリに到達する前に **攻撃面を削る**
* 明らかな異常は **即時ブロック**
* 正規化・不要要素除去で **事故を防ぐ**

### 2. ルールは「宣言的（Policy）」に書く

* CDN 固有コードを直接編集しない
* まず **人が読めるポリシー**を書く
* それを各 CDN ランタイムに変換する

### 3. WAF と競合しない

* **Functions / Workers**

  * 正規化、軽量遮断、ヘッダー付与
* **WAF**

  * レート制限、OWASP、Bot、CAPTCHA

> Edge Functions は「前段フィルタ」、WAF は「本命防御」

---

## 対応 CDN / Edge ランタイム

| プラットフォーム             | 対応内容                      |
| -------------------- | ------------------------- |
| AWS CloudFront       | Behavior / Policy 設計      |
| CloudFront Functions | Viewer Request / Response |
| AWS Lambda@Edge      | Origin Request / Response |
| Cloudflare           | CDN / Security Rules      |
| Cloudflare Workers   | Fetch Handler             |

---

## 生成Edgeの性能：Cloudflareでの予備計測

**2026-10-16のCloudflare Workers Freeでの予備計測**では、通常転送、正規表現256件・約8KiBパス、GraphQL 64KiB、HMAC本文署名1MiB、RS256/JWKS認証の5ケースで、CPU p95のログ集計表示が **1〜5ms** でした。クライアント要求を8,809件開始し、完了した測定区間6,500件の応答時間を保存しました。

CPUの値は起動・ウォームアップ等を含むpilot全体の集計で、有効CPUサンプル数と元データの分解能は未確認です。クライアント応答時間のサンプルとは母集団が異なります。no-opの1MiB本文処理で**検証用gateway**がFreeのCPU上限に達して停止し、予定した3周は未完了です。資格判定は **INCONCLUSIVE**、本番SLO・回帰判定閾値は未確定です。

開発用の[ローカル計測](docs/benchmarks/cloudflare-edge-pilot.ja.md)では、workerd のバージョンが基準環境と異なり、再計測の判定は **INCONCLUSIVE** でした。実環境の CPU 計測もリクエストごとのデータが揃っていません。

詳細は[結果・測定条件・正式ベンチマークに必要な条件](docs/benchmarks/cloudflare-edge-pilot.ja.md)と[集計データ](docs/benchmarks/cloudflare-edge-pilot.json)を参照してください。特定バージョンでの観測であり、全ポリシー・全要求・全Edge環境の速度保証は行いません。

---

## リポジトリ構成

```
  README.md
  src/
    bin/cli.ts             # CLI の TypeScript ソース
    scripts/               # compiler / test / tool の TypeScript ソース
    lib/                   # public library API の TypeScript ソース
  bin/                    # 生成 package artifact。編集・commitしない
    cli.js                 # 生成 CLI エントリ (npx cdn-security)
  docs/
    quickstart.md
    policy-runtime-sync.md
  policy/
    security.yml / base.yml
    profiles/
  scripts/                # src/scripts/*.ts から生成。編集・commitしない
    compile.js
    compile-cloudflare.js
    compile-infra.js
    policy-lint.js
    runtime-tests.js
    cloudflare-runtime-tests.js
    compile-unit-tests.js
    infra-unit-tests.js
    check-drift.js
  templates/               # 内部用: build が dist/edge/ を生成する際に参照
    aws/
  dist/
    edge/                  # 生成物: ここをデプロイ (viewer-request.js, viewer-response.js, origin-request.js)
    infra/                 # 生成 WAF IaC: Terraform JSON と任意の CloudFormation
  runtimes/                # レガシー・参照用。デプロイは dist/edge/ から
  examples/
```

package code の正となるソースは `src/**/*.ts` です。root 配下の JavaScript と `.d.ts` は CI と npm package 作成時に `npm run build:ts` が生成する artifact で、編集・commit 対象のソースではありません。`templates/` 配下の runtime template は手書きで、deploy 可能な `dist/edge/` 出力を生成するために使われます。

Terraform / CloudFormation / CDK / WAF の利用例は [IaC 連携](docs/iac.ja.md) を参照。

### 運用ドキュメント
- [クイックスタート](docs/quickstart.ja.md) — install、policy build、contract review、デプロイ境界
- [OpenAPI導入ガイド](docs/openapi-integration.ja.md) — API contractのinspect、review専用Policy Candidate生成、安全上の制約
- [NestJS Source Analysis](docs/source-analysis-nestjs.ja.md) — appを実行しないexperimentalなprogrammatic source metadata
- [CLI リファレンス](docs/cli.ja.md) — `init` / `build` / `emit-waf` / `doctor` / `readiness` / `capabilities` / `explain` / `diff` / `migrate`
- [プログラマティック API](docs/programmatic-api.ja.md) — `require('cdn-security-framework')` で CI / IaC から直接呼び出し
- [Package/API manifest](docs/api-manifest.json) — entrypoint、schema、bin、package file contract の機械可読 inventory
- [Compiler strictness](docs/compiler-strictness.ja.md) — phase contract、strict check、残る dynamic area
- [アーキタイプ](docs/archetypes.ja.md) — アプリ形状別プリセット（SPA / REST API / 管理画面 / マイクロサービス）
- [ポリシーレシピ](docs/recipes.ja.md) — Cognito API、SPA、管理画面、署名付き download、Cloudflare GraphQL の copyable snippet
- [レスポンス DLP](docs/response-dlp.ja.md) — Cloudflare Workers で高信頼の漏えい値を mask/block する設定
- [シークレットローテーション runbook](docs/runbooks/secret-rotation.ja.md) — JWT / JWKS / 署名付き URL / 管理トークン / origin シークレット
- [スキーママイグレーション](docs/schema-migration.ja.md) — `policy/schema.json` のバージョン契約と `migrate` CLI
- [サプライチェーン](docs/supply-chain.ja.md) — SLSA v1 provenance と `npm audit signatures`
- [テンプレート注入契約](docs/template-injection-contract.ja.md) — marker-safe かつ parse-checked な runtime config 注入
- [テスト戦略](docs/test-strategy.ja.md) — Vitest 移行方針と release gate の test workflow
- [選択的CIテスト](docs/selective-testing.ja.md) — 変更影響分析、安全なfallback、shadow比較の運用
- [ADR 0001: Plugin-safe emitter path](docs/adr/0001-plugin-safe-emitter-path.ja.md) — bundler-backed prototype と移行条件

- [Origin認証](docs/origin-auth.ja.md)
- [署名URL（Cloudflare）](docs/signed-urls.ja.md)
- [脅威モデル](docs/threat-model.ja.md)
- [判断表](docs/decision-matrix.ja.md)
- [観測](docs/observability.ja.md)
- [Changelog](https://github.com/albert-einshutoin/cdn-security-framework/blob/b436da43cb1f8c92759d6e4c121c95998bb78bb5/CHANGELOG.md)

---

## ポリシーとランタイム

* **ポリシー**（`policy/security.yml` または `policy/base.yml`）が **唯一の正** です。ブロック条件・ヘッダー・ルート保護を変えるときはポリシーを編集します。
* **ビルド**で CLI コンパイラを実行: `./node_modules/.bin/cdn-security build` がポリシーを読み検証し、**Edge Runtime** コードを `dist/edge/*.js` に生成します。`CFG` やランタイム設定の手動同期は不要です。
* 詳細と IaC 連携は [ポリシーとランタイムの同期](docs/policy-runtime-sync.ja.md) を参照してください。

---

## クイックスタート

[完全な手順・fixture・期待結果](docs/quickstart.ja.md)に従い、提供された候補tarballのSHA/digestを照合します。公開後の2.0.0導入と未公開候補の導入を混同しません。

```bash
# Set this to the verified tarball supplied with the candidate SHA and SHA-256.
export CANDIDATE_TARBALL=/path/to/verified-candidate.tgz
shasum -a 256 "$CANDIDATE_TARBALL"
mkdir consumer
cd consumer
npm init -y
npm install --save-dev "$CANDIDATE_TARBALL"
./node_modules/.bin/cdn-security --help
```

### Init・lint・build

```bash
./node_modules/.bin/cdn-security init --platform aws --profile balanced
export EDGE_ADMIN_TOKEN=docs-fixture-token-not-for-deploy
node node_modules/cdn-security-framework/scripts/policy-lint.js policy/security.yml
./node_modules/.bin/cdn-security build --policy policy/security.yml --target aws --out-dir dist/aws
```

`init --guided`のCloudflare JWT例、認証env付きPOST JSON playground、OpenAPI inspect→review-only candidate→contract diff、migration preview/save/backup/rollbackもQuickstartに記載しています。JWT/signed_urlをAWSの成功例として扱いません。

### 5. デプロイ境界

この例の`--out-dir dist/aws`では`dist/aws/edge/`がruntime、`dist/aws/infra/`がIaC断片です。このoptionを省略した既定の出力先は`dist/edge/`と`dist/infra/`です。[IaC手順](docs/iac.ja.md)を確認し、operatorのTerraform/CDK/CDN workflowへreview後に引き渡します。build自体はdeployしません。synthetic token/placeholder artifactを本番利用せず、適用前に本番用secretで別途build・reviewしてください。

## Product Core と生成 Security Control

### Product core

* レビュー可能な policy と schema validation
* OpenAPI inspect、review 専用 policy candidate、OpenAPI↔Policy drift finding
* CI / IaC から利用する programmatic API
* deterministic な provider capability 診断と生成 artifact の diff

### 生成 security control（maintenance surface）

* 不要メソッド遮断
* Path Traversal 早期遮断
* UA / クエリ異常検知
* /admin /docs の簡易 Edge 認証
* セキュリティヘッダー強制
* キャッシュ汚染防止
* WAF と衝突しない設計

---

## できないこと（意図的に）

* 高度な Bot 行動解析（WAF / Bot Management の責務）
* DB 内部の不正
* 業務ロジック破壊

---

## 想定ユースケース

* 新規 Web / API サービスの初期セキュリティ
* 複数 CDN を使うグローバルサービス
* OSS / SaaS の「安全なテンプレ」提供
* 社内セキュリティ基盤の標準化

---

## メンテナ向け（npm 公開）

* **package-lock.json**: コミットしておく（CI で `npm ci` するため）。
* **dist/**: `.gitignore` で無視。consumerは `./node_modules/.bin/cdn-security build` で `dist/edge/` と `dist/infra/` を生成する。CI でドリフト検知する場合は CI 内で `npm run build` を実行しポリシーと比較する（`dist/` はコミットしない）。
* **CI ワークフロー**:
  * `.github/workflows/policy-lint.yml`: PRの選択的検証と必須shadow比較、`main`・`release/**`・手動・日次の完全検証
  * `.github/workflows/release-request.yml` / `release-npm.yml`: ownerが開始する npm 公開ワークフロー（[supply chain](docs/supply-chain.ja.md)参照）
  * [Release compatibility matrix](docs/release-matrix.ja.md): Node 20.17.0 / 22 / 24 の証拠と cross-version digest 比較
  * [Deterministic output audit](docs/determinism-audit.ja.md): contract/report/golden の反復検証と privacy 境界
* **公開手順（owner が開始）**:
  1. `package.json` の version を更新（例: `1.0.1`）
  2. `main` へコミット/プッシュ
  3. `v1.0.1` タグを作成して push
  4. そのタグを指定して `Request npm release` workflowを実行し、`release-npm.yml` を開始
  5. 承認待ちの `npm-release` jobを承認すると、GitHub Actions が公開前チェックを実行し、全て成功時のみ npm へ公開
* **npm 認証**:
  * 推奨: npm Trusted Publishing（OIDC, `npm publish --provenance`）
  * フォールバック: リポジトリシークレット `NPM_TOKEN` を設定してトークン公開

---

## ライセンス

MIT License

---

### Node互換性と候補検証

必要なNode.jsは **>=20.17.0** です。検証行20.17.0・22・24は代表環境であり、
この3種類だけを許すallowlistではありません。未公開2.0.0候補では、未対応Nodeを
compiler・外部依存moduleの読込み前に拒否します。直接CLI/scriptはstderrへ
`ERR_CSF_UNSUPPORTED_NODE`を出してexit 1（stdoutの正常結果なし）。rootと
文書化されたJavaScript subpathのimportは、`code`・`required`・`current`付きの
Errorをthrowし、呼出元processを終了しません。Nodeを更新してから再実行してください。
engines下限自体は変更せず、従来npmの警告後に動いていた未対応環境を拒否する差分です。
JSON Schemaデータや生成されたedge runtimeにはこのガードを追加しません。

CIの`package-producer`はPR HEAD（main/manual/scheduleではevent SHA）を
buildし、1回だけpackします。source/tree/harness SHA、run/attempt、tgzの
SHA-256/size、共通consumer lockを記録します。Linux consumer jobはmetadataと
**tgz内容のhash**を照合し、依存をonlineで準備した後、専用cacheからoffline installし、
network namespaceによる通信遮断下で実行します。製品の再build/repackはしません。
対応Nodeでは既存CJS・strict TypeScript・direct/local npx CLI・schema・workflowを検証し、
実Node18.20.8/20.16.0では早期拒否とAPIでの捕捉を確認します。`package-acceptance`は
全行が重複なく揃い、候補identityと成功結果が一致することを要求し、欠測・cancel・skipを
成功にしません。既存PR package/main release gateへ結果を伝播します。
artifactコンテナのdigestとtgz SHA-256は別です。他の完全検証による独立packは
このsingle-pack受入の証拠に数えません。

実Node/npm/依存versionとpackage相対のmodule/bin解決先を証拠に保存します。
Action内部のruntimeとconsumer Nodeは別です。hosted受入はLinux、macOS rehearsalは
追加証拠であり、Windows/network filesystemとの同等性は保証しません。
#890の詳細自動受入・実際のEN/JA初学者評価や公開・deploy承認をこのlaneで代用しません。
公開1.4.0へのrollbackは、別途文書化した隔離環境と移行前policy bytesの復元が前提です。
