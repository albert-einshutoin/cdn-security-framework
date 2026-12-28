# CLI リファレンス

> **言語:** [English](./cli.md) · 日本語

最小YAML例と信頼境界は[PolicyのSecurity Controls](security-controls.ja.md)を参照してください。

`cdn-security` はポリシーのスキャフォールド、エッジランタイムへのコンパイル、インフラ設定の生成、環境診断までを担う単一のエントリーポイントです。

このreferenceの前に[空consumerへの候補導入](quickstart.ja.md)を行ってください。公開1.4.0とschema2候補は別です。以下の`npx`表記は導入済みlocal binaryの実行を前提とし、未導入状態でregistry fallbackを使いません。初回導入例は明示的な`./node_modules/.bin/cdn-security`を使います。

```bash
npx cdn-security <subcommand> [options]
```

| サブコマンド | 目的 |
| --- | --- |
| `init` | プロファイル / アーキタイプから `policy/security.yml` をスキャフォールド。 |
| `build` | ポリシー検証 + エッジランタイム + インフラ設定の生成。 |
| `playground` | ポリシーをローカルでコンパイルし、サンプルリクエストを AWS/Cloudflare ランタイムで再生して pass/block を確認。 |
| `analyze` | 監視モード JSONL を集約し、低頻度ブロック候補を抽出。 |
| `emit-waf` | インフラ設定のみ生成（エッジは生成しない）。エッジはそのままで WAF ルールだけ再デプロイしたいとき。 |
| `doctor` | 環境診断をワンショット実行。失敗チェックがあれば非ゼロ終了。 |
| `readiness` | 環境診断と policy posture を統合する本番リリースゲート。 |
| `capabilities` | target 対応状況の matrix を表示し、任意で policy control を target 別に評価。 |
| `deploy-template` | AWS / Cloudflare の artifact deployment 用 GitHub Actions workflow template を生成。 |
| `explain` | レビューやオンボーディング向けにポリシーの要点を表示。 |
| `visualize` | Mermaid/HTML のポリシー可視化を生成し、実装・監視・未対応・target別制御を明示。 |
| `diff` | 生成物の drift または policy posture の差分を比較。 |
| `migrate` | v1→v2をpreview、または原本backup付きで明示保存。 |
| `openapi inspect` | Policyやbuild出力を変更せず、ローカルOpenAPIのSecurity Contractを決定的なText/JSONで確認。 |
| `openapi generate-policy` | 非破壊・review専用Policy Candidateとmeta sidecarを生成。 |
| `advisory check` | 確定したNext.js版についてGitHub審査済みadvisoryを照会し、対応要否をJSONで報告。 |
| `contract diff` | OpenAPI宣言と有効Policyを比較し、Security Findingを出力。 |

---

## `contract diff`

```bash
npx cdn-security contract diff \
  --openapi openapi.yaml --policy policy/security.yml --target aws
npx cdn-security contract diff \
  --openapi openapi.yaml --policy policy/security.yml --target cloudflare \
  --exceptions policy/finding-exceptions.yml --format json \
  --out reports/contract-diff.json --fail-on warning
npx cdn-security contract diff \
  --openapi openapi.yaml --policy policy/security.yml --target aws \
  --format sarif --out reports/cdn-security.sarif --fail-on never
```

- `--openapi`、`--policy`、`--target aws|cloudflare`は必須です。全inputとlocal refは`--workspace-root`内に限定されます。
- `--format text|json|sarif|github-summary`の既定はtextです。JSONは[`contract-diff-report-v1.schema.json`](../schemas/contract-diff-report-v1.schema.json)に従います。SARIFはCI向けに決定的なSARIF 2.1.0を出力します。どちらのmachine formatにもtimestamp、absolute path、raw specification、secretを含めません。
- `--guide ja` または `--guide en` を指定すると、textでは重要度順の先頭1件と照合用の `instanceId` を表示します。全件の詳細は指定を外して確認します。判定対象は常に全件です。
- `--format github-summary` は上位10件を表示します。`--guide` を併用するとローカル用リンクが付きます。同じフォルダにJSONを `contract-diff.json`、SARIFを `cdn-security.sarif` として別途出力してください。`--guide` はJSON、SARIF、`--include-suppressed` とは併用できません。
- `--exceptions`は既存のFinding Exception契約を適用します。`selector.environment`を使う場合は`--environment <name>`を指定します。抑制件数は常に集計し、`--include-suppressed`指定時だけ抑制Finding本体を含めます。SARIFではaccepted external suppressionとして表現します。再現可能なCI reportでは`--current-date YYYY-MM-DD`で有効期限の評価日を固定します。
- `--fail-on error|warning|never`の既定は`error`です。終了コードはthreshold未満が`0`、到達時が`1`、input/config/safety errorが`2`、予期しない内部errorが`3`です。
- `--out`はworkspace内の存在するdirectoryにだけ出力します。既存regular fileの上書きには`--force`が必要で、Policy、build出力、解析したsource fileは保護されます。実行中は書込み可能なworkspaceを排他的に扱ってください。同一ユーザー権限でrename可能な別processは、検証済みでopen済みのdirectory inodeを検証後に移動できます。
- Textはsummaryから始まり、rule、route、expected/actual、evidence、remediationを表示します。色はTTYでのみ有効で、`NO_COLOR`で無効化できます。

明示的なreport出力以外は読み取り専用です。未対応・部分対応の解析項目は推測せず、omitted comparisonとして報告します。

Code Scanningのupload権限を付与せず、GitHub Actions artifactとしてSARIFを保存する例:

```yaml
- run: >-
    npx cdn-security contract diff --openapi openapi.yaml
    --policy policy/security.yml --target aws --format sarif
    --out reports/cdn-security.sarif --fail-on never
- name: Upload CDN security SARIF artifact
  uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
  with:
    name: cdn-security-sarif
    path: reports/cdn-security.sarif
```

これはartifact保存だけを行います。Code Scanningへの自動uploadはこのcommandの対象外です。

---

### メソッドの差分を判断する

- `SC-EXPOSURE-001` はルートの宣言にないメソッドを検出します。`actual.extraMethods` を確認してください。別の API に必要な POST を全体から削除すると、その API も停止します。
- `SC-EXPOSURE-002` は宣言した操作が拒否されることを示します。monitor では拒否予定を記録します。全体の許可を広げる前に、他のルートと CORS プリフライトを確認します。
- `SC-REQUEST-004` はルート別の `request.allow_methods` が無効であることを示します。lint と build は警告し、`capabilities --policy policy/security.yml --target all --json` は両ターゲットを `unsupported` と報告します。パス別制限をオリジンで確認し、[例外の要件](finding-exceptions.ja.md)も参照してください。

`--fail-on never` の GitHub Summary は **Gate: report only** と表示します。エラー件数と未評価範囲を確認し、CI の合否には `--fail-on error` または `warning` を選びます。

## `openapi inspect`

```bash
npx cdn-security openapi inspect --input openapi.yaml --workspace-root .
npx cdn-security openapi inspect --input openapi.yaml --workspace-root . --json
npx cdn-security openapi inspect --input openapi.yaml --workspace-root . --json --out reports/openapi-contract.json
```

- `--input <path>` は必須で、`--workspace-root` 内のOpenAPI 3.0/3.1 YAMLまたはJSONを受け付けます。
- ローカル`$ref`もworkspace内に限定され、remote refと`file:` refは無効です。
- Text出力はversion、digest、operation別のexposure/auth、content type、parameter、capability、limit warningを要約します。
- `--json`は決定的なSecurity IRと安全なanalyzer metadata/diagnosticを出力します。timestamp、absolute path、raw OpenAPIは含みません。
- `--out`には`--json`、存在する親directory、workspace内のpathが必要です。既存fileの上書きには`--force`が必要です。
- OpenAPI input、`policy/`、`dist/`は出力先にできません。inspectはPolicy生成・変更・deployを行いません。
- parse、reference、resource limitの失敗はstderrへ安定した`OPENAPI_*` codeと安全なmessageを出します。

JSON出力は[`openapi-inspection-v1.schema.json`](../schemas/openapi-inspection-v1.schema.json)に従います。未対応・部分対応の解析結果は明示され、publicとして扱われません。

## `openapi generate-policy`

任意の`--package-json`と`--package-lock`は必ず対で指定します。
`--deployment self-hosted|static-export|unknown`はNext.js originの実行方式
（既定`unknown`）です。catalogはCVE-2025-29927のguardを生成し、追加5件のNext.js GHSAを診断します。版や実行方式が
確定しなければ生成を止めます。[バージョン別Candidate](openapi-policy-candidates.ja.md#nextjsのバージョンに応じた仮想パッチ)を参照してください。

```bash
npx cdn-security openapi generate-policy \
  --input openapi.yaml \
  --workspace-root . \
  --profile balanced \
  --out policy/openapi.candidate.yml
```

- `--input`、`--profile strict|balanced|permissive`、`--out`は必須です。
- `--workspace-root`はinput、local `$ref`、2つのoutput fileの境界です。
- 既存のregular Candidate/sidecar fileには`--force`が必要です。
- commandはschema-valid YAML Candidateと決定的な`.meta.json` sidecarを生成します。
  active Policyとのmergeやdeployは行いません。
- 認証詳細と未対応controlは省略として報告し、推測・近似しません。

runnable example、limit、review workflow、troubleshootingは
[OpenAPI導入ガイド](openapi-integration.ja.md)を参照してください。

## `advisory check`

```bash
npx cdn-security advisory check \
  --package-json package.json --package-lock package-lock.json \
  --deployment self-hosted --workspace-root .
```

直接の本番用`next`をnpm lockfile v2/v3から確定し、GitHubの公開・審査済みnpm
advisoryをその版で照会します。JSONには照会時刻、入力digest、版、GHSA/CVE ID、
`mitigation-candidate-available` / `unassessed` / `unknown` / `upgrade-required` /
`not-applicable`を記録します。別の`catalogFindings`にvendorの診断を保持し、
審査済みfeedが空でも未解決項目があれば対応が必要です。
候補は配備済みの証明ではありません。終了コード`0`はこの限定した照会で対応対象なし、
`2`は対応が必要、`1`は入力・実行方式・feedを確定できない失敗です。直接の本番用
`next`宣言がない場合も`not-declared`のJSONと終了コード`1`になります。

GitHubへのHTTPS照会だけを行い、package script、install、生成・適用はしません。
`feedDigest`は受け取った応答bytesのSHA-256で、後日の同一応答照合に使えます。
応答が不完全・不正・取得不能なら終了コード`1`にし、脆弱性なしとは報告しません。
本コマンドは全依存の脆弱性監査ではありません。適用範囲と恒久対応は
[Next.js Candidate](openapi-policy-candidates.ja.md#継続advisory確認)を参照してください。

---

## `init`

Cloudflare guided initは5分窓を維持するためBusinessの明示指定が必要です。Freeの10秒policyは[rate-limitプロファイル](cloudflare-waf-parity.ja.md#cloudflare-rate-limit-の設定プロファイル)を参照してください。実アカウントの契約やWAF全体のFree対応を確認するものではありません。

```bash
./node_modules/.bin/cdn-security init                                      # 対話形式
./node_modules/.bin/cdn-security init --platform aws --profile balanced    # 非対話
./node_modules/.bin/cdn-security init --platform aws --archetype rest-api  # アーキタイプ
./node_modules/.bin/cdn-security init --guided --platform cloudflare --cloudflare-rate-limit-plan business --app-shape rest-api --auth jwt --cors-origins https://app.example.com
```

- `--profile` と `--archetype` は排他指定です。スターターはセキュリティ強度（プロファイル）かアプリ形状（アーキタイプ）のいずれか。
- `--guided` はアプリ形状、CDN target、auth mode、保護 path、CORS origin、WAF posture、geo/IP 制約、deployment intent を順に尋ねます。
- guided setup は CI / scaffold script 向けに `--app-shape`、`--auth`、`--admin-paths`、`--cors-origins`、`--waf`、`--geo-block`、`--ip-allowlist`、`--deployment`、`--project` でも非対話実行できます。
- guided policy には secret 管理 docs へのコメントを入れます。secret 値は書かず、`EDGE_ADMIN_TOKEN`、`BASIC_AUTH_CREDS`、`URL_SIGNING_SECRET`、`WAF_LOG_DESTINATION_ARN` などの env var 名だけを参照します。
- `--force` で既存の `policy/security.yml` を上書きします。

既存入力を保持し、guided例は別の空directoryで実行します。JWTはCloudflare向けです。非TTYでの全flag例とlint/buildは[Quickstart](quickstart.ja.md#4-guided-setupとcloudflare-jwt)を参照してください。

## `build`

```bash
npx cdn-security build                        # AWS（デフォルト）
npx cdn-security build --target cloudflare    # Cloudflare Workers
npx cdn-security build --rule-group-only      # AWS: Web ACL を出力せず rule group のみ
npx cdn-security build --fail-on-permissive   # metadata.risk_level == permissive で非ゼロ終了
```

出力:

- `dist/edge/viewer-request.js`, `dist/edge/viewer-response.js`, `dist/edge/origin-request.js`（AWS）
- `dist/edge/cloudflare/index.ts`（Cloudflare）
- `dist/infra/*.tf.json` — WAF / geo / IP / CloudFront 設定 / origin タイムアウト

`build` では top-level の `extends` をサポートします。

- 選択したポリシーが別ポリシーを継承し、共通設定を再利用できます。
- `extends` は子ポリシーからの相対パスで解決されます。
- マージはオブジェクトは深い階層で子優先、配列は親→子の順で append です。
- スカラー置換は親サブツリーを上書きし、inheritance は `child` → `parent` → `grandparent` のような連鎖も有効です。

## `playground`

```bash
export EDGE_ADMIN_TOKEN=docs-fixture-token-not-for-deploy
./node_modules/.bin/cdn-security playground --policy policy/security.yml --target aws --fixture cases.json --json
```

balanced profileをinit済みの空consumerが前提です。参照envはbuildに必要です。`--allow-placeholder-token`は非本番fixture専用であり、生成artifactを本番へ適用しません。

```json
{
  "fixtures": [
    {"name":"public GET","request":{"method":"GET","path":"/","headers":{"user-agent":"docs-fixture"}}},
    {"name":"PATCH rejected","request":{"method":"PATCH","path":"/","headers":{"user-agent":"docs-fixture"}}},
    {"name":"admin missing token","request":{"method":"GET","path":"/admin","headers":{"user-agent":"docs-fixture"}}},
    {"name":"admin valid synthetic token","request":{"method":"GET","path":"/admin","headers":{"user-agent":"docs-fixture","x-edge-token":"docs-fixture-token-not-for-deploy"}}},
    {"name":"POST JSON","request":{"method":"POST","path":"/api/items","headers":{"user-agent":"docs-fixture","Content-Type":"application/json"},"body":{"name":"synthetic-item"}}}
  ]
}
```

上記を`cases.json`として保存。期待結果はCLI exit0、順に200/pass、405/block、401/block、200/pass、200/pass。POSTの`body`はJSONですが、AWS viewer-requestはbodyを検査しません。

fixture形式は配列、`{"fixtures":[...]}`、`{"request":{...}}`を受け、method/path/query/headers/bodyを指定できます。temporary buildを既存local runtime stubで実行し、JSONのtargets[].fixtures[]へdecision/status/block_reasonを返します。Cloudflare stubは外部fetchをorigin-okに置換し、組込み非本番env（EDGE_ADMIN_TOKENはINSECURE_PLACEHOLDER__REBUILD_WITH_REAL_TOKEN）を使います。実JWKS取得や有効JWT検証の証拠にはしません。[Quickstart](quickstart.ja.md)にprovider別手順があります。

## `analyze`

```bash
npx cdn-security analyze --input /path/to/monitor.jsonl
npx cdn-security analyze --input /path/to/monitor.jsonl --min-count 3 --top 10 --json
```

既定の`--format monitor`では、`analyze` はJSONLを変更せずに読み取り、有効recordをroute/reason別に集計して低頻度block候補を抽出します。ポリシーの安全性判定や変更の適用は行いません。以下のmonitor契約と、後述する明示的な合成Cloudflare形式は別です。未知形式はfallbackせずエラーにします。

- `--input`: JSONLファイルパス（必須）。
- `--min-count`: block候補の件数の上限しきい値（以下を採用、既定`5`、小数切捨て）。
- `--top`: 候補数と候補ごとのsample数の上限（既定`20`、小数切捨て）。
- `--json`: stdoutへ末尾改行付き単一JSON文書。指定しなければtext report。

### 同梱の合成monitorサンプル

[28 recordのサンプル](../examples/sample-monitor.jsonl)は既存の既定monitor入力契約を使います。導入済みconsumerでは次を実行できます。

```bash
./node_modules/.bin/cdn-security analyze --input node_modules/cdn-security-framework/examples/sample-monitor.jsonl --min-count 3 --top 10
./node_modules/.bin/cdn-security analyze --input node_modules/cdn-security-framework/examples/sample-monitor.jsonl --min-count 3 --top 10 --json
```

repo checkoutでは`node bin/cli.js`と`--input examples/sample-monitor.jsonl`に置き換えます。両commandはexit0です。JSON reportは`summary.inputStatus=complete`、parsed/analyzed 28件、拒否・診断0件、block 12件・monitor 8件で、textも同じ件数を示します。残り8件は明示的な`allow`で、`pass`へ正規化されます。省略されたstatusからHTTP statusを推定しません。

`--min-count 3`は件数の上限を含むため、候補5件は次の順になります。

| Policy route | 理由 | block件数 |
| --- | --- | --- |
| `/login` | Unauthorized | 1 |
| `/search` | URI Too Long | 1 |
| `/upload` | Host Not Allowed | 1 |
| `/legacy-api` | Method Not Allowed | 2 |
| `/internal` | Missing user-agent | 3 |

`/admin`のblockは4件なので、この閾値では除外されます。monitorだけの`/checkout`はblock候補になりません。reason/route集計はすべての有効eventを含み、合計はblockだけの件数ではありません。

時刻・route/targetラベル・eventはすべて合成で、実IP・cookie・token・credentialを含みません。宣言された`policy_route`/`target`は集計の例で、配備先への信頼済みattributionではありません。log record数は一意request数でも防御率でもなく、monitorのcheckが実際にenforceされた証拠にもなりません。monitorのstatusはcheck結果で、最終HTTP結果とは限らず、認証は引き続きfail closedになり得ます。候補は人間のreview用で、allowlist変更や自動applyを許可しません。予定中のCanonical Event/Reason registryやRuntime Evidence全体の完了を意味せず、`sample-cloudflare-events.jsonl`とは別のfixtureです。

### 既定monitor入力契約

非空行は明示的なown propertyの`event`、`eventName`、`outcome`のいずれかを持つobjectである必要があります。前後空白と大文字小文字を正規化し、`allow`/`pass`/`passed`は`pass`、`block`/`blocked`は`block`、`monitor`/`monitoring`/`logged`は`monitor`として扱います。`audit`、`error`、`challenge`、`challenge_report`は意味を保持します。存在するevent aliasはすべて有効で、意味が一致する必要があります。statusだけからeventを推定せず、status 403のchallengeもblockへ変換しません。

外側にevent aliasが1つでもあれば、値が不正でも外側recordを選びます。存在しなければ、own propertyの`message`にevent aliasを持つobjectをJSON文字列で格納します。展開は1段のみで、外側metadataとの合成や別recordへのfallbackはしません。

補助文字列fieldはprivacy正規化前に空でないstringであることを検証します。存在するaliasをすべて検証後、次の順で最初の値を採用します。

| field | alias優先順位 |
| --- | --- |
| method | `method`, `httpRequest.method`, `request.method` |
| URI | `uri`, `path`, `request.uri`, `request.path`, `httpRequest.uri`, `httpRequest.path` |
| policy route | `policy_route`, `policyRoute`, `route`, `request.route`。すべて欠落時のみURI |
| target | `target`, `platform`, `provider`, `runtime` |
| reason | `block_reason`, `blockReason`, `reason` |

存在する`request`/`httpRequest`はobjectである必要があり、arrayやnullは不正です。`status`/`statusCode`は両方検証して最初を採用します。numberは安全な整数、stringは前後空白を除いた十進数字列で、値は0または100〜599です。明示0をfallbackで上書きしません。method/status/target/reasonの欠測表示は`UNKNOWN`/0/`unknown`/`unclassified`です。URI/routeの欠測と、採用値がprivacy正規化で空になった場合は内部でも実値と区別し、表示は`unknown`です。明示値`unknown`は`/unknown`になります。実routeのないblockも件数へ加算しますが、route候補には含めません。

有効eventはすべてroute/reason集計へ加算し、block/monitor件数には明示されたcanonical eventだけを加算します。候補は実routeを持つblockかつ`count <= --min-count`で、件数、routeの順に並び、同順位は入力順を維持します。credential、URL userinfo、query/fragment、危険なpath文字列は集計前に正規化します。診断にはraw recordや引数値を含めません。

| `summary.inputStatus` | 意味 | 終了コード | stderr（固定1行） |
| --- | --- | --- | --- |
| `complete` | 非空recordがすべて有効 | 0 | 空 |
| `partial` | 有効・不正が混在。有効分のreportを返す | 1 | `[WARN] ANALYZE_INPUT_PARTIAL` |
| `invalid` | 非空recordが存在し、有効recordが0件 | 1 | `[ERROR] ANALYZE_INPUT_INVALID` |
| `empty` | 非空recordが0件 | 1 | `[WARN] ANALYZE_INPUT_EMPTY` |

exit0は入力処理の完了であり、安全性の合格ではありません。非0終了でもreportは最後まで出力します。非空行の件数は`totalLines = parsedLines + unparseableLines`、有効record数は`analyzedEvents = parsedLines`です。JSONには`diagnostics`、textには`input_status`と`diagnostics`のJSON行を出力します。診断は`total`、以下の順序で0件も含む`counts`、先頭20件の`{line, code}`、残りの件数`omitted`から成ります。`line`は空行も含む1始まりの物理行番号です。

1. `ANALYZE_JSON_SYNTAX`: 外側JSON構文不正。
2. `ANALYZE_RECORD_TYPE`: 外側がobjectでない。
3. `ANALYZE_EVENT_MISSING`: event aliasもmessageもない。
4. `ANALYZE_EVENT_VALUE`: event aliasが空でないstringでない。
5. `ANALYZE_EVENT_UNKNOWN`: 未知event。
6. `ANALYZE_EVENT_ALIAS_CONFLICT`: event aliasの意味が不一致。
7. `ANALYZE_NESTED_MESSAGE`: 1段message envelopeが不正。
8. `ANALYZE_FIELD_VALUE`: 補助field/container不正。
9. `ANALYZE_STATUS_VALUE`: status不正。

1不正行につき診断は1件です。JSON/objectとrecord選択、eventの型・既知値・一致、container（`request`→`httpRequest`）、上表順の文字列field、statusの順に検証します。fatalではreportを返さずstdoutは空、exit1と固定stderrの`[ERROR] ANALYZE_INPUT_NOT_FOUND`、`[ERROR] ANALYZE_INPUT_READ_FAILED`、`[ERROR] ANALYZE_ARGUMENT_INVALID`（必須/未知optionも対象）のいずれかを返します。`analyze --help`は通常helpとexit0を維持します。

### 合成Cloudflare Events

build済みcheckout、またはinstalled packageのdirectoryから、同梱した合成sampleを実行できます。

```bash
node bin/cli.js analyze --format cloudflare-events --input examples/sample-cloudflare-events.jsonl --top 10 --json
node bin/cli.js analyze --format cloudflare-events --input examples/sample-cloudflare-events.jsonl --top 10
```

sampleはheader 1行と合成event 28件です。部分sampling・UNKNOWN例を含むため、どちらもreportを出しつつ`[WARN] ANALYZE_INPUT_PARTIAL`で意図的にexit 1になります。実traffic・IP・cookie・credentialは含みません。有界な正規化fixture形式であり、Cloudflare REST exportやlive取得adapterではありません。

最初の非空JSONL行は`version: 1`、`scope: "synthetic-cloudflare-events"`のheaderです。他の必須fieldは`sourceSha256`（宣言された取得元identity、英小文字64桁hexまたはnull）、`capturedAtMs`、`period: {fromMs,toMs}`（0〜8.64×10^15の安全なミリ秒整数またはnull）、`sampling: {kind,rate}`、`missing`です。`kind`は`none`（rateは1）、`sampled`、`unknown`、rateはnullまたは0より大きく1以下です。`missing`は`events`、`period`、`sampling`、`attribution`、`rule-source`の重複しない部分集合です。source identityや取得時刻は宣言でありprovider attestationではありません。実入力bytesのhashは別に記録します。

eventは正確に`observedAtMs`、`source`（`waf`/`http`/`unknown`）、`action`（`block`/`allow`/`skip`/`challenge`/`log`/`unknown`）、`status`（100〜599整数またはnull）、`path`（literalな絶対path、query/fragment付き可、またはnull）、`ruleSource`（`custom-waf`/`managed-waf`/`rate-limit`/`http`/`unknown`）、`ruleIdSha256`、`policyRouteSha256`（64桁hexまたはnull）、`attribution`（`declared`/`ambiguous`/`unmatched`/`unknown`）を持ちます。対応付けは宣言のままで、情報が揃っていても`ATTRIBUTION_NOT_ATTESTED`を残します。source/action/rule/attributionは32文字以内の英小文字ASCIIとハイフンからなる識別子です。形式が正しい未知値は固定UNKNOWN診断、不正な既知構造・型・時刻・hash・余分なfieldはErrorです。

上限はUTF-8入力1MiB、先頭UTF-8 BOMのbytesと空白だけの行を含む各物理行8KiB（CRLF/LFを除く）、event 1,000件、path 2,048 UTF-8 bytes、整数`--top` 1〜100（既定20）です。通常ファイルだけをbyte上限付きで読みます。`--min-count`は非対応で、明示指定はエラーです。入力/event集合が空なら`empty`、未対応versionはv1 event本文を解釈せず`unknown`。不正UTF-8/JSON/shapeや上限超過は取込全体を停止し、stdoutなし、固定`ANALYZE_CLOUDFLARE_*`エラーでexit 1にします。raw入力は出しません。header情報の欠落や一部UNKNOWNを含む有効観測は`partial`、すべてUNKNOWNなら`unknown`です。非complete reportはexit 1（`[WARN] ANALYZE_INPUT_PARTIAL`、`[ERROR] ANALYZE_INPUT_UNKNOWN`、`[WARN] ANALYZE_INPUT_EMPTY`）、対応済み入力の処理完了はexit 0です。exit 0やreportは安全承認ではありません。

`observed`のaction/status/time・opaqueなpath/rule identityと、`inference`を分離します。

attributionが`unknown`/`ambiguous`、宣言された対応付けが不完全、またはruleSourceが`unknown`なら、そのmetadata軸をUNKNOWNとして固定理由を保持し、入力を`complete`へ昇格させず`partial`・exit 1にします。既知のHTTP 200/404観測や秘密らしいpathのreview候補は、対応付けの欠落だけを理由に捨てません。これらは効果・内容の証明ではありません。`unknownEvents`は観測分類が`UNKNOWN`の件数であり、metadata欠落をすべて数える値ではありません。header理由が空・unknownEventsが0でも、event側の未解消metadata理由があれば`partial`です。

| 分類 | 意味と限界 |
| --- | --- |
| `WAF_BLOCK_REPORTED` | 対応するWAF-source blockの報告。効果の証明ではない。 |
| `HTTP_404_NOT_SERVED` | 当該eventは404。WAF blockや全環境でのresource不存在を証明しない。 |
| `HTTP_200_REPORTED` | literalな通常pathで200を報告。内容・安全性はUNKNOWN。 |
| `REVIEW_SENSITIVE_PATH_200` | literalな`.env`、`.git`、`wp-config.php`、credentials、`id_rsa` pathや一般的なsuffix付きbackupの200。内容を別途確認する候補で、漏洩と断定しない。 |
| `UNKNOWN` | 未対応action/path、不完全な時間scope、期間外や矛盾した観測。encoded/dot-segment routingは解釈しない。 |

秘密らしいpathの200だけを入力順・`--top`件までreview候補へ出し、総数と省略数を明示します。raw path/query/fragment・IP・body・cookie・credentialを出力しません。path hashはquery/fragmentを除いたliteral pathの識別子で、暗号化ではありません。期間・sampling・欠落・最小化したrule source・宣言されたattributionはJSONへ保持し、textは安全な集計・header理由・event側の固定理由の集合・候補hashを表示します。eventsをrequestsや防御率の分母にしません。content・WAF効果・security verdictはUNKNOWN、`mode`は`review-only`、`automaticApply`はfalseです。より広いruntime registry、100k streaming、pilot、live deployment workstreamの完了を意味しません。

## `emit-waf`

```bash
npx cdn-security emit-waf                               # AWS WAF terraform
npx cdn-security emit-waf --target cloudflare           # Cloudflare WAF terraform
npx cdn-security emit-waf --format cloudformation       # AWS WAFv2 CloudFormation JSON
npx cdn-security emit-waf --target aws --rule-group-only
```

エッジコードは既にデプロイ済みで、ファイアウォールだけ再生成したいときに使います。フル `build` を走らせる必要がありません。`build` はデフォルトでエッジ + インフラ両方を出力するので、既存のフローは変わりません。

フラグ:

- `-p, --policy <path>` — ポリシーパス（デフォルト `policy/security.yml` → `policy/base.yml`）
- `-o, --out-dir <dir>` — 出力ディレクトリ（デフォルト `dist`）
- `-t, --target <aws|cloudflare>` — 対象プラットフォーム
- `--output-mode <full|rule-group>` — AWS のみ
- `--rule-group-only` — AWS のみ。`aws_wafv2_web_acl` を出さず rule group のみ生成
- `--format <terraform|cloudformation|cdk>` — `terraform` は AWS / Cloudflare に対応。`cloudformation` は AWS に対応し、`dist/infra/waf-cloudformation.json` を出力します。`cdk` は予約扱いのまま exit 2 を返します。

## `doctor`

```bash
npx cdn-security doctor                               # pass/fail レポートを出力、doctor-report.json を書き出し
npx cdn-security doctor --policy policy/security.yml
npx cdn-security doctor --strict                      # warn も失敗扱いにする
npx cdn-security doctor --no-report                   # JSON レポートを生成しない
npx cdn-security doctor --out-dir build/cdn           # `build --out-dir build/cdn` の出力先を検査
```

フラグ:

- `-p, --policy <path>` — 検査するポリシーファイル（デフォルト `policy/security.yml` → `policy/base.yml`）
- `-o, --out-dir <dir>` — 検査するビルド出力先。`build --out-dir` と同じ意味で、出力先のチェックは `<dir>/edge/` と `<dir>/infra/` を調べます。デフォルト `dist`。
- `--report <path>` / `--no-report` — JSON レポートの出力先（デフォルト `doctor-report.json`）、または生成しない
- `--strict` — `warn` チェックも失敗扱いにする

以下のチェックを順に実行します。

| チェック | 失敗条件 |
| --- | --- |
| `node_version` | Node < 20.17.0 |
| `policy_exists` | `policy/security.yml` も `policy/base.yml` も見つからない |
| `policy_parses` | YAML パースエラー、またはトップレベルがオブジェクトでない |
| `policy_schema_version` | `version` がない、または CLI が対応するスキーマ（現状 v2）と不一致 |
| `env_vars_referenced_by_policy` | `routes[].auth_gate.{token_env,credentials_env,secret_env}` や `origin.auth.secret_env` が参照する環境変数のいずれかが未設定 / 空。CloudFront Functions はランタイムで env を読めないため、ビルド時に焼き込みます。空のまま通すと silent auth bypass の原因になります。 |
| `dist_edge_writable` | `<out-dir>/edge/`（デフォルト `dist/edge/`）に書き込めない |
| `dist_infra_writable` | `--out-dir` 指定時に `<out-dir>/infra/` に書き込めない。`--out-dir` を指定しない場合、デフォルトの `dist/infra/` ディレクトリを作成できない、または書き込めないときは fail ではなく `warn` です。別の出力先にビルドするパイプラインは `dist/infra/` に書き込まないためで、警告は `dist` へのビルドが失敗することを示し、`--out-dir` を案内します。 |
| `npm_dependencies` | `npm ls --depth=0 --json` が `problems[]` を返す。npm 自体がない環境では fail ではなく warn になります。 |

失敗チェックが 1 件もなければ exit `0`、あれば `1`。`--strict` では warn チェックも失敗扱いにします。デフォルトで `doctor-report.json` を書き出すので CI artifact にアップロードできます。

既定名を使う場合も入力ポリシーとは別のファイルを選び、親ディレクトリは事前に作成してください。入力と同じファイル、シンボリックリンク、複数のハードリンクを持つファイル、通常ファイル以外への出力は `DOCTOR_OUTPUT_PROTECTED` で拒否します。ファイルの入れ替わりや書き込み失敗は `DOCTOR_OUTPUT_WRITE_FAILED` になります。どちらも標準エラーに固定の診断を出して終了コード1を返します。画面だけで確認する場合は `--no-report` を使います。別の既存レポートは直接上書きするので、失敗時に一部だけ書き込まれることがあります。実行中はディレクトリを排他的に管理してください。

`doctor` と `readiness` では、ポリシーのパスに含まれる `..` をディレクトリリンクの先でたどった場合と、パスを先に正規化した場合で対象が異なると、レポート保存を拒否します。その場合はポリシーの実際のパスを直接指定してください。

出力先の2つのチェックは、存在しないディレクトリを作り、それぞれ一意のプローブファイルを排他的に作成・書き込み・削除します。既存ファイルやプローブ名のsymlinkを保護します。ディレクトリは使えるがプローブ自体が失敗した場合（一意のプローブ名が既にファイルや symlink として存在する、書き込みや削除に失敗する）は、デフォルトの `dist/infra/` を含むすべてのモードで該当チェックが失敗します。上記の warn になるのは、ディレクトリを作成できない、または書き込めない場合だけです。出力ディレクトリは後続のビルド用に残ります。

CI で `--out-dir` を使ってビルドする場合は、同じ値を `doctor` にも渡すと、実際にビルドが書き込むディレクトリを検査できます。明示した出力先に書き込めない場合は `Cannot write to <dir>/infra/: ... build will fail.` で失敗します。デフォルトの `dist/infra/` の警告でパイプラインを止めたい場合は `--strict` を使ってください。`doctor --strict` を使い、`--out-dir <dir>` でビルドする場合は、同じ `--out-dir <dir>` を doctor にも渡してください。渡さないと、ビルドが書き込まないデフォルトの `dist/infra/` が使えないだけで strict の doctor が失敗します。

### CI 利用例

```yaml
- name: 環境診断
  run: |
    npx cdn-security doctor
- name: doctor レポートをアップロード
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: doctor-report
    path: doctor-report.json
```

## `readiness`

```bash
npx cdn-security readiness
npx cdn-security readiness --target cloudflare
npx cdn-security readiness --strict
npx cdn-security readiness --fail-on-weak-waf-baseline
npx cdn-security readiness --json
npx cdn-security readiness --report readiness-report.json
```

選択した policy に対して、本番向けのリリースゲートを実行します。Cloudflare rate-limitはbuild/emit-wafと同じローカル設定判定を使います。実アカウントの契約・残りルール枠・権限・API受理・実WAFの施行を確認するものではありません。環境診断と policy validation を再利用し、そのうえで risk level、enforce mode、HTTP method 制限、レスポンスヘッダー、WAF rate limit、managed rule のカバレッジ、target 固有の未対応機能を確認します。

`fail` finding が 1 件でもあれば exit `1` です。`--strict` では warning finding も失敗扱いになります。`--json` は stdout に JSON を出力し、`--report <path>` は人間向け summary を出しつつ同じ machine-readable report をファイルに書き出します。

starter policy はローカルで使えるままにしつつ、本番 CI では弱い WAF posture を止めたい場合は `--fail-on-weak-waf-baseline` を使います。この flag は WAF baseline finding を `fail` に昇格します。対象は WAF 設定なし、rate limit なし、AWS managed rule の signal coverage 不足、`firewall.waf.scope: CLOUDFRONT` で CloudFront WAF logging が無効な場合です。

readiness report には read-only の `wafRecommendations` も含まれます。この engine は policy から `spa-static-site`、`rest-api`、`admin-panel`、`microservice-origin` の posture を推定し、managed WAF rule group と関連設定を、rationale、cost notes、false-positive notes、AWS / Cloudflare target support 付きで提案します。policy は変更しません。推奨の適用は別 change として手動で行ってください。

`--report`は選択した入力policyをfile identityで保護し、相対/絶対表記、symlink、hardlink経由の衝突も拒否します。同一実体、および既存の非通常file・symlink・複数hardlink出力は、書込み前にexit1、stdout空、固定stderr `[ERROR] READINESS_OUTPUT_PROTECTED`で拒否します。I/O失敗や実体/directoryの変化を検知した場合は`[ERROR] READINESS_OUTPUT_WRITE_FAILED`とexit1、stdout空を返し、生errorやpathを診断へ含めません。無関係な通常reportはcwd外も含めて従来どおり上書きでき、親directoryは事前に存在する必要があります。

欠落policyやdirectory policyでも、安全な別出力先には従来の評価失敗reportを保存できます。欠落入力は書込み時まで欠落している必要があり、途中で出現した入力は拒否します。解決不能な末尾symlink経由の欠落入力は、安全な参照先を確定できないため拒否します。

書込みにはcontract diffと同じwriterを使い、truncateせずopenしたdescriptorと固定した親directoryを検証してから書きます。拒否・書込み失敗時も選択policyは変更しません。reportのtransactionalな置換ではなく、truncate後の書込み失敗では無関係な出力reportが空/部分的な状態になる場合があります。一時fileは作成しません。実行中は書込み可能directoryを排他的に管理してください。最終検証後に同権限の別processが行うrename/hardlink操作までは保証しません。POSIXローカルfilesystemで検証し、Windows/network filesystemの競合挙動は未検証です。保護対象は選択policyであり、継承graph全体の追加監査ではありません。評価findings、report schema、通常のreadiness終了基準は変更しません。

## `capabilities`

```bash
npx cdn-security capabilities
npx cdn-security capabilities --json
npx cdn-security capabilities --policy policy/security.yml --target aws
npx cdn-security capabilities --policy policy/security.yml --target cloudflare --json
```

AWS CloudFront Functions、AWS Lambda@Edge、Cloudflare Workers、Terraform-backed WAF control の target 対応状況を表示します。status は `supported`、`partial`、`unsupported`、`warning-only` です。

`--policy` を指定すると、設定済み control を検出し、選択 target で partial / unsupported / warning-only になる項目を `policyEvaluation.findings` に出します。このコマンドは読み取り専用で、finding があっても process は失敗させません。automation では `--json` の出力を検査してください。

## `deploy-template`

```bash
npx cdn-security deploy-template
npx cdn-security deploy-template --target aws
npx cdn-security deploy-template --target cloudflare
npx cdn-security deploy-template --out-dir .github/workflows --force
```

GitHub Actions workflow starter を書き出します。AWS template は信頼済み job 内で edge code を build しますが、credential が焼き込まれる可能性があるため upload は infra と readiness 証跡だけに限定し、edge は同じ job から deploy します。Cloudflare template は固定バージョンの Wrangler で deploy し、生成 artifact を upload します。

template は `EDGE_ADMIN_TOKEN`、`BASIC_AUTH_CREDS`、`URL_SIGNING_SECRET`、`JWT_SECRET`、`ORIGIN_SECRET`、`CHALLENGE_SECRET`、`CLOUDFLARE_API_TOKEN`、`CLOUDFLARE_ACCOUNT_ID` などの GitHub Secrets 名だけを参照し、secret 値は含みません。Cloudflare で policy が追加の `*_env` 名を使う場合は `CDN_SECURITY_WORKER_SECRET_NAMES` を拡張してください。既存ファイルは `--force` を付けない限り上書きしません。

フラグ:

- `-o, --out-dir <dir>` — workflow の出力ディレクトリ（デフォルト `.github/workflows`）
- `-t, --target <aws|cloudflare|all>` — 生成する template（デフォルト `all`）
- `-f, --force` — 既存 workflow ファイルを上書き

出力:

- `--target` が `aws` または `all` のとき `<out-dir>/cdn-security-aws.yml`
- `--target` が `cloudflare` または `all` のとき `<out-dir>/cdn-security-cloudflare.yml`
- 書き込んだファイルごとに `[SUCCESS] Generated <path>`

成功時は exit `0` です。無効な `--target`、または `--force` なしで既存ファイルがある場合は exit `1` です。上書き拒否時は部分書き込みは行われません。

## `explain`

```bash
npx cdn-security explain
npx cdn-security explain --policy policy/security.yml
```

ポリシーのスキーマ、モード、許可メソッド、リクエスト制限、host / route の姿勢、認証ゲート、WAF 設定、レスポンスヘッダーを要約表示します。読み取り専用なので、コードレビュー、運用 Runbook、Issue 調査に使えます。

## `visualize`

```bash
npx cdn-security visualize
npx cdn-security visualize --policy policy/security.yml --target aws
npx cdn-security visualize --policy policy/security.yml --target all --format mermaid
npx cdn-security visualize --policy policy/security.yml --target cloudflare --format html --out policy-coverage.html
```

ポリシーの層、ルート、認証ゲート、WAF 対応、レスポンス設定を deterministic なフロー図として出力します。

- Edge / WAF / Origin / Response のレイヤーを可視化
- ルートと auth gate の要約
- target ごとの制御状態（enforce / monitor / target-specific / unsupported）

`--format mermaid` は標準出力へ Mermaid テキストを出すため、CI でブラウザランタイム不要です。`--format html` は同じ図を静的 HTML にし、ブラウザ閲覧時に mermaid を描画します。

フラグ:

- `-p, --policy <path>` — ポリシーパス（デフォルト `policy/security.yml` → `policy/base.yml`）
- `-t, --target <aws|cloudflare|all>` — 制御の対象 target（デフォルト `all`）
- `--format <mermaid|html>` — 出力形式（デフォルト `mermaid`）
- `-o, --out <path>` — 標準出力の代わりにファイルへ書き出す

出力:

- `--out` なし: Mermaid または HTML を標準出力へ出力
- `--out` あり: 指定パスへ artifact を書き出し、`[SUCCESS] Wrote visualization to <path>` を表示

成功時は exit `0` です。無効な `--target` / `--format`、ポリシー未存在、描画エラーは exit `1` です。

## `diff`

```bash
npx cdn-security diff
npx cdn-security diff --target cloudflare
npx cdn-security diff --out-dir dist
npx cdn-security diff --semantic --baseline policy/security.previous.yml --policy policy/security.yml --target aws
```

選択したポリシーを一時ディレクトリへコンパイルし、現在の出力ツリーと比較します。`MISSING`、`EXTRA`、`CHANGED` を表示し、生成物が古い場合は exit `1` で失敗します。

`--semantic` を付けると、2 つの policy ファイルを比較して posture 変更を表示します。PR レビュー向けに、認証ゲート削除、許可メソッド追加、CSP 弱体化、WAF ルール変更、ターゲット別の capability 差分を検知できます。

- `--policy` は比較対象（候補）policy のパスです。省略時は `policy/security.yml`（無ければ `policy/base.yml`）。
- `--baseline` は比較元 policy のパスです。省略時は `policy/base.yml` を使用します。
- `--target` は `aws` / `cloudflare` / `all` を指定し、ターゲット別の capability 変化を表示します。
- `--json` は posture diff を JSON 出力します。
- `--semantic` を付けると drift 比較ではなく posture 比較になります。

## `migrate`

```bash
./node_modules/.bin/cdn-security migrate --policy policy/security.yml
./node_modules/.bin/cdn-security migrate --policy policy/security.yml --target cloudflare --write
```

未公開候補tarballの実行ファイルを使います。省略時の`--to 2`は検証したv1→v2変換をpreviewし、ファイルを書きません。provider依存設定には`--target aws|cloudflare`を明示し、buildのAWS既定値を推測利用しません。`--write`は検証後だけin-place保存し、元bytesを保持する未存在の同directory `<policy>.v1.bak`を必要とします。有効な同version入力は--writeでも再保存しないnoopです。

stdoutは固定preview/saved/noop summary、失敗診断は固定内容でstderrへ出します。Policy本文・秘密値・不要pathは表示しません。exit0は成功/noop、1は入力/I/O/downgrade失敗、2は未対応versionまたは手動判断必須です。difficultyのclampやauth/nonceの自動disableはしません。

設定保持・保存失敗・filesystem・rollbackの保証範囲は[schema migration](./schema-migration.ja.md)を参照してください。公開1.4.0はv1であり、候補packageのversionだけではv2契約を識別できません。
