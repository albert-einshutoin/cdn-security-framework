# Edge 通過処理の性能予算と Cloudflare 予備計測

| 対象 | 根拠 |
| --- | --- |
| ローカルのループバック | [校正時の経過時間と予算](#ローカルでの校正)は基準環境に限り適用します。[再実行](#ローカルチェックの再実行)の結果は **INCONCLUSIVE** でした。 |
| real-Edge | **INCONCLUSIVE（判定保留、予算設定なし）**。[Cloudflare 予備計測](cloudflare-edge-pilot.ja.md#cpu-取得の追跡結果)ではリクエストごとの CPU 記録に欠落があります。 |

## ローカルチェックの再実行

Node.js と npm を用意し、Git で取得したリポジトリのルートで依存関係を固定版でインストールして、必要に応じてローカルチェックを実行します。計測プログラムをビルドし、ローカルの workerd と合成オリジンを使います。Cloudflare アカウントやデプロイは不要です。

```sh
npm ci --ignore-scripts
npm run benchmark:edge:check
```

**[main の 73d60df](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/package.json) での実測結果**は `INCONCLUSIVE`（終了コード 3）で、`environmentMismatch: ["workerd"]` と表示されました。[#1188](https://github.com/albert-einshutoin/cdn-security-framework/pull/1188) で workerd が `1.20261210.1` に更新されていました。この実行では予算超過はありませんでしたが、ランタイムが一致しないため合格とは判定できません。

[計測プログラム](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/src/scripts/benchmark-edge-local.ts)は `reports/` 以下のレポートのパスを出力します。`rows` で予算との比較を、`aggregate.series` で経過時間とクライアントおよび workerd プロセス全体のリクエストあたり平均 CPU 時間（µs）を確認できます。workerd の CPU を取得できない場合は `null`、実 Edge の CPU は常に `UNKNOWN` です。校正ファイルに CPU の実測値や上限はありません。

| 終了コード | 意味 |
| --- | --- |
| 0 | 環境が一致し、合格（PASS） |
| 1 | 応答の検証失敗、または環境一致時の判定対象の予算超過（FAIL） |
| 2 | 予算データの不正や起動失敗などのエラー（Error） |
| 3 | 計測後に環境の不一致が判明し、判定保留（INCONCLUSIVE） |

## ローカルでの校正

[登録済みの予算](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/benchmarks/edge/local-budget.json)の基準環境は Darwin arm64、Apple M4（CPU 数 10）、Node.js `v24.22.1`、workerd `1.20261202.1` です。チェックはこれらの項目を照合します。バックグラウンド負荷は検出できません。校正時のソースの HEAD `7ee2008`、ツリーと生成物のハッシュは `calibration.identity` に記録されています。

各系列は同時実行数 1 で、毎回ウォームアップ 200 件の後に 1,000 件を測定します。表の各セルはクライアント側の経過時間の分位点ごとに、**校正 5 回の中央値 / 予算（ms）** を示します（`series[].quantiles` の `medianMs` と `budgetMs`）。チェックでは新たに 3 回測定し、各分位点の中央値を予算と比較します。**計測時間の判定条件は p50 が予算以下であることです。** p95 と p99 はホストの負荷による変動が大きいため参考値です。

各分位点の相対許容幅は、10% と、校正時の範囲（最大値と最小値の差）を中央値で割った値の 2 倍のうち、大きい方です。中央値に、0.2 ms と中央値に相対許容幅を掛けた値のうち大きい方を加えて予算とします。中央値、相対許容幅、最終予算はそれぞれ小数第 4 位までに丸めます。

[入力](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/src/scripts/edge-benchmark-fixture.ts)は通常転送、[正規表現 256 件](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/src/scripts/benchmark-edge-k6.ts)、空白で埋めた 64 KiB の GraphQL、1 MiB の HMAC 署名、RS256/JWKS です。各入力を素通しの対照（`bare`）と生成 Worker に送ります。`-deny` の入力も対照ではオリジンへの到達が必要です。生成 Worker ではウォームアップ中も含め、オリジン到達を示すヘッダーがなく、所定の拒否ステータスが返ることを確認します。

| 系列 | p50（判定） | p95（参考） | p99（参考） |
| --- | ---: | ---: | ---: |
| `basic/bare` | 0.2678 / 0.4678 | 0.3630 / 1.7290 | 0.7661 / 3.0499 |
| `basic/generated` | 0.2884 / 0.4884 | 0.3522 / 0.6922 | 0.8549 / 1.3455 |
| `method-deny/bare` | 0.2698 / 0.4698 | 0.3747 / 0.8133 | 0.7455 / 1.4061 |
| `method-deny/generated` | 0.2493 / 0.4493 | 0.2902 / 0.6616 | 0.3544 / 1.1458 |
| `regex/bare` | 0.3058 / 0.5058 | 0.4097 / 0.9307 | 0.5720 / 1.5150 |
| `regex/generated` | 0.3680 / 0.5680 | 0.5530 / 2.2490 | 0.7377 / 4.3645 |
| `regex-deny/bare` | 0.2739 / 0.4739 | 0.3381 / 0.5611 | 0.5120 / 2.2666 |
| `regex-deny/generated` | 0.2640 / 0.4640 | 0.3410 / 0.5410 | 0.5287 / 1.3117 |
| `graphql/bare` | 0.3467 / 0.5487 | 0.5673 / 1.8691 | 1.0890 / 3.5708 |
| `graphql/generated` | 0.4133 / 0.6133 | 0.7188 / 1.8390 | 1.5633 / 3.3584 |
| `graphql-deny/bare` | 0.3356 / 0.5356 | 0.4284 / 0.7126 | 0.6457 / 1.5881 |
| `graphql-deny/generated` | 0.2935 / 0.4935 | 0.4012 / 1.0530 | 0.6065 / 2.3269 |
| `hmac/bare` | 1.4271 / 1.9641 | 2.3423 / 3.6587 | 3.1508 / 6.2490 |
| `hmac/generated` | 2.1792 / 2.8310 | 3.1773 / 5.5028 | 3.9503 / 7.4277 |
| `rs256/bare` | 0.2653 / 0.4653 | 0.3027 / 0.5169 | 0.3893 / 1.1295 |
| `rs256/generated` | 0.3202 / 0.5202 | 0.3933 / 1.0157 | 1.0611 / 1.7153 |
| `rs256-deny/bare` | 0.2747 / 0.4747 | 0.3296 / 0.6680 | 0.4117 / 1.5307 |
| `rs256-deny/generated` | 0.2637 / 0.4637 | 0.3063 / 0.9219 | 0.3665 / 1.6417 |

## CPU 取得の追跡結果

**実 Cloudflare の判定は引き続き INCONCLUSIVE です。** [#1114](https://github.com/albert-einshutoin/cdn-security-framework/pull/1114) の [`a9d56f7`](https://github.com/albert-einshutoin/cdn-security-framework/blob/a9d56f72357b3d99c3ba097a794bac9d90ea50db/docs/benchmarks/cloudflare-edge-pilot.md#L107-L253) には次の欠落が記録されています。

- **2026-10-17** — Service Binding 経由では入口の拠点情報が欠けました。直接呼び出しの予備計測で CPU を照合できたのは測定 120 件中 111 件でした。1 MiB の対照同士の比較は HTTP エラーで停止し、別の試行で CPU を保存ログと照合できたのは 996/1,000 件でした。その後の 1 MiB の調査では、保存ログで対照 195/200 件、生成側 200/200 件、ライブ配信では両方合わせて 73/400 件を照合できました。別経路の記録は合算していません。
- **2026-10-18** — 最初の試行は配備確認中に負荷をかける前に停止しました。次の試行では、通常転送の対照側で最初に CPU を照会したところ、測定対象の 2 ID のうち M1 だけが返りました。M1 は KIX で CPU 0 ms、経過時間 6 ms でした。M0 は **UNKNOWN** のままです。生成側の CPU 照会と GraphQL・HMAC の負荷試験に進む前に停止しました。
- **2026-10-21 JST** — PR 本文によると、既存ログだけを[4 条件](https://github.com/albert-einshutoin/cdn-security-framework/blob/a9d56f72357b3d99c3ba097a794bac9d90ea50db/docs/benchmarks/cloudflare-edge-pilot.ja.md#L298-L309)で再照会しました。元の条件と、時間範囲・イベント種別・サービスキーを個別に変えた条件のすべてで `COMPLETED`、`ABR=1`、`sampleInterval=1` でしたが、M1 だけが見つかり、M0 は取得できませんでした。追加の行は準備確認とウォームアップでした。原因は **UNKNOWN** です。

以下はこれらの試行より前の予備計測です。ローカルの経過時間から実 Edge の CPU や遅延の予算は設定できません。

## 生成Cloudflare Workerの予備計測 — 2026-10-16

状態：**部分測定で失敗、資格判定INCONCLUSIVE**。関連：[Issue #1026](https://github.com/albert-einshutoin/cdn-security-framework/issues/1026)。この予備計測では Issue を完了とせず、実 Edge の性能基準も設定しません。

### 環境・負荷

- compiler commit：[`7f1e1c4a1d2d5e02565b71c728566d7eff2bf048`](https://github.com/albert-einshutoin/cdn-security-framework/commit/7f1e1c4a1d2d5e02565b71c728566d7eff2bf048)。source tree `45198d20e9138dfe7ec93e5a4c73a2d9f83053c9` はmainのmerge `597335d5e3a97eedc74a1adf31e30cb0f01bf47d` と同一です。
- 実Cloudflare Workers Free、compatibility date `2026-10-12`、flag `global_fetch_strictly_public`。検証gateway → Service Binding → 生成Workerまたは `fetch(request)` のno-op → 合成HTTP origin。JWKS・認証値も合成fixtureです。生成コードに計測処理を挿入せず、`--no-bundle` でデプロイしました。deployment versionを保存しましたが、remote module bytesの再download・hash照合は未実施です。
- 通常GET、正規表現256件・約8KiBパス、GraphQL 64KiB、1MiB本文署名、RS256/JWKSの5ケース。選定した正常・拒否、転送内容、hash、署名、security headerに正当性チェックを設けました。
- 入力は合成値です。GraphQL 64KiBは小さなqueryを空白で埋め、8KiBパスはASCII反復、1MiB署名本文は同じASCII文字を反復しています。同じbyte数の複雑な本番入力を代表するものではありません。
- 同時client要求は最大4件、開始頻度は最大50件/秒に制限。上限付きclosed-loop試験で、固定throughputの維持や飽和性能は測定していません。PoPはKIX/PDXが混在しました。
- 予定は各case・variant・runでwarmup100件＋測定500件を3周、別のno-op A/A区間も用意。実際は8,809要求を開始し、500件の測定区間13個＝6,500件を保存しました。完了series＋smokeの個別行は8,314件。中断seriesの495件は個別保存しておらず、結果分類はunknownです。

### CPUの観測値

以下は**pilot全体のproviderログ集計表示値**です。起動・smoke・warmup・完了/中断した測定区間を含み、各500件の測定区間だけのCPU分布ではありません。今回の専用Worker名prefixに限定し、Worker別に `$workers.cpuTimeMs` を集計しました。有効CPUサンプル数、元データの分解能、query sampling、分位点推定の精度は未確認です。`uniq($metadata.requestId)` をCPUサンプル数には採用していません。

|生成ケース|CPU p50 ms|CPU p95 ms|CPU p99 ms|
|---|---:|---:|---:|
|通常転送|1|1|2|
|正規表現256件・約8KiBパス|1|2|5|
|GraphQL 64KiB|1|3|6|
|HMAC本文署名1MiB|3|5|15|
|RS256/JWKS|1|4|7|

複数入力を共有するno-opの表示は1 / 1 / 2msでした。分位点を差し引いて各機能の追加CPUにすることはできません。gateway・originは別系列とし、Service BindingのCPU rollup帰属が未確定なため分位点を加算していません。RS256には初回鍵取得と後続要求が混在し、全isolateのcache hitは証明していません。

GraphQL Analyticsでは、通常通過・生成物のrun 0だけCPU p50/p95/p99推定 **0.941 / 1.369 / 2.028ms** を取得しました。送信500件に対する推定要求数は520、`avg.sampleInterval` は約4.19、quantile reservoirのNはunknownです。CPU/wallのraw fieldはmicrosecondsで、msへ換算しました。残り16/17区間では対象Workerのデータが空で、時間を置いた1回の再確認でも空だったため **UNKNOWN** を保持しています。API rate limitによりlifetime queryも未完了です。この推定値とpilot全体のログ表示は母集団が異なり、混合しません。

### クライアント応答時間

5ケースがそろった比較はrun 0のみです。各cellは個別500件のnearest-rank分位点、単位ms。client開始から応答本文drainまでを測定し、network、gateway、origin、本文転送、PoP混在を含みます。

|入力|no-op p50 / p95 / p99 ms|生成物 p50 / p95 / p99 ms|
|---|---:|---:|
|通常転送|22.751 / 131.785 / 140.127|23.606 / 131.429 / 133.865|
|正規表現・約8KiB|22.436 / 38.248 / 134.674|25.877 / 131.805 / 134.027|
|GraphQL 64KiB|32.826 / 137.534 / 157.774|39.758 / 143.144 / 155.617|
|HMAC 1MiB|124.535 / 187.969 / 203.523|123.405 / 190.694 / 201.849|
|RS256|26.485 / 131.179 / 135.254|24.325 / 132.163 / 138.255|

PoPの比率差だけでもp95は大きく動きます。正規表現の差や、生成物の分位点がno-opより低いことからコードの退行・改善を断定しません。製品の旧/新revision比較は行っていません。run 1の補足区間は[集計JSON](cloudflare-edge-pilot.json)に分けて保存しています。

### 失敗・削除・証跡の限界

2周目のno-op・1MiB経路で**検証gateway**がHTTP 503、`Worker exceeded CPU time limit.` となりました。provider invocation表示はCPU 10ms / wall 34ms。この経路は生成HMACコードを通りません。gatewayは本文を保持・連結・転送しますが、内部処理ごとの消費msはprofileしていません。fixture失敗から製品不具合へ帰属せず、plan・CPU上限も引き上げていません。

この試行は364.727秒で検証Worker8個すべての削除確認まで終了しました。それ以前のデプロイ試行は負荷開始前にhost再起動で中断し、15分以内の削除を達成できませんでした。8名前の不存在を確認してから1回だけ再試行しました。両試行のresourceは削除済みです。既存site、DNS、route、権限、契約は変更していません。

公開JSONは選定した集計値・負荷条件・ローカル保持証跡のSHA-256を含みます。全raw log、cloud runner/fixture、個別CPUサンプルは公開しておらず、**第三者が独立して再現できるbenchmark packageには未到達**です。認証情報、account識別子、デプロイURL、ローカルpath、raw request headerは掲載しません。文書CIで過去測定を再実行することもありません。

### 正式なベンチマークに必要な条件

1. **測定fixtureの適格性。** 入力上限・正当性oracleを保ち、gatewayの不要な本文copyを減らし、そのoverheadを独立計測します。負荷hostを失っても削除できる仕組みが必要です。fixture上限・エラーは測定無効とし、閾値を緩めて成功扱いにしません。
2. **観測値と母集団の結合。** compiler、policy/input hash、生成bytes、deployment version、runtime/plan、PoP、request ID、区間を固定・記録します。対象WorkerのCPU/wallを単位・分解能・sampling率・完全性と共に取得し、欠落・エラー・timeout・打ち切りも残します。Worker実行前のCDN WAF/cache応答を生成コードの性能へ帰属しません。
3. **条件の分離。** 正常、早期/後段拒否、本文/path/header境界、JWT/JWKS cold/cache hit、GraphQL、regex、DLP、対応攻撃群に期待結果を定義。PoP、platform/event stage、cache、同時数を分離し、同じfixtureでno-opと生成物を交互に測定し、no-op A/Aも確認します。
4. **負荷方式と実際の負荷。** 固定同時数と固定到着率を測り分け、送信待ち、開始できなかった要求、error、throughput、client資源上限を記録します。HTTP負荷ツールで得るclient latencyとは別に、Edge CPUのprovider telemetryが必要です。
5. **統計・回帰基準の資格確認。** 案は比較可能なcase/variantごとに測定1000件×3run以上。A/A安定性とtelemetry完全性を満たしてからp95を評価します。p99はまず10000件×5runなどの大きな調査でtailの変動・時間相関を確認するまで記述値とします。これらはプロジェクト案で、普遍的な統計的十分性を保証しません。run/PoPの分位点は平均せず、相対閾値には計測誤差を超える絶対floorと明示的baseline reviewを設けます。実 Edge の閾値は設定していません。

### 利用できる既存ツール・公開スイート

今後の候補として調査したもので、今回の文書変更で導入・実行していません。

|ツール・スイート|用途|適用範囲|
|---|---|---|
|[Grafana k6](https://grafana.com/docs/k6/latest/using-k6/scenarios/executors/constant-arrival-rate/)・[thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/)|シナリオ、固定到着率、分位点・エラー閾値|十分なVUを確保し、dropped iterationsも報告。CPUはprovider側で取得。|
|[Vegeta](https://github.com/tsenart/vegeta)|一定rateのHTTP負荷とレポート|製品固有の入力・oracleを併用。Edge securityの共通scoreではない。|
|[wrk2](https://github.com/giltene/wrk2)|一定throughput・coordinated omissionを考慮したlatency測定|READMEがlatencyの約±1ms粒度を明記。sub-msのCPU費用の確定には使わない。|
|[OWASP CRSの回帰入力群](https://github.com/coreruleset/coreruleset/tree/main/tests/regression/tests)・[go-ftw](https://github.com/coreruleset/go-ftw)|HTTP security回帰入力の再利用。cloud modeはHTTP statusで判定|対応controlを選び、本製品の契約に期待結果を合わせる。正当性corpusだけで性能負荷の定義にはならない。|
|[OWASP Benchmark](https://owasp.org/projects/benchmark)|Java/Pythonの脆弱性検出ツール評価|ASTツール向けで、生成Edge CPUの測定をそのまま代替しない。|

本プロジェクトでは **k6＋版を固定した既存workload/oracle＋provider CPU証跡** を基本とし、対応するCRS入力を正当性検証に取り入れる設計が妥当と考えます。確認した資料に、生成Edge CPU・latency・全security動作を一つの標準scoreで満たすものはありません。他のスイートが存在しないという主張ではありません。

provider一次資料：[invocationのCPU/wall field](https://developers.cloudflare.com/changelog/post/2025-04-09-workers-timing/)、[metrics・reservoir分位点・CPU rollover](https://developers.cloudflare.com/workers/observability/metrics-and-analytics/)。
