# ロードマップ

このロードマップはreleaseと製品採用順の正本サマリーです。実装の
source of truth は code・test・package とリンクされた Issue であり、個別の
Acceptance Criteria を置き換えません。

## 1. Product thesis

`cdn-security-framework` は **Application-aware Edge Security Compiler** です。
宣言 API、実装 source、許可 policy 面、実行時 evidence を比較し、人が
review した policy だけを CDN / edge / WAF artifact へ compile します。

CDN、WAF、DDoS、bot、CAPTCHA engine 自体を再実装しません。Product loop は
**Generate → Diff → Review → Apply** です。AI は finding の説明だけを行い、
Allow / Block / Severity / Exit を決定しません。

上記はProductの方向です。現在の比較経路とPlannedの境界は次の状態表を参照してください。

## 2. 4つの Truth と Evidence

| View | Source | 意味 |
| --- | --- | --- |
| Declared API | OpenAPI | チームが宣言した API |
| Implemented API | Source AST | source から静的に確認できる API |
| Allowed API | Security Policy / CDN / WAF | edge が許可するよう設定された面 |
| Observed Evidence | Runtime security event | 実行時に観測された security decision |

これらを暗黙に統合したり優先順位で上書きしたりしません。不一致は決定論的な
finding として返します。Runtime に観測がないことは route 削除・enforce の根拠に
ならず、guard がないことも public access の証明ではありません。

## 3. 現行リリースと main の状態

2026-10-26に照合した技術基準はmain `31975ebcf9862ba040905c1a693fe17714b5a5fd`です。公開済み **1.4.0 / Policy schema 1**、未公開 **2.0.0-rc.0 / Policy schema 2**、将来の正式 **2.0.0**は別状態です。[main artifactの独立照合](quickstart.ja.md#1-未公開schema2候補を空のconsumerへ導入)を使い、最終source/harness/tree/run/attempt/tgz/lockをpackage外の[#1024](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024)へ固定します。同梱docsへ最終tgz自身のhashを固定しません。

下表の2026-09-22/main111f995へのlinkは過去の基盤実装の証拠です。追加した有界modelとlocal artifact検証は、それぞれ#1119/#1123の受入記録に範囲を固定しています。Phase全体の完了・実Cloud・H01・RC GO・公開へ拡大しません。

以下は main の実装状況です。上記の技術基準を確認した後に加わった機能は未公開で、その時点の検証対象には含まれません。

| Area | Status | Evidence / boundary |
| --- | --- | --- |
| Released package | v1.4.0 | [v1.4.0 tag](https://github.com/albert-einshutoin/cdn-security-framework/releases/tag/v1.4.0) |
| Contract / trust foundation (#271–#275) | Implemented | [Contract tests](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/contract/) / [Public contract](./programmatic-api.ja.md) |
| OpenAPI-aware policy (#276–#284) | Implemented | [OpenAPI tests](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/openapi/) / [OpenAPI guide](./openapi-integration.ja.md) |
| Declared ↔ allowed drift (#285–#293) | Implemented | [Drift tests](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/contract/contract-drift.test.ts) / [Reporters](https://github.com/albert-einshutoin/cdn-security-framework/tree/111f995bd35d3b24bdd1ee7dd72c35bce19f9170/test/reporters/) |
| NestJS Source Analyzer core (#294–#300) | Implemented / Experimental | [Source guide](./source-analysis-nestjs.ja.md); programmatic/static only |
| Source-aware standard CLI | Planned v2.1.0 | [#531](https://github.com/albert-einshutoin/cdn-security-framework/issues/531) |
| Policy schema 2 / migration | Implemented on main / unpublished | [#1023](https://github.com/albert-einshutoin/cdn-security-framework/issues/1023) / [PR #1033](https://github.com/albert-einshutoin/cdn-security-framework/pull/1033) |
| Auth/cache verification model | Implemented bounded/internal core on main; unpublished | [#1119](https://github.com/albert-einshutoin/cdn-security-framework/issues/1119) / [PR #1122](https://github.com/albert-einshutoin/cdn-security-framework/pull/1122); model-only verdict and independent witness, no deployed auth proof |
| Cloudflare artifact HTTP verification | Implemented bounded/local MVP on main; unpublished | [#1123](https://github.com/albert-einshutoin/cdn-security-framework/issues/1123) / [PR #1124](https://github.com/albert-einshutoin/cdn-security-framework/pull/1124); 成果物とランタイムを固定し、独立したローカル HTTP 検査に合成サイトのケースを追加 [#1145](https://github.com/albert-einshutoin/cdn-security-framework/pull/1145)。実環境や AWS のキャッシュ動作は未検証 |
| Next.js advisory guard and diagnostics | Experimental / opt-in | 単一の npm アプリが[対象](./openapi-policy-candidates.ja.md)。影響を受けるセルフホスト環境でガードを生成するのは CVE-2025-29927 のみ。ほかの5件は診断のみ。関連する [#1120](https://github.com/albert-einshutoin/cdn-security-framework/issues/1120) と [#1125](https://github.com/albert-einshutoin/cdn-security-framework/issues/1125) を参照。 [#1121](https://github.com/albert-einshutoin/cdn-security-framework/pull/1121) [#1126](https://github.com/albert-einshutoin/cdn-security-framework/pull/1126) [#1183](https://github.com/albert-einshutoin/cdn-security-framework/pull/1183) |
| Cloudflare Free preflight | Experimental / opt-in | [WAF コンパイラ](./architecture.ja.md) の `--cloudflare-free` で上限をローカル検査。保存済みの構成情報は任意。アカウントへの照会なし。 [#1141](https://github.com/albert-einshutoin/cdn-security-framework/pull/1141) |
| Cloudflare Free static-site profile | Experimental / opt-in | `firewall.waf.cloudflare_static_site` は Free モードの WAF コンパイラ専用。Worker と AWS は対象外。 [#1147](https://github.com/albert-einshutoin/cdn-security-framework/pull/1147) |
| Cloudflare event review | Experimental / opt-in | [CLI のサンプル](./cli.ja.md) は既定の monitor 入力と `analyze --format cloudflare-events` を区別。後者は合成データ専用で自動適用なし。 [#1151](https://github.com/albert-einshutoin/cdn-security-framework/pull/1151) [#1156](https://github.com/albert-einshutoin/cdn-security-framework/pull/1156) |
| Build output checks | Implemented | `doctor --out-dir <dir>` で両方の出力先を検査。既定の `dist/infra/` にアクセスできない場合だけ警告。プローブ自体のエラーは失敗。 [#1154](https://github.com/albert-einshutoin/cdn-security-framework/pull/1154) [#1181](https://github.com/albert-einshutoin/cdn-security-framework/pull/1181) |
| Auth/cache regression gate | Experimental / opt-in | 2つのコミットで [AWS / Cloudflare モデルの対応範囲](./auth-cache-supported-subset.ja.md) を比較。内部スクリプトは必須範囲が UNKNOWN なら通過させず、製品 CI では自動実行しません。 [#1157](https://github.com/albert-einshutoin/cdn-security-framework/pull/1157) [#1158](https://github.com/albert-einshutoin/cdn-security-framework/pull/1158) [#1185](https://github.com/albert-einshutoin/cdn-security-framework/pull/1185) |
| Saved deployment evidence | Internal / experimental | [保存済みの記録](./architecture.ja.md) を成果物に紐付け、plan・apply・observe ごとに Cloudflare のカスタムルールと生成ルールを比較。実環境の状態は不明。 [#1139](https://github.com/albert-einshutoin/cdn-security-framework/pull/1139) [#1149](https://github.com/albert-einshutoin/cdn-security-framework/pull/1149) |
| Local Edge benchmark | Opt-in / development only | [ローカルの予算と実環境の CPU](./benchmarks/cloudflare-edge-pilot.ja.md) は別計測。再計測は workerd のバージョンが不一致で、実環境は CPU データが不完全。どちらも INCONCLUSIVE。 [#1184](https://github.com/albert-einshutoin/cdn-security-framework/pull/1184) [#1187](https://github.com/albert-einshutoin/cdn-security-framework/pull/1187) [#1188](https://github.com/albert-einshutoin/cdn-security-framework/pull/1188) [#1196](https://github.com/albert-einshutoin/cdn-security-framework/pull/1196) |
| v2.0 release preparation | Operational hardening / not RC GO | [#529](https://github.com/albert-einshutoin/cdn-security-framework/issues/529) / [#895](https://github.com/albert-einshutoin/cdn-security-framework/issues/895) |

## 4. Version Release Train

Phaseはrelease版ではありません。v2.1後の版と日付は未採用で、旧milestone名から推測しません。製品採用のEntry・互換性・pilot・費用・Midpoint/RC判断は[#270](https://github.com/albert-einshutoin/cdn-security-framework/issues/270)と[#872](https://github.com/albert-einshutoin/cdn-security-framework/issues/872)が正本です。

| Release / phase | Canonical owner | Outcome | Entry / status |
| --- | --- | --- | --- |
| v2.0.0 | [#529](https://github.com/albert-einshutoin/cdn-security-framework/issues/529) | Contract Foundation / schema 2 / safe migration | Operational hardening; H01 / #1024 / #542 / #895 / #571 gates remain |
| v2.1.0 | [#531](https://github.com/albert-einshutoin/cdn-security-framework/issues/531) | Source-aware Contract Diff MVP | Planned product; #545 Entry, pilot and release gates remain. [PR #1090](https://github.com/albert-einshutoin/cdn-security-framework/pull/1090) is merged into dev/2.1-source-aware, not main |
| A | [#533](https://github.com/albert-einshutoin/cdn-security-framework/issues/533) | Verification Core / accuracy and onboarding hardening | Bounded #1119 core implemented; product adoption and remaining hardening planned after #531 post-release review |
| B | [#534](https://github.com/albert-einshutoin/cdn-security-framework/issues/534) | Runtime / Artifact & Deployment Verification | ローカル成果物の MVP、合成イベントのレビュー、保存済み記録の比較を実装。イベントとデプロイの残作業には Phase A の採用が必要 |
| C | [#1118](https://github.com/albert-einshutoin/cdn-security-framework/issues/1118) | Security Equivalence, common AWS/Cloudflare subset | Planned; adopted A/B model and evidence contracts; equivalence is not safety |
| D | [#536](https://github.com/albert-einshutoin/cdn-security-framework/issues/536) | CI Regression Guard / composition and governance | Planned; adopted A → B → C; no silent weakening or automatic apply |
| GA | [#537](https://github.com/albert-einshutoin/cdn-security-framework/issues/537) | Public Contract / Provider maturity | Planned after A → B → C → D; version not adopted |
| Optional after GA | [#539](https://github.com/albert-einshutoin/cdn-security-framework/issues/539) | Editor / LSP / VS Code | Not adopted; real demand and GA Entry; not a GA prerequisite |

#1119/#1123は明示された有界scopeでmain受入済みの技術成果です。製品採用順やH01・公開Gateを免除せず、#533/#534のpilot、精度/導入、event/deployment等の残るACを完了にしません。独立した試作は明示scopeで進められますが、Verifierを#529/#531の新しい公開前提にはしません。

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

## 6. Review cadence と release gate

### 2.0.0 の公開範囲

API 開発者がローカルで OpenAPI 3.0/3.1 を検査し、既存の Policy を変更せずに候補を生成し、仕様の宣言と Policy の許可の差をレビューできることを目標とします。対応範囲内で AWS / Cloudflare 向けの成果物を生成します。

| RC 選定前の確認順 | 利用者が確認できること | 照合先 |
| --- | --- | --- |
| 1. 診断と CI 判定 | 問題のあるルートとメソッドから根拠と修正案を追える。全体の `request.allow_methods` とルート別制約を区別し、判定不能な範囲が分かる。`--fail-on never` の終了コード 0 だけで安全と判断しない。 | #890 / #1024 |
| 2. 候補のレビューと対処 | 元の入力を保持し、候補と `.meta.json` の省略理由を確認して修正または期限付き例外を選べる。Text、JSON、SARIF、GitHub Summary で件数と抑制の扱いを確認できる。 | #890 / #1024 |
| 3. 導入と移行 | 空の環境で日英のサンプルを試し、両ターゲットの対応範囲を確認できる。配布物と文書の版表示が一致し、schema 1 のバックアップ、schema 2 への移行、隔離環境での 1.4.0 への復旧を再現できる。 | #890 / #1024 / #542 |

ルート別メソッド制限の新規実装、自動適用、新規 CDN、追加の CVE 対応、実クラウドの動作保証は対象外です。第3節の実験機能はその扱いを維持します。Source-aware 標準 CLI は [#531](https://github.com/albert-einshutoin/cdn-security-framework/issues/531)、エディタ連携は [#539](https://github.com/albert-einshutoin/cdn-security-framework/issues/539) で扱います。

### 初回導入の実測（H01）と受入判断

同じ RC を使い、評価者が英語版と日本語版の手順をそれぞれ実施します。依存関係の事前準備は計測から外します。空の環境への導入から最初の有用な Finding までの時間、本人によるルール・ルート・根拠の説明、補助の有無、ローカル Summary までの総時間と10分目標の結果を言語別に記録します。自動テストと AI による操作は補足資料です。

- `evaluatorClass=novice` は候補の実装に関わっていない初学者の実測に限ります。
- オーナーまたは実装者の実測は [PR #1182](https://github.com/albert-einshutoin/cdn-security-framework/pull/1182) に従い `evaluatorClass=maintainer` とします。検証器はこの値を受理します。初学者の理解度と10分目標は未確認のままです。

**2.0.0 の受入方針（2026-12-26）** — オーナー本人が日英の両方を実測し、`maintainer` として記録します。[#529](https://github.com/albert-einshutoin/cdn-security-framework/issues/529)、[#890](https://github.com/albert-einshutoin/cdn-security-framework/issues/890)、[#1024](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024)、[#542](https://github.com/albert-einshutoin/cdn-security-framework/issues/542)、[#895](https://github.com/albert-einshutoin/cdn-security-framework/issues/895) に残る初学者必須の記載との相違は、この決定を参照して照合します。初学者の理解度と10分目標は公開後に [#545](https://github.com/albert-einshutoin/cdn-security-framework/issues/545) で評価します。実測が済むまで、独立した技術監査を進めつつ #890・#1024・#542 の最終完了と RC GO を保留します。

### 候補の選定から公開後まで

1. **RC を固定する。** [#541](https://github.com/albert-einshutoin/cdn-security-framework/issues/541) の確認項目を引き継ぎ、修正を終えた main push の成功 run / attempt、source・harness・tree、tgz と consumer lock の SHA-256 を #1024 に記録します。[#887](https://github.com/albert-einshutoin/cdn-security-framework/issues/887)、[#889](https://github.com/albert-einshutoin/cdn-security-framework/issues/889)、[#891](https://github.com/albert-einshutoin/cdn-security-framework/issues/891) の監査と #890 の自動検証・H01 を同じ候補で照合します。
2. **公開準備の開始を判断する。** オーナーが #895 で対象 RC と判断理由を記録します。GO には #1024 完了、#542 PASS、#529 の公開前必須項目の P0 / P1 残件ゼロ、必須チェックとブランチ保護の確認が必要です。#895 の停止条件に該当すれば修正または範囲を縮小して再評価します。残せる制約は、主要な操作と製品・安全性・互換性の要件を守り、危険な回避策を要さず、文書・リリースノートと追跡先に明記したものに限ります。
3. **正式版を照合する。** GO 後の [#571](https://github.com/albert-einshutoin/cdn-security-framework/issues/571) では `package.json` と `package-lock.json` の版を 2.0.0-rc.0 から 2.0.0 に変更し、`CHANGELOG.md` と `CHANGELOG.ja.md` を更新します。この4ファイルの許可された変更を超える場合は RC を選び直し、再評価範囲を確認します。
4. **公開を別途承認する。** 最終 main push 成功後、オーナーは RC と正式版の識別情報、日英の評価、最終差分の影響を #890 の `CSF_H01_ASSESSED_V1` に結び付け、#895 に `CSF_RELEASE_APPROVAL_V1` を記録します。[公開手順](./supply-chain.ja.md)に従い、未充足ならタグ作成前に停止します。
5. **公開結果を確認する。** #571 で npm の版・integrity・provenance と新規インストール後の CLI / API を確認した後、#545 で初回の所要時間、CI 導入、継続利用、誤検知、移行時の問題を実測し、#531 の着手判断に使います。

[#1013](https://github.com/albert-einshutoin/cdn-security-framework/issues/1013) Decision Aはmajor再分類を確定済みです。Stable v1.5.0 NO-GO（[#544](https://github.com/albert-einshutoin/cdn-security-framework/issues/544)）と旧監査[#555](https://github.com/albert-einshutoin/cdn-security-framework/issues/555)は履歴として保持し、新候補の受入を代用しません。#895のGO、#571のversion変更・release PR、tag/npm公開、Issue closeは別状態です。schema2のmain反映だけでは公開可能とは判断しません。

## 7. Status の定義

- **Implemented**: 明記したscopeのACとcode/test/package evidenceがある。有界/internalの実装は親Phaseの完了や公開を意味しない。
- **Operational hardening**: core はあるが release/package/docs または pilot evidence が不足。
- **Experimental**: 到達可能だが compatibility 保証を意図的に限定。
- **Planned**: 明記したscopeの実装が未完了。実装済み・未公開とは区別する。
- **Research**: feasibility または adoption が未決定。

Issue を close しただけでは Status は変わりません。

## 8. Enabling lane と過去 track の対応

| 過去の作業 | 現在の行き先 |
| --- | --- |
| Cloudflare/auth と compiler test | 現行の implemented foundation / operational hardening |
| Issue と docs の整合 | 現行の docs/status governance |
| monitor/observability と multi-CDN parity | A hardening / B Runtime Evidence |
| overlay/inheritance と governance helper | D Policy Governance |
| Stable API / provider 方針 | GA; version not adopted |
| Rust/WASM と追加 CDN の調査 | Research backlog |

旧 Track A–G は履歴の説明であり、別の release plan ではありません。

旧版名は採用済みの将来releaseを意味しません。未完了ACの正本は各Epicへ保持します。

| 過去の版label | 現在の責任 |
| --- | --- |
| v2.2.0 | #533 Aと残る精度/導入hardening |
| v2.3.0 | #534 B |
| v2.4.0 | #536 D |
| v3.0.0 | #537 GA |
| v3.1.0 | #539 optional |

## 9. 共通 release contract

各 release work item は [#529 release train](https://github.com/albert-einshutoin/cdn-security-framework/issues/529) に従います。1 Issue = 1 PR、明示的な input/output/error contract、normal/boundary/error/malicious test、privacy/resource limit、EN/JA docs、compatibility evidence、rollback 手順を必須にします。

Release evidence は次を示します。

- 決定論的な Contract / Finding / Report output。
- report/package に secret、raw request body/query、PII、developer の absolute path がないこと。
- provider capability 差と unknown/partial result が明示されること。
- clean npm install、supported Node matrix、API/CLI/package smoke、hosted CI。
- breaking schema または public API の判断には migration と rollback があること。

## 10. Status 更新ルール

code/test/package evidenceと対応するIssueで実装状態を確認し、その根拠が存在してからこのroadmapを更新します。英語版と日本語版は意味を一致させ、
全 release gate を owner にリンクし、future/experimental feature を Released と表現しません。
