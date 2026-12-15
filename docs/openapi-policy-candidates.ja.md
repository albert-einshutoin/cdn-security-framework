# OpenAPI Policy Candidate

`cdn-security openapi generate-policy`は、人間がレビューするためのPolicy
Candidateと、決定的なmeta sidecarを生成します。`policy/security.yml`の読込・
merge・上書きは行わず、生成物をdeployすることもありません。

## Mapping Contract

| OpenAPI / Recommendation | Policy Candidate | 規則 |
| --- | --- | --- |
| operation methodの和集合 | `request.allow_methods` | OpenAPIのroutes capabilityが`complete`で、application inputを渡さない場合だけglobalに採用します。それ以外は省略として報告します。現行route matcherはOpenAPI pathを完全一致で表現できないため、route別method制約は省略として報告します。 |
| 全operationで必須のheader | `request.block.header_missing` | 共通部分を選択profileのbaselineへ追加します。route固有の必須headerは省略として報告します。 |
| 有限なquery・URI limit Recommendation | metaの`omittedRecommendations` | OpenAPIは未宣言query parameterを禁止しないため、宣言済みparameterを閉じた上限とみなさず、選択profileのlimitを保持します。 |
| route固有のmethodまたはheader | metaの`omittedRecommendations` | Policyのpath prefixは子pathにも一致するため、OpenAPIの完全一致pathより広くなります。 |
| request content type、body size、parameter制約 | metaの`omittedRecommendations` | 現行Policy schemaに同等のrequest controlがありません。架空fieldや近似controlは出力しません。 |
| Bearer、OAuth2、API key等の認証宣言 | metaの`omittedRecommendations` | 将来の明示mapping contractですべてのPolicy値が与えられない限りRecommendationに留めます。JWT issuer、audience、JWKS、algorithm、secretは推測しません。 |

選択したbuilt-in profileは、レビュー済みのbaseline controlを提供します。ただし、
例示routeにはapplication固有のpath・認証仮定があるため削除します。OpenAPI由来の
fieldは、上表のmapping対象だけを置き換えます。
limit Recommendationは省略として報告し、選択profileの値を保持します。将来、追加query
inputが禁止されることを証明できるcontractが導入された場合にだけ適用対象にできます。

## 生成とレビュー

```bash
npx cdn-security openapi generate-policy \
  --input openapi.yaml \
  --profile balanced \
  --out policy/openapi.candidate.yml
```

同時に`policy/openapi.candidate.meta.json`を生成します。既存出力がある場合は失敗し、
pathを確認したうえでのみ`--force`を使います。両fileは`--workspace-root`（既定は
current directory）内に限定され、OpenAPI inputや参照source fileを置換できません。

active Policyへ設定をコピーする前にCandidateとsidecarをレビューしてください。特に
`omittedRecommendations`と`capabilityFindings`を確認します。その後、Candidateを
明示指定して検証・buildします。

```bash
npm run lint:policy -- policy/openapi.candidate.yml
npx cdn-security build --policy policy/openapi.candidate.yml --out-dir dist/candidate
```

Candidateのbuildはlocal artifactを生成するだけで、Policyのapplyやdeployは行いません。

## Next.jsのバージョンに応じた仮想パッチ

applicationのmanifestとnpm lockfileを両方指定すると、同じCandidateへ確認済みの
バージョン別controlを追加できます。

```bash
npx cdn-security openapi generate-policy \
  --input openapi.yaml --profile balanced \
  --package-json package.json --package-lock package-lock.json \
  --deployment self-hosted --out policy/next.candidate.yml
npx cdn-security build --policy policy/next.candidate.yml --target aws --out-dir dist/next-aws
```

現行catalog `nextjs-advisory-v2`は**CVE-2025-29927と列挙したNext.js GHSA**を扱います。依存全体の
脆弱性監査や最新advisory feedではありません。直接の本番用`next`宣言をnpm
lockfile v2/v3と照合し、root identityと依存宣言の一致を確認します。public npmの
`next` tarballに解決された安定版の確定バージョンだけを扱い、alias、local/workspace
link、private registry、prerelease、解決元の欠落、dev専用Nextはunknownにします。
inputはworkspace内の通常のUTF-8 fileで各8 MiB以下に限定します。package scripts、
install、network照会、module探索は行いません。

`--deployment`はEdgeのproviderとは独立した**originの実行方式**です。

| origin | 影響を受けるNext.js版の場合 |
| --- | --- |
| `self-hosted`（`next start`またはstandalone） | `request.block.header_present: [x-middleware-subrequest]`を生成。 |
| `static-export` | middleware runtimeが存在しないため、このCVEは対象外と報告。 |
| `unknown`（既定） | `APPLICATION_ANALYSIS_UNKNOWN`で生成停止。fileを書きません。 |

[公式advisory](https://github.com/vercel/next.js/security/advisories/GHSA-f82v-jwr5-mffw)の
対象範囲は`>=11.1.4 <12.3.5`、`>=13.0.0 <13.5.9`、`>=14.0.0 <14.2.25`、
`>=15.0.0 <15.2.3`です。範囲外は**このCVE**のpatchを出さないだけで、一般的な
安全性を保証しません。managed hostingを自動判定せず、未対応の実行方式は
安全だと推測せず`unknown`を使います。

追加catalogの判定も保守的です。rewrite/redirectのhostname SSRFとAVIF
optimization RCEは、package metadataだけでは正確なroute/config入口や安全な停止を
証明できないため`unknown`です。Edge Server Action bodyは、providerがorigin到達前に
5 MiB制限を強制する証拠がない限り`unknown`です（CloudFrontのAWS WAF body検査は既定
16 KiB、最大64 KiB。[検査上限](https://docs.aws.amazon.com/waf/latest/developerguide/waf-oversize-request-components.html)だけでは
5 MiBの遮断を証明しません）。cache confusionとTurbopack middleware bypassは
`upgrade-required`です。後者にはpageのserver-side data pathで認可を強制するvendorの
回避策もあります。どちらも汎用Edge ruleへ変換しません。

curated境界（2026-10-26確認、安定版のみ）:

| Advisory | 影響するNext.js版 | 影響版・self-hostedの診断 |
| --- | --- | --- |
| [Hostname SSRF](https://github.com/vercel/next.js/security/advisories/GHSA-p9j2-gv94-2wf4) | `>=12.0.0 <15.5.21`または`>=16.0.0 <16.2.11` | `unknown` |
| [Server Action body](https://github.com/vercel/next.js/security/advisories/GHSA-4c39-4ccg-62r3) | `>=13.0.0 <15.5.21`または`>=16.0.0 <16.2.11` | `unknown` |
| [AVIF optimization](https://github.com/vercel/next.js/security/advisories/GHSA-2xp9-vwfh-vxw4) | `>=10.0.0 <15.5.24`または`>=16.0.0 <16.3.3` | `unknown` |
| [Server-fetch cache confusion](https://github.com/vercel/next.js/security/advisories/GHSA-68g3-v927-f742) | `>=13.0.0 <15.5.21`または`>=16.0.0 <16.2.11` | `upgrade-required` |
| [Turbopack middleware bypass](https://github.com/vercel/next.js/security/advisories/GHSA-6gpp-xcg3-4w24) | `>=16.0.0 <16.2.11` | `upgrade-required` |

版の一致は脆弱なfeatureの有効化を証明しません。明示したstatic exportには対象のNext.js
server runtimeがなく、未知のdeploymentは生成とlive照会を停止します（有効な入力の`dependencies`、`optionalDependencies`、`devDependencies`のどれにも`next`がなければ、照会は先に`not-declared`を返します）。範囲外の版は
その項目のみ`not-affected-version`です。catalog更新はvendor原典と境界テストのreviewを
要し、更新・撤回・矛盾したadvisoryは再評価します。live feedの版境界矛盾はErrorです。

AWS CloudFront FunctionsとCloudflare Workersの両方で、空値も含む対象headerの
存在をCORS preflightやorigin転送より先に拒否します。OpenAPIにないframework
routeも含めて全pathへ適用します。application inputがある場合、API仕様だけでは
画面・asset・内部routeの全体を表せないため、OpenAPI由来のglobal method・必須
header・数値limitは省略し、選択profileのbaselineを保持します。他のRecommendationは
review用metadataへ残します。採用前に画面・asset・認証に対するprofileのlimitと
CSPを確認してください。

さらにruntimeのAPI schema validation、適応的なbot/rate抑制、origin直アクセス防止は、
application/provider/networkの証拠が必要なため、Candidateが実装済みとは主張せず、
省略Recommendationとして記録します。

sidecarの`application`には両inputのraw digest、指定deployment、catalogの対象範囲、
解決版、判断、公式sourceを記録します。不正inputやmanifest/lock不一致は
`APPLICATION_INPUT_INVALID`、解析未確定は生成停止です。digestが結び付けるのは
指定fileで、実際のinstall内容や稼働deploymentの証明ではありません。恒久対応は
Next.jsの更新です。仮想patchの効果には全external routeへのenforce適用とoriginへの
直接アクセス防止が必要で、monitor modeは記録だけを行います。

自己host originの前にCloudflareを置く場合は`capabilityFindings`も確認してください。
balanced profileにはCloudflareで完全に表せないAWS managed-WAF mappingがあり、
`build --target cloudflare`が拒否する場合があります。provider用にCandidateのWAF
設定を確認・修正してからbuildします。このheader controlはWAF全体の同等性や
account entitlementを証明しません。

programmatic APIの`generatePolicyCandidate`も、optionへ
`application: { packageJson: manifestText, packageLock: lockText, deployment: 'self-hosted' }`
を渡せます。`application`を省略すると従来のOpenAPI専用mappingを保持します。
解析未確定はcode `APPLICATION_ANALYSIS_UNKNOWN`、不正inputは
`APPLICATION_INPUT_INVALID`のErrorになります。APIは渡された文字列だけを解析し、
fileを読みません。

## 継続advisory確認

`cdn-security advisory check --package-json package.json --package-lock
package-lock.json --deployment self-hosted`は、確定した直接の本番用Next.js版を
GitHubの公開・審査済みnpm advisoryで照会します。結果はJSONで、GHSA/CVE IDと
`mitigation-candidate-available`（このcatalogで生成可能）、`unassessed`
（curated評価なし）、`unknown`、`upgrade-required`、`not-applicable`（このadvisoryと実行方式の組合せのみ対象外）を
区別します。`catalogFindings`にはcurated entryごとの`unknown`、`upgrade-required`、
`not-affected-version`、`not-applicable`も記録し、feedが空または未収載でも
`unknown`/`upgrade-required`があれば対応が必要です。候補は有効Policy・CDNへの配備や
実際の防御を証明しません。

照会先は固定のGitHub APIです。最大100件・4 MiB・10秒で、続きのページ、取得失敗、
不正応答、版または実行方式の不明を成功扱いしません。終了コードは範囲内で対応が必要な結果なし`0`、
対応が必要`2`、判断不能・不正入力・`next`が`dependencies`、`optionalDependencies`、`devDependencies`のどれにもない場合（`not-declared`、後述）`1`です。対象範囲は直接の本番用`next`、
列挙したvendor catalog、GitHub審査済みの公開advisoryに限られます。結果の時刻・入力digestは実際の稼働版や
CDN適用状態の証拠ではありません。恒久対応はadvisoryに沿ったNext.jsの更新です。

## 2.0.0で採用する範囲と限界

2.0.0で採用するNext.js advisory機能は次の2つだけです。どちらもexperimental・
opt-inで、application inputを渡すかcommandを実行しない限り動きません。

1. CVE-2025-29927の仮想パッチ。`openapi generate-policy`に`--package-json`、
   `--package-lock`、`--deployment self-hosted`を渡すと、影響を受ける版に
   `request.block.header_present: [x-middleware-subrequest]`を追加します。
2. `advisory check`。curated catalog `nextjs-advisory-v2`（6 ID）と、GitHubの
   公開・審査済みnpm advisoryで照会します。

対応する入力は単一のnpm applicationだけです。`package.json`1つとそのnpm
lockfile v2/v3で、直接の本番用`next`依存が公開npm registryの安定版exact versionに
解決されている必要があります。それ以外の入力は次のとおりです。

- `APPLICATION_INPUT_INVALID`（生成も確認も止まります）:
  - workspace外、通常fileでない、8 MiB超、UTF-8でないfile
  - 解析できない、またはobjectでないJSON
  - root entryのあるv2/v3 lockで、`dependencies`、`optionalDependencies`、`devDependencies`の表が
    文字列のobjectでない場合、またはmanifestの`name`、`version`、これらの表が
    そのrootと一致しない場合。`peerDependencies`は読みません。
- `not-declared`: 入力が有効で、lockがroot entryのあるv2/v3であり、`next`が
  `dependencies`、`optionalDependencies`、`devDependencies`のどれにもない場合です。
  既知のdeployment（`self-hosted`または`static-export`）では、生成はheader blockなしの
  候補を書き出します。`unknown`のdeploymentでは`APPLICATION_ANALYSIS_UNKNOWN`で止まります。
  `advisory check`はどのdeploymentでも`status: not-declared`を報告し、`1`で終了します。
- `unknown`（どのdeploymentでも生成は`APPLICATION_ANALYSIS_UNKNOWN`で止まり、
  確認は`1`で終了します）:
  - 別のlockfile version、またはroot entryのないlock
  - `devDependencies`だけにある`next`
  - 矛盾する`next`の宣言
  - 公開npm registryの安定版exact versionに解決されない宣言またはlock entry
    （alias、local link、private registry、prereleaseなど）

`self-hosted` originでも、版がCVE-2025-29927の範囲外なら生成は候補を書き出します。
その候補にheader blockはありません。

`self-hosted` originで、各IDの範囲内の版に対するcatalog IDごとの状態:

| ID | Advisory | 状態 | 2.0.0のedge control |
| --- | --- | --- | --- |
| CVE-2025-29927 (GHSA-f82v-jwr5-mffw) | Middleware認可回避 | guard: `mitigation-generated`（`advisory check`では、live feedが有効でこのGHSAを含む場合に`mitigation-candidate-available`、それ以外は終了`1`） | header存在でblock |
| GHSA-p9j2-gv94-2wf4 | Hostname SSRF | `unknown` | なし |
| GHSA-4c39-4ccg-62r3 | Server Action body | `unknown` | なし |
| GHSA-2xp9-vwfh-vxw4 | AVIF最適化 | `unknown` | なし |
| GHSA-68g3-v927-f742 | Server-fetch cache混同 | `upgrade-required` | なし |
| GHSA-6gpp-xcg3-4w24 | Turbopack middleware回避 | `upgrade-required` | なし |
| — | Browser DOMの問題、supply chain、業務上の認可 | 対象外: catalogの状態はありません。`advisory check`はcatalog外のlive GitHub advisoryを`unassessed`として列挙することがあります。 | なし |
| — | Originへの直接アクセス | 対象外（omission `origin-direct-access`として記録） | なし |

範囲を最初に判定します。どのdeploymentでも、IDの範囲外の版はそのIDに限り
`not-affected-version`です。範囲内では、`static-export`は`not-applicable`です。
`unknown` deploymentでは、生成は`APPLICATION_ANALYSIS_UNKNOWN`で止まります。
`advisory check`も同じエラーで止まり`1`で終了しますが、入力が上記の
`not-declared`に当たる場合は先に`not-declared`を報告し、これも`1`で終了します。
`devDependencies`だけにある`next`は`not-declared`ではなく`unknown`なので、エラーになります。

`advisory check`が完了したとき、catalog entryに`unknown`か`upgrade-required`がある
場合、またはlive feedのfindingに`not-applicable`以外がある場合、状態は
`action-required`（終了`2`）です。feedのエラーは代わりに`1`で終了します。これには
取得失敗、上限超過、不正、続きのページがある応答と、guardが適用される版で
GHSA-f82v-jwr5-mffwを含まないfeedが含まれます。

分母ルール。この機能の防御率（%）は記載しません。

- 分母は上記の6 catalog ID（2026-10-26確認）です。「最近のNext.js脆弱性すべて」や
  live GitHub feedを分母にしません。
- `mitigation-generated`、`unknown`、`upgrade-required`、`not-applicable`、
  `not-affected-version`は別々に数えます。`unknown`を安全・対応済みに数えません。
- 生成された候補はCDNで適用されている証拠ではありません。生成handlerのlocal testは、
  実際のNext.js exploitに対する証拠にも、実際のAWS・Cloudflare環境での挙動の証拠にもなりません。
- 実行していない確認は未実行と報告し、0%とも100%とも扱いません。

2.0.0に含まないもの（2.0.x以降で予定）:

- Server Action body上限のguard（GHSA-4c39-4ccg-62r3）
- 入力の拡張（workspace、他のpackage manager）
- live feedの結果をcatalogへ取り込むこと
- 実cloudでの評価
- 互換性・例外・rollbackの運用

コード参照:

- Guardの判定: `src/openapi/application-dependencies.ts:138-148`
- 診断の状態: `src/openapi/application-dependencies.ts:149-164`
- 候補の出力: `src/openapi/policy-candidate.ts:231-236`
- Edgeでの適用: `templates/aws/viewer-request.js:618-623`、`templates/cloudflare/index.ts:1385-1390`
- `advisory check`のcommandと終了コード: `src/bin/commands/openapi-inspect.ts:612-637`
- `advisory check`のfeed上限と分類: `src/openapi/application-advisories.ts:53-82`、`src/openapi/application-advisories.ts:114-172`

## 決定性とmetadata

YAMLとJSON sidecarには時刻やabsolute pathを含めません。同じinput byteと同じoptionで
再実行するとbyte-identicalな出力になり、正規化対象fieldの順序はCandidate Policyへ
影響しません。sidecarにはraw source digest、Security IR digest、Candidate digest、
generator version、採用・省略Recommendation、target capability findingを記録します。
raw credential、request body、推測したsecret値は記録しません。
