# 認証 × キャッシュ model: supported subset（AWS / Cloudflare）

[English](./auth-cache-supported-subset.md)

> **Experimental。内部modelのみ。** このページは `src/contract/verification/auth-cache.ts`
> にある範囲を限定した内部の認証 × キャッシュmodelを説明します。**公開verifier APIではなく**、
> package entrypointやCLI subcommandもありません。また **AWS/Cloudflareのsecurity
> equivalenceを保証するものではありません**。`VERIFIED` の行は、明示的な有限modelが
> modelされたすべてのcellを網羅していることだけを意味し、deploy済みCDNについては何も述べません。

このmodelはopt-inの `scripts/auth-cache-regression.js` gate（exit 0 PASS、1 VIOLATEDまたは
UNKNOWN、2 Error）が使います。gateはcommit済みのmodel bundle 1つを2つのcommitで比較します。
product CIには組み込まれていません。modelの入力の意味（R、E、cache key、TTL、witness replay、
上限）は [openapi-integration.ja.md](./openapi-integration.ja.md) の「内部の認証 × キャッシュ検証MVP（#1119）」
にあります。

このページは、出荷されたmodelが受け付ける入力と、各入力に対するmodelの結果を列挙します。
これらの行に無いものはすべてmodelの外です。

## Matrixの読み方

各行は1つのconstructで、小さなfixtureでmodelを実行して得た結果です。fixtureは、認証を要する
`GET /api/admin/users` operation 1つ、auth gateを持つroute rule 1つ、host `admin.example.test`、
そしてvalid credentialの `GET` で格納された共有cacheのresident fillです。行に別の記載がない限り、
gateはcacheより前（`viewer-request` / `worker-before-cache`）に置きます。

- **Status**
  - `Supported`: modelがすべてのcellを判定します（`VERIFIED` または `VIOLATED`）。
  - `Partial`: 一部のcellは判定され、残りは `UNKNOWN` のままです。
  - `UNKNOWN`: modelは入力を受け付けますが、どのcellも判定できません。UNKNOWNは決して
    「安全」ではなく、regression gateはこれでblockします。
  - `Error`: 入力が拒否されます。Errorはthrowされ、UNKNOWNには変換されません。
  - `Out of model`: modelがこの性質について何も主張しません。
- **Model result**: 全cell（credential `absent` と `valid`）にわたる、modelが返す
  `verdict reason` の組の一覧です。

`Supported` は「modelが評価できる」という意味で、「安全」という意味ではありません。たとえば
AWSの `origin-request` gateは `Supported` で、resident cache HITがgateを飛ばすため `VIOLATED`
と評価されます。

<!-- auth-cache-subset:begin -->

### Providerとmodel version

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `provider:aws` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | 明示的なCloudFront execution model。 |
| `provider:cloudflare` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | 明示的なWorkers execution model。 |
| `provider:other` | `Error` | `Error INVALID_MODEL` | `aws` と `cloudflare` のみです。 |
| `model:version-1` | `Error` | `Error INVALID_MODEL` | version 1のmodelは拒否されます。暗黙のAWS fallbackはありません。 |

### Auth gateの種類（Policy `routes[].auth_gate.type`）

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `auth-gate:static_token:aws` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | 抽象gate: absentを拒否し、validを受け付けます。 |
| `auth-gate:static_token:cloudflare` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | 同じ抽象gate。 |
| `auth-gate:basic_auth:aws` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | 同じ抽象gate。 |
| `auth-gate:basic_auth:cloudflare` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | 同じ抽象gate。 |
| `auth-gate:jwt:aws` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | JWTはmodelされたgateではありません。AWSのJWT gateはcompilerでも非対応です。 |
| `auth-gate:jwt:cloudflare` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | 射影したPolicyがWorkersでenforcedとしていてもmodelされません。 |
| `auth-gate:signed_url:aws` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | Signed URLはmodelされたgateではありません。 |
| `auth-gate:signed_url:cloudflare` | `UNKNOWN` | `UNKNOWN AUTH_GATE_UNSUPPORTED` | 射影したPolicyがWorkersでenforcedとしていてもmodelされません。 |

### 宣言されたgate配置（model `associations[].phase`）

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `phase:aws:viewer-request` | `Supported` | `VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | cache lookupより前に実行されるため、HITとMISSの両方を覆います。 |
| `phase:aws:origin-request` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | MISSでのみ実行され、resident HITはgateを飛ばします。witnessが生成されます。 |
| `phase:aws:origin-response` | `UNKNOWN` | `UNKNOWN RESPONSE_AUTH_PHASE_UNSUPPORTED` | response phaseの認証はmodelされません。 |
| `phase:aws:viewer-response` | `UNKNOWN` | `UNKNOWN RESPONSE_AUTH_PHASE_UNSUPPORTED` | response phaseの認証はmodelされません。 |
| `phase:aws:unassociated` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | deployされていないと宣言: gateは実行されません。 |
| `phase:aws:unknown` | `UNKNOWN` | `UNKNOWN ASSOCIATION_UNKNOWN` | 配置が不明です。 |
| `phase:aws:worker-before-cache` | `Error` | `Error INVALID_ASSOCIATION` | AWS modelではCloudflareのphaseは拒否されます。 |
| `phase:cloudflare:worker-before-cache` | `Supported` | `VERIFIED WORKER_AUTH_BEFORE_ANY_CACHE_PATH` | cache lookup前のWorker checkはHITとMISSの両方を覆います。 |
| `phase:cloudflare:worker-after-cache` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | MISSでのみ実行され、resident HITはgateを飛ばします。witnessが生成されます。 |
| `phase:cloudflare:worker-response` | `UNKNOWN` | `UNKNOWN RESPONSE_AUTH_PHASE_UNSUPPORTED` | response phaseの認証はmodelされません。 |
| `phase:cloudflare:unassociated` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | deployされていないと宣言: gateは実行されません。 |
| `phase:cloudflare:unknown` | `UNKNOWN` | `UNKNOWN ASSOCIATION_UNKNOWN` | 配置が不明です。 |
| `phase:cloudflare:viewer-request` | `Error` | `Error INVALID_ASSOCIATION` | Cloudflare modelではAWSのphaseは拒否されます。 |

### 宣言されたcache状態（AWS、gateは `origin-request`）

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `cache:resident-shared-hit` | `Supported` | `VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | 共有keyと期限内のresident fillによりHITに到達できます。 |
| `cache:disabled` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH` | MISSのみ到達可能なため、cache後のgateが必ず実行されます。 |
| `cache:not-cacheable` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH` | `cacheable: false` と宣言。 |
| `cache:ttl-expired` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH` | `nowMs - storedAtMs >= ttlMs` のためfillはもうresidentではありません。 |
| `cache:key-credential-partitioned` | `Supported` | `VERIFIED ONLY_MISS_REACHABLE_ORIGIN_AUTH; VIOLATED PROTECTED_RESPONSE_WITHOUT_AUTH` | absent credentialはMISS、valid credentialのHITは依然gateを飛ばします。 |
| `cache:key-missing` | `UNKNOWN` | `UNKNOWN CACHE_REACHABILITY_UNKNOWN` | 明示的なkeyが無いとHIT/MISSを判定できません。 |
| `cache:state-absent` | `UNKNOWN` | `UNKNOWN CACHE_REACHABILITY_UNKNOWN` | cache状態が宣言されていません。 |
| `cache:fill-in-future` | `Error` | `Error INVALID_FILL_TIME_LOCATION` | fillは `nowMs` より前に格納されている必要があります。 |

### Modelの完全性と非対応effect

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `model:flow-omitted` | `UNKNOWN` | `UNKNOWN EXECUTION_ORDER_UNKNOWN` | 宣言された `standard` flowのみmodelされます。 |
| `model:associations-omitted` | `UNKNOWN` | `UNKNOWN ASSOCIATION_UNKNOWN` | Policyだけではdeploy上の配置は確定しません。 |
| `model:effects-omitted` | `UNKNOWN` | `UNKNOWN EXCEPTION_COVERAGE_UNKNOWN` | 空の `effects` も明示的に宣言する必要があります。 |
| `model:origin-response-omitted` | `UNKNOWN` | `UNKNOWN ORIGIN_RESPONSE_UNKNOWN` | gateの無いMISSで、origin responseが宣言されていません。 |
| `effect:redirect` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_REDIRECT` | 該当cellはUNKNOWNのままです。 |
| `effect:custom-error` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_CUSTOM-ERROR` | 該当cellはUNKNOWNのままです。 |
| `effect:bypass` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_BYPASS` | 該当cellはUNKNOWNのままです。 |
| `effect:skip` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_SKIP` | 該当cellはUNKNOWNのままです。 |
| `effect:unknown` | `UNKNOWN` | `UNKNOWN UNSUPPORTED_UNKNOWN` | 該当cellはUNKNOWNのままです。 |

### Request・Policy・contractのdomain

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `policy:case-insensitive-path` | `UNKNOWN` | `UNKNOWN PATH_CASE_NORMALIZATION_UNSUPPORTED` | 大文字小文字を区別するliteral pathのみmodelされます。 |
| `policy:block-header-present` | `UNKNOWN` | `UNKNOWN HEADER_ADMISSION_UNMODELED` | header presenceはmodelの次元ではありません。 |
| `policy:host-outside-allowlist` | `Partial` | `UNKNOWN GLOBAL_ADMISSION_OUTSIDE_MODEL; VERIFIED VIEWER_AUTH_BEFORE_ANY_CACHE_PATH` | Policyが除外するhostはUNKNOWNのままで、bypassにはなりません。 |
| `request:host-outside-test-tld` | `Error` | `Error INVALID_MODEL_SET` | model hostは合成の `.test` 名である必要があります。 |
| `request:path-template` | `UNKNOWN` | `UNKNOWN PATH_DOMAIN_UNSUPPORTED` | 正規のliteral pathのみ。templateはUNKNOWNのままです。 |
| `contract:coverage-incomplete` | `UNKNOWN` | `UNKNOWN IR_COVERAGE_INCOMPLETE` | Security IRのroute/auth coverageが完全である必要があります。 |
| `contract:exposure-unknown` | `UNKNOWN` | `UNKNOWN PROTECTION_REQUIREMENT_UNKNOWN` | 保護義務を導けません。 |

### AWS ↔ Cloudflareの比較

両providerは同じcontract、host、時刻、locationで評価されます。gate coverageの一致は
安全性とは別に報告されます。同じように危険な2つのproviderは `VIOLATED` のままです。

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `compare:both-before-cache` | `Supported` | `VERIFIED gateCoverageEqual=true` | 両providerともcache前にgateがあります。 |
| `compare:aws-after-cache-only` | `Supported` | `VIOLATED gateCoverageEqual=false` | 片側のbypass。AWSのcounterexampleは独立にreplayされます。 |
| `compare:both-after-cache` | `Supported` | `VIOLATED gateCoverageEqual=true` | coverageは一致するが両方危険: `VERIFIED` にはなりません。 |
| `compare:one-side-unknown` | `Partial` | `UNKNOWN gateCoverageEqual=null` | どちらかがUNKNOWNなら一致は主張しません。 |

### Modelの外

| Construct | Status | Model result | 備考 |
|---|---|---|---|
| `out:runtime` | `Out of model` | `always UNKNOWN` | AWS/Cloudflareのnative runtimeは実行しません。 |
| `out:deployment` | `Out of model` | `always UNKNOWN` | 配置は宣言された入力で、deploymentから読み取りません。 |
| `out:waf-execution` | `Out of model` | `always UNKNOWN` | WAFの実行やWAFの等価性は扱いません。 |
| `out:cryptography` | `Out of model` | `stated limitation` | credentialは抽象的な `absent`/`valid` 状態で、署名やtokenは検証しません。 |
| `out:authorization` | `Out of model` | `stated limitation` | applicationの認可やscopeは検査しません。 |
| `out:performance` | `Out of model` | `stated limitation` | latencyやCPUについて主張しません。 |
| `out:aws-cache-lifecycle` | `Out of model` | `stated limitation` | 実際のeviction、revalidation、origin failover、request rewritingは扱いません。 |
| `out:native-equivalence` | `Out of model` | `stated limitation` | provider間のnative、runtime、deploymentの等価性は扱いません。 |

<!-- auth-cache-subset:end -->

## 固定の上限

- Requestの次元: method、`.test` host、正規のliteral path、抽象的なcredential状態
  （`absent`/`valid`）。query、cookie、その他のheaderの次元はmodelされません。
- Cache key: namespace、literal path、GET/HEADのgroup（OPTIONSは別）、明示的な
  `host`（`namespace`/`viewer`）と `credential`（`shared`/`partitioned`）のpartition。
- Resource上限: [openapi-integration.ja.md](./openapi-integration.ja.md) の
  「内部の認証 × キャッシュ検証MVP（#1119）」を参照してください。

## このページが意味しないこと

- product全体のAWS/Cloudflare共通supported subsetではありません。内部の認証 × キャッシュ
  modelだけを対象とします。
- 公開verifier API、CLI契約、schemaではありません。名前は変わる可能性があります。
- 実deployment、live cloud比較、differentialなruntime観測の証拠ではありません。

## このページを正確に保つ仕組み

matrix marker間のすべての行は、`test/contract/auth-cache-supported-subset.test.ts`
（`npm run test:vitest` で実行）が出荷されたmodelから再導出します。modelがそう振る舞わないのに
ここで行が追加・削除・変更された場合や、英語版と日本語版のmatrixが異なる場合、testは失敗します。
