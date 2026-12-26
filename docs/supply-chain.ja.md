# サプライチェーンセキュリティ

> **言語:** [English](./supply-chain.md) · 日本語

本フレームワークは **SLSA v1 ビルドプロベナンス（ビルド来歴証明）** 付きで npm に公開されます。公開される全ての tarball は、それを生成した GitHub Actions ワークフローによって署名され、アテステーション（署名付き証明）は npm レジストリ側に記録されます。

このドキュメントは、利用者が `npm install` した tarball が本リポジトリから正しくビルドされたものであることを検証する方法を説明します。

---

## なぜ必要なのか

メンテナの npm トークンが漏洩した攻撃者は、GitHub のソースツリーを 1 行も書き換えずにバックドア入りの `cdn-security-framework` を公開できます。プロベナンスアテステーションはこの攻撃を防ぎます。アテステーションは、tarball が本リポジトリのタグ付きコミットで動作した `.github/workflows/release-npm.yml` によって生成されたことを証明します。有効なアテステーションを持たない tarball、あるいは別のリポジトリを指すアテステーションを持つ tarball は、どのような経路で手元に届いたとしても疑うべきです。

---

## 公開バージョンを検証する

### ワンライナー

```bash
npm install cdn-security-framework
npm audit signatures
```

`npm audit signatures` は、インストール済みの全パッケージについてレジストリのアテステーション API に問い合わせ、アテステーションが欠落している／無効なものが 1 つでもあれば非 0 で終了します。CI で `npm install` の後に毎回走らせてください。軽量で、サプライチェーン侵害の多くを捕まえられます。

### 期待される出力

```
audited N packages in 1s

N packages have verified registry signatures
```

`cdn-security-framework` が "verified" として表示されない場合は、スクリプトを実行する前に一旦停止して調査してください。

### アテステーションを直接確認する

```bash
npm view cdn-security-framework dist.attestations
```

`publish.sigstore.dev` のアテステーションは、ソースリポジトリとして `albert-einshutoin/cdn-security-framework` を、ワークフローとして `.github/workflows/release-npm.yml` を指しているはずです。それ以外の値は、tarball が本プロジェクトの CI から出たものではないことを意味します。

---

## バージョンを厳密にピン留めする

プロベナンスアテステーションは特定のバージョンに紐づきます。新規インストール時は以下のようにピン留めできます。

```bash
npm install cdn-security-framework@1.0.0 --save-exact
```

既定の `^1.0.0` 指定では、npm は任意の将来の `1.x` リリースに解決します。CI で `npm audit signatures` を毎回実行していれば安全ですが、より厳密にピン留めすれば、アップグレードのたびに手動レビューを挟めます。

---

## サプライチェーン上の問題を報告する

アテステーション不一致、リリースタグにアテステーションが存在しない、タグ付きコミットと tarball が一致しない、などの事象を発見した場合は、公開 Issue ではなく本リポジトリの GitHub Security Advisories から非公開で報告してください。以下を併記してください。

- インストールした正確なバージョン
- `npm audit signatures` の出力
- `npm view cdn-security-framework@<version> dist.attestations` の出力

---

## メンテナ向け

カバレッジ計測に使う `test-exclude@8.0.0` の依存範囲では、修正済みの `glob` と `minimatch` を選べません。npm の overrides はこの開発依存の配下だけに適用します。上流の依存範囲が修正版に対応したら固定を外し、`npm audit`、計測対象ファイルの一致、`npm run test:coverage` を確認します。

### 公開前の2.0候補準備

2.0.0 ではオーナー本人が同じ RC で日英の手順を実測し、`maintainer` と記録します。[公開条件](ROADMAP.ja.md)に従い、初学者の理解度と所要時間は #545 で追跡します。自動テストの結果を人の実測値に転用しません。

リリース条件の正本は、[#890（人間の導入評価）](https://github.com/albert-einshutoin/cdn-security-framework/issues/890)、[#1024（技術監査）](https://github.com/albert-einshutoin/cdn-security-framework/issues/1024)、[#542（状態整合レビュー）](https://github.com/albert-einshutoin/cdn-security-framework/issues/542)、[#895（GO判断）](https://github.com/albert-einshutoin/cdn-security-framework/issues/895)、[#571（version付きリリース）](https://github.com/albert-einshutoin/cdn-security-framework/issues/571)です。

1. 依存・振る舞い・workflow・文書の修正を終えてからRCを固定します。source/tree SHA、成功したmain pushのrun/attempt、候補tgz SHA-256、consumer lock SHA-256を記録し、取得した実byteを照合します。Actions ZIPのdigestは別の値です。
2. その候補と同じ版のrepository内の[EN](https://github.com/albert-einshutoin/cdn-security-framework/blob/main/test/onboarding/novice-evaluation.md)/[JA](https://github.com/albert-einshutoin/cdn-security-framework/blob/main/test/onboarding/novice-evaluation.ja.md)シートを実際の評価者へ渡します。人間が実施するまで所要時間・Finding理解は未評価のままです。自動journeyの成功は別の証拠です。ownerまたは他の実装者が実施した場合はmaintainer walkthroughとして記録し、初学者のFinding理解と初学者の10分目標は未確認のままとします。
3. `npm-release` environmentに、ownerをrequired reviewerとして設定し、`prevent_self_review: true`とし、admin bypassを無効（`can_admins_bypass: false`）にします。bypassが有効、または値が報告されない場合、verifierはfail closedで停止します。リリースを承認する人間はownerの1人だけで、二者レビューではありません。リリースは`.github/workflows/release-request.yml`から要求します。このworkflowはrepository ownerが`main`から実行した場合だけ受け付け、`main`上に既にあるtagを要求します。`GITHUB_TOKEN`で`main`上の`release-npm.yml`をdispatchするため、runの起動者は`github-actions[bot]`となり、ownerが承認できます。`prevent_self_review`が止めるのは、owner自身が起動したrunをownerが承認することだけです。`release-npm.yml`はこの経路を2段階で強制します。`publish` jobは`github.actor`と`github.triggering_actor`がともに`github-actions[bot]`で、refが`main`の場合だけ実行されます。そのため、誰による直接起動も人間による再実行もskipされ、`npm-release`の承認を求めません。最初のstepも同じ条件を確認し、checkoutやpublishの前に失敗します。リリースをやり直すときは`release-request.yml`を再度実行してください。どちらの段階も、runをdispatchしたworkflowを認証しません。そのためこの経路は運用上の前提に依存します。`release-request.yml`以外のdispatcherを追加しないこと（workflowから呼ぶscriptやactionを通じたものも含む）、そしてreviewerがその状態を保つことです。`node scripts/release-binding-unit-tests.js`が検出するのは、`release-request.yml`以外の`.github/`配下のYAML本文にある既知の5パターンだけです。`gh workflow run`、`/dispatches` API、`createWorkflowDispatch`、`workflow-dispatch` action、`release-npm.yml`のreusable呼び出しです。YAMLから呼ぶscriptやactionの中身は検査しません。tagのpushではリリースは開始しません。`GITHUB_TOKEN`でdispatchされたrunをownerが承認できることはGitHubの文書にない挙動で、2026-12-12に使い捨てのテスト用repositoryで確認しました。GitHubがこの挙動を変えた場合、jobは承認待ちのまま止まり、リリースはfail closedになります。workflowには承認・environment・runの参照と承認済みartifact取得用の`contents: read`、`actions: read`、`issues: read`が必要です。`id-token: write`はprovenance用です。ローカル管理者権限による参照成功だけではworkflow tokenの権限を証明しません。
4. 必要な評価とRC GOの後、#571でpackage/root-lockのversionとEN/JA Changelogだけを変更します。依存や振る舞いの変更には新RCと影響評価が必要です。最終main pushの成功runとtarballを評価済みRCに結び付けます。feature branchやPRのrunでmainの記録を代用しません。
5. ownerが#890に実際のH01評価（`CSF_H01_ASSESSED_V1`。`evaluatorClass`は`novice`または`maintainer`が必須で、欠落やAI walkthrough・再現などその他の値、どの階層でも1つのobject内に重複keyを含む記録はfail closed）、#895に候補を特定した判断（`CSF_RELEASE_APPROVAL_V1`）を記録します。検証器はRCと最終候補のidentity、最終差分の評価、評価者区分、必須job、保護environment、正確な4ファイルのrelease差分を確認します。準備・空欄のフォーム・判断の下書きはGOではありません。検証器はlogとjob summaryに`H01_EVALUATOR_CLASS=<class>`を出力し、maintainer walkthroughはそのまま見えます。誰が実施したかは証明できず、`novice`はownerの申告です。
6. 移行前のv1 Policyと[文書化した隔離1.4.0 rollback](./quickstart.ja.md)を利用可能にします。公開前の条件が未充足ならtagを作らず停止します。公開とregistry検証は、この準備とは別工程です。

公開しないローカル確認は`npm run build:ts && node scripts/release-binding-unit-tests.js`です。合成入力による正常・拒否ケースの成功は、人間の承認や実際のenvironment設定を証明しません。`release-request.yml`と`release-npm.yml`は実際のpublish stepにつながるため、gateの試験だけを目的に起動しないでください。

### 承認後の公開

リリース公開は `.github/workflows/release-npm.yml` で行われます。ownerが `.github/workflows/release-request.yml` から開始し、承認待ちの `npm-release` jobをownerが承認します。

1. `npm publish --provenance --access public` — ワークフローの OIDC アイデンティティで tarball を署名します
2. publish 後のステップで、公開直後の tarball をレジストリから再取得し、`npm audit signatures` を走らせます。アテステーションの記録が抜けていた publish はここで失敗するため、問題は利用者ではなく CI 側で捕まります。

ローカルからの `npm publish` は検証可能なアテステーションを発行できないため、絶対に手動 publish はしないでください。
