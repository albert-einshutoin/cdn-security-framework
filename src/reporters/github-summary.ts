import {
  contractDiffExitCode,
  type ContractDiffFailOn,
  type ContractDiffReportV1,
} from '../contract/contract-diff';
import type { SecurityFindingV1 } from '../contract/finding';
import { sortFindings } from '../contract/finding-order';
import { japaneseFinding } from './text';

const TOP_FINDING_LIMIT = 10;

function cell(value: string): string {
  const normalized = value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}|`]/gu, ' ').replace(/\s+/g, ' ').trim();
  return normalized.length > 120 ? `${normalized.slice(0, 117)}...` : normalized;
}

function route(finding: SecurityFindingV1): string {
  const method = cell(finding.route?.method ?? '');
  const path = cell((finding.route?.path ?? '').split(/[?#]/, 1)[0]);
  return method || path ? `\`${[method, path].filter(Boolean).join(' ')}\`` : '-';
}

function gateLine(report: ContractDiffReportV1, failOn: ContractDiffFailOn, ja: boolean): string {
  if (failOn === 'never') {
    return ja ? '**確認専用**（`--fail-on never` では指摘による失敗判定を行いません）'
      : '**Gate: report only** (`--fail-on never` disables the finding threshold)';
  }
  if (contractDiffExitCode(report, failOn) === 1) {
    return ja ? `**判定失敗**（${failOn} 以上の指摘あり）`
      : `**Gate: failing** (findings crossed the ${failOn} threshold)`;
  }
  return ja ? '**判定通過**' : '**Gate: passing**';
}

export function renderContractDiffGitHubSummary(
  report: ContractDiffReportV1,
  options: { failOn?: ContractDiffFailOn; guide?: 'en' | 'ja' } = {},
): string {
  if (options.guide !== undefined && options.guide !== 'en' && options.guide !== 'ja') {
    throw new Error('Guide language must be en or ja.');
  }
  const ja = options.guide === 'ja';
  const findings = sortFindings([...report.findings, ...report.exceptionDiagnostics]);
  const expired = report.exceptionDiagnostics.filter(({ ruleId }) => ruleId === 'SC-GOV-001').length;
  const categories = report.summary.byCategory;
  const top = findings.slice(0, TOP_FINDING_LIMIT);
  const remaining = findings.length - top.length;
  const lines = [
    ja ? '# CDNセキュリティ設定とAPI仕様の差分' : '# CDN Security Contract Diff',
    '',
    gateLine(report, options.failOn ?? 'error', ja),
    ...(report.omittedComparisons.length > 0
      ? [ja ? `**注意**　未評価・不明な比較が${report.omittedComparisons.length}件あります。`
        : `**Coverage warning:** ${report.omittedComparisons.length} comparison(s) omitted or unknown.`]
      : []),
    '',
    ja ? '| エラー | 警告 | 情報 | 抑止 | 期限切れの例外 |' : '| Error | Warning | Info | Suppressed | Expired exceptions |',
    '| ---: | ---: | ---: | ---: | ---: |',
    `| ${report.summary.error} | ${report.summary.warning} | ${report.summary.info} | ${report.summary.suppressed} | ${expired} |`,
    '',
    ja ? '## 差分の内訳' : '## Change overview',
    '',
    ja ? '| 分類 | 件数 |' : '| Area | Findings |',
    '| --- | ---: |',
    `| ${ja ? 'ルートの追加・削除' : 'New / removed routes'} | ${categories.inventory} |`,
    `| ${ja ? '公開範囲・HTTPメソッドの差分' : 'Extra / blocked methods'} | ${categories.exposure} |`,
    `| ${ja ? '認証・認可の差分' : 'Authentication / authorization drift'} | ${categories.authentication + categories.authorization} |`,
    `| ${ja ? '上限・設定の不一致' : 'Limits / misconfiguration'} | ${categories['resource-limit'] + categories.misconfiguration} |`,
    '',
    ja ? '## 重要度順の指摘' : '## Top findings',
    '',
    ja ? '| 重要度 | ルール | ルート | 指摘 |' : '| Severity | Rule | Route | Finding |',
    '| --- | --- | --- | --- |',
    ...top.map((finding) => (
      `| ${finding.severity} | ${cell(finding.ruleId)} | ${route(finding)} | ${cell(ja ? japaneseFinding(finding) : finding.title)} |`
    )),
    '',
    ...(remaining > 0 ? [ja ? `ほか${remaining}件はJSONとSARIFで確認できます。`
      : `${remaining} additional findings are available in the JSON and SARIF artifacts.`, ''] : []),
    ...(options.guide ? [
      ja ? '同じフォルダの詳細レポート' : 'Local reports in the same folder',
      '[contract-diff.json](./contract-diff.json) · [cdn-security.sarif](./cdn-security.sarif)',
      '',
      ja ? 'ルールとルートでJSONを検索し、`instanceId` をSARIFの `partialFingerprints` 内の `securityContractFinding/v1` と照合してください。'
        : 'Find the rule and route in JSON. Match `instanceId` to `securityContractFinding/v1` under `partialFingerprints` in SARIF.',
    ] : ['Full details: `contract-diff.json` and `cdn-security.sarif` artifacts.']),
    '',
  ];
  return lines.join('\n');
}
