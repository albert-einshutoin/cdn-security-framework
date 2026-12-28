import fs from 'node:fs';
import path from 'node:path';
import { sameFile, writeSafeOutput, type OutputTarget } from './safe-output';

import type { Command } from 'commander';

import {
  CONTRACT_DIFF_FAIL_ON,
  ContractDiffInputError,
  contractDiffExitCode,
  diffSecurityContractsForCli,
  formatContractDiffJson,
  formatContractDiffText,
  type ContractDiffFailOn,
} from '../../contract/contract-diff';
import { isPathWithinWorkspace, OpenApiAnalysisError } from '../../openapi';
import { renderContractDiffGitHubSummary } from '../../reporters/github-summary';
import { renderFindingsAsSarif } from '../../reporters/sarif';
import { renderFirstFinding } from '../../reporters/text';

interface ContractDiffCliOptions {
  openapi?: string;
  policy?: string;
  target?: string;
  exceptions?: string;
  currentDate?: string;
  environment?: string;
  format: string;
  guide?: string;
  out?: string;
  failOn: string;
  includeSuppressed?: boolean;
  workspaceRoot: string;
  force?: boolean;
}

class ContractDiffCliError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
  }
}

function outputTarget(
  options: ContractDiffCliOptions,
  sourceFiles: readonly { device: number; inode: number }[],
  workspace: { root: string; device: number; inode: number },
): OutputTarget {
  const root = workspace.root;
  try {
    if (!sameFile(fs.statSync(root), workspace)) throw new Error('workspace changed');
  } catch {
    throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_INVALID', 'Workspace root changed after analysis.');
  }
  const lexical = path.resolve(root, options.out as string);
  let parent: string;
  try {
    parent = fs.realpathSync(path.dirname(lexical));
  } catch {
    throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_INVALID', 'Report output parent was not found.');
  }
  const requested = path.join(parent, path.basename(lexical));
  const protectedDirectories = ['policy', 'dist'].flatMap((name) => {
    try { return [fs.realpathSync(path.join(root, name))]; } catch { return []; }
  });
  if (!isPathWithinWorkspace(root, requested)
    || protectedDirectories.some((directory) => isPathWithinWorkspace(directory, requested))) {
    throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_PROTECTED', 'Report output cannot replace policy, dist, or input files.');
  }
  let existing: fs.Stats | undefined;
  try { existing = fs.lstatSync(requested); } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  if (existing && !options.force) {
    throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_EXISTS', 'Report output already exists. Use --force to overwrite it.');
  }
  if (existing && (!existing.isFile() || existing.isSymbolicLink() || existing.nlink > 1
    || sourceFiles.some((source) => sameFile(existing as fs.Stats, source)))) {
    throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_PROTECTED', 'Report output must be a regular single-link file.');
  }
  const parentStat = fs.statSync(parent);
  return {
    basename: path.basename(requested),
    parent,
    parentDevice: parentStat.dev,
    parentInode: parentStat.ino,
    protectedDirectories,
    sourceFiles: [...sourceFiles],
    workspaceRoot: root,
    expected: existing ? { device: existing.dev, inode: existing.ino } : undefined,
  };
}

function writeOutput(target: OutputTarget, content: string): void {
  try { writeSafeOutput(target, content); }
  catch { throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_WRITE_FAILED', 'Report output could not be written safely.'); }
}

function required(value: string | undefined, name: string): string {
  if (!value) throw new ContractDiffCliError('CONTRACT_DIFF_ARGUMENT_REQUIRED', `${name} is required.`);
  return value;
}

function run(options: ContractDiffCliOptions): void {
  if (!['text', 'json', 'sarif', 'github-summary'].includes(options.format)) {
    throw new ContractDiffCliError(
      'CONTRACT_DIFF_FORMAT_INVALID',
      '--format must be text, json, sarif, or github-summary.',
    );
  }
  const guide = options.guide;
  if (guide !== undefined && ((guide !== 'ja' && guide !== 'en')
    || !['text', 'github-summary'].includes(options.format) || options.includeSuppressed)) {
    throw new ContractDiffCliError('CONTRACT_DIFF_GUIDE_INVALID',
      '--guide requires en or ja, text or github-summary, and no --include-suppressed.');
  }
  if (!CONTRACT_DIFF_FAIL_ON.includes(options.failOn as ContractDiffFailOn)) {
    throw new ContractDiffCliError('CONTRACT_DIFF_FAIL_ON_INVALID', '--fail-on must be error, warning, or never.');
  }
  if (!['aws', 'cloudflare'].includes(options.target ?? '')) {
    throw new ContractDiffCliError('CONTRACT_DIFF_TARGET_INVALID', '--target must be aws or cloudflare.');
  }
  if (options.force && !options.out) {
    throw new ContractDiffCliError('CONTRACT_DIFF_OUTPUT_INVALID', '--force requires --out.');
  }
  if (options.currentDate && !options.exceptions) {
    throw new ContractDiffCliError('CONTRACT_DIFF_DATE_INVALID', '--current-date requires --exceptions.');
  }
  const execution = diffSecurityContractsForCli({
    openapiPath: required(options.openapi, '--openapi'),
    policyPath: required(options.policy, '--policy'),
    target: options.target as 'aws' | 'cloudflare',
    exceptionsPath: options.exceptions,
    currentDate: options.currentDate,
    environment: options.environment,
    includeSuppressed: options.includeSuppressed,
    workspaceRoot: options.workspaceRoot,
  });
  const { report } = execution;
  const failOn = options.failOn as ContractDiffFailOn;
  let output: string;
  if (options.format === 'sarif') output = `${JSON.stringify(renderFindingsAsSarif(report), null, 2)}\n`;
  else if (options.format === 'json') output = formatContractDiffJson(report);
  else if (options.format === 'github-summary') output = renderContractDiffGitHubSummary(report, { failOn, guide });
  else if (guide) output = renderFirstFinding(report, guide);
  else output = formatContractDiffText(report, {
    color: !options.out && Boolean(process.stdout.isTTY) && !('NO_COLOR' in process.env),
  });
  if (options.out) writeOutput(outputTarget(options, execution.sourceIdentities, execution.workspace), output);
  else process.stdout.write(output);
  process.exitCode = contractDiffExitCode(report, failOn);
}

export function registerContractDiffCommand(program: Command): void {
  const contract = program
    .command('contract')
    .description('Compare an OpenAPI contract with the effective CDN security policy');
  contract
    .command('diff')
    .description('Emit deterministic security contract drift findings')
    .exitOverride()
    .option('--openapi <path>', 'OpenAPI YAML or JSON file')
    .option('--policy <path>', 'CDN security policy YAML file')
    .option('--target <target>', 'Target platform: aws | cloudflare')
    .option('--exceptions <path>', 'Finding exceptions YAML file')
    .option('--current-date <date>', 'Exception evaluation date in YYYY-MM-DD')
    .option('--environment <name>', 'Deployment environment for scoped finding exceptions')
    .option('--format <format>', 'Output format: text | json | sarif | github-summary', 'text')
    .option('--guide <language>', 'First finding (text) or local report links (github-summary): en | ja')
    .option('--out <path>', 'Write the report inside the workspace')
    .option('--fail-on <severity>', 'Failure threshold: error | warning | never (report only)', 'error')
    .option('--include-suppressed', 'Include suppressed findings in the report')
    .option('--workspace-root <path>', 'Workspace boundary for all inputs and output', '.')
    .option('--force', 'Overwrite an existing regular output file')
    .action((options: ContractDiffCliOptions) => {
      try {
        run(options);
      } catch (error: unknown) {
        if (error instanceof ContractDiffCliError || error instanceof ContractDiffInputError
          || error instanceof OpenApiAnalysisError) {
          console.error(`[ERROR] ${error.code}: ${error.message}`);
          process.exitCode = 2;
        } else {
          console.error('[ERROR] CONTRACT_DIFF_INTERNAL: Contract diff failed unexpectedly.');
          process.exitCode = 3;
        }
      }
    });
}
