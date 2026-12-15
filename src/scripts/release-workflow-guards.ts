// Test-only helpers that pin how release-npm.yml may be started. Not packed (see package.json "files").

export const RELEASE_BOT = 'github-actions[bot]';
export const RELEASE_REF = 'refs/heads/main';
export const RELEASE_REQUEST_WORKFLOW = '.github/workflows/release-request.yml';

export type GateContext = {
  'github.actor': string;
  'github.triggering_actor': string;
  'github.ref': string;
};

export type GateRow = GateContext & { jobRuns: boolean; stepFails: boolean };

const TOKEN = /\s*(\|\||&&|==|!=|!|\(|\)|'[^']*'|[A-Za-z_][\w.]*|\S)/g;

export function normalizeExpression(expression: string): string {
  return expression.trim().replace(/\s+/g, ' ');
}

// Evaluates only the expression subset the release gates use: context names, string literals,
// ==, !=, !, &&, || and parentheses. Anything else throws, so a new construct cannot pass silently.
// GitHub compares strings case-insensitively; the values tested here differ in more than case.
export function evaluateGateExpression(expression: string, context: GateContext): boolean {
  const tokens = Array.from(expression.matchAll(TOKEN), (match) => match[1]);
  let at = 0;
  const take = (expected?: string): string => {
    const token = tokens[at++];
    if (token === undefined || (expected !== undefined && token !== expected)) {
      throw new Error(`gate expression: expected ${expected ?? 'a token'}, got ${token ?? 'end of input'}`);
    }
    return token;
  };
  const operand = (): string => {
    const token = take();
    if (token.startsWith("'")) return token.slice(1, -1);
    if (Object.prototype.hasOwnProperty.call(context, token)) return context[token as keyof GateContext];
    throw new Error(`gate expression: unsupported operand ${token}`);
  };
  const unary = (): boolean => {
    if (tokens[at] === '!') {
      take();
      return !unary();
    }
    if (tokens[at] === '(') {
      take();
      const value = or();
      take(')');
      return value;
    }
    const left = operand();
    const operator = take();
    const right = operand();
    if (operator === '==') return left === right;
    if (operator === '!=') return left !== right;
    throw new Error(`gate expression: unsupported operator ${operator}`);
  };
  const and = (): boolean => {
    let value = unary();
    while (tokens[at] === '&&') {
      take();
      const right = unary();
      value = value && right;
    }
    return value;
  };
  const or = (): boolean => {
    let value = and();
    while (tokens[at] === '||') {
      take();
      const right = and();
      value = value || right;
    }
    return value;
  };
  const result = or();
  if (at !== tokens.length) throw new Error(`gate expression: unexpected ${tokens[at]}`);
  return result;
}

// Every bot/human actor x bot/human triggering_actor x main/other ref combination.
export function gateTruthTable(jobIf: string, stepIf: string, human: string): GateRow[] {
  const rows: GateRow[] = [];
  for (const actor of [RELEASE_BOT, human]) {
    for (const triggeringActor of [RELEASE_BOT, human]) {
      for (const ref of [RELEASE_REF, 'refs/heads/other']) {
        const context = { 'github.actor': actor, 'github.triggering_actor': triggeringActor, 'github.ref': ref };
        rows.push({ ...context, jobRuns: evaluateGateExpression(jobIf, context), stepFails: evaluateGateExpression(stepIf, context) });
      }
    }
  }
  return rows;
}

const DISPATCH_PATTERNS: Array<[string, RegExp]> = [
  ['gh workflow run', /\bgh\s+workflow\s+run\b/],
  ['dispatches API', /\/dispatches\b/],
  ['Octokit createWorkflowDispatch', /createWorkflowDispatch/],
  ['workflow-dispatch action', /uses:\s*['"]?[^\s'"]*workflow-dispatch/i],
  ['reusable call of release-npm.yml', /uses:\s*['"]?\.\/\.github\/workflows\/release-npm\.ya?ml/],
];

// Any workflow other than release-request.yml that can start a workflow could start
// release-npm.yml as github-actions[bot]; the release gate trusts that none exists.
export function findReleaseDispatchers(files: Array<{ path: string; text: string }>): string[] {
  return files
    .filter((file) => file.path !== RELEASE_REQUEST_WORKFLOW)
    .flatMap((file) => DISPATCH_PATTERNS
      .filter(([, pattern]) => pattern.test(file.text))
      .map(([label]) => `${file.path}: ${label}`));
}
