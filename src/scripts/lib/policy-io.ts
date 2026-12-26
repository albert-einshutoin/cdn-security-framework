const fs = require('fs');
const path = require('path');
const { parsePolicyFile } = require('../../parser');
const {
  errorMessage,
  isErrnoException,
} = require('./errors') as typeof import('./errors');

export type PolicyLoadResult = {
  policy: any;
  warnings: string[];
};

export type CompilerArgs = {
  policyPath: string;
  outDir: string;
  allowPlaceholderToken: boolean;
  failOnPermissive: boolean;
  strictOriginAuth: boolean;
  failOnWafApproximation: boolean;
};

export type ParseArgsOptions = {
  consumeOutputMode?: boolean;
};

export type PolicyLoadError = Error & {
  code?: string;
};

/**
 * Resolve the default policy path under `rootDir`:
 *   `<rootDir>/policy/security.yml` if it exists, otherwise
 *   `<rootDir>/policy/base.yml`.
 *
 * Centralized so every entry point that resolves a default policy (the AWS
 * compiler, the Cloudflare compiler, the infra compiler, the Cloudflare WAF
 * compiler, and the CLI's inline fallback) makes the same choice. Issue #182.
 */
export function defaultPolicyPath(rootDir: string): string {
  const securityPath = path.join(rootDir, 'policy', 'security.yml');
  const basePath = path.join(rootDir, 'policy', 'base.yml');
  return fs.existsSync(securityPath) ? securityPath : basePath;
}

/**
 * Default output directory under `rootDir`: `<rootDir>/dist`.
 */
export function defaultOutDir(rootDir: string): string {
  return path.join(rootDir, 'dist');
}

/**
 * Parse a compiler-style argv.
 *
 * Behavior preserved exactly from the pre-#182 inline copies:
 *   - default policy is `defaultPolicyPath(rootDir)`
 *   - default outDir is `defaultOutDir(rootDir)`
 *   - `--policy <value>` and `<positional>` compete for `policyPath`; the
 *     LAST one seen wins (so argv order between them matters: a positional
 *     that appears after `--policy` overrides the flag, and vice versa)
 *   - `--policy` without any following token is ignored. When a following
 *     token exists, it is consumed as the value, matching the old loop
 *   - `--out-dir <value>` sets `outDir`; same end-of-argv ignored rule
 *   - `--output-mode <value>` is only consumed when callers opt in via
 *     `{ consumeOutputMode: true }`. This keeps non-infra compilers on their
 *     legacy behavior where the value can still become a positional policy
 *     path, while letting infra-style emitters keep `rule-group` out of
 *     policyPath.
 *   - any other flag (including `--allow-placeholder-token`,
 *     `--fail-on-permissive`, `--strict-origin-auth`,
 *     `--fail-on-waf-approximation`, `--rule-group-only`, etc.) is ignored
 *     by the parser — flag detection is handled by the dedicated `has*`
 *     helpers in compile-core
 *   - boolean flags (any `--flag` with no following non-flag value) are
 *     treated as no-arg flags and skipped
 */
export function parseArgs(
  argv: string[],
  rootDir: string,
  options: ParseArgsOptions = {},
): { policyPath: string; outDir: string } {
  let policyPath = defaultPolicyPath(rootDir);
  let outDir = defaultOutDir(rootDir);

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--policy' && argv[i + 1]) {
      policyPath = argv[++i];
      continue;
    }
    if (argv[i] === '--out-dir' && argv[i + 1]) {
      outDir = argv[++i];
      continue;
    }
    if (options.consumeOutputMode && argv[i] === '--output-mode' && argv[i + 1]) {
      // consume value so it does not leak into the positional handler.
      ++i;
      continue;
    }
    if (isFlag(argv[i])) {
      // Unknown / boolean flag — ignored by argv parser. Flag detection
      // (which flags are present) lives in the dedicated has* helpers in
      // compile-core (hasAllowPlaceholderFlag, hasFailOnPermissiveFlag,
      // hasStrictOriginAuthFlag, etc.). A boolean flag has no following
      // value; here we still skip it so it never reaches the positional
      // branch below.
      continue;
    }
    policyPath = argv[i];
  }

  return { policyPath, outDir };
}

export function parseCompilerArgs(argv: string[], rootDir: string): CompilerArgs {
  const parsed = parseArgs(argv, rootDir);
  return {
    ...parsed,
    allowPlaceholderToken: hasFlag(argv, '--allow-placeholder-token'),
    failOnPermissive: hasFlag(argv, '--fail-on-permissive'),
    strictOriginAuth: hasFlag(argv, '--strict-origin-auth'),
    failOnWafApproximation: hasFlag(argv, '--fail-on-waf-approximation'),
  };
}

export function hasFlag(argv: string[], flagName: string): boolean {
  return Array.isArray(argv) && argv.includes(flagName);
}

function isFlag(token: string): boolean {
  return typeof token === 'string' && token.startsWith('--');
}

/**
 * Load a policy file and return the parsed policy. Wraps the lower-level
 * `loadPolicyWithWarnings` so callers that only care about the policy object
 * (and not the parser warnings) get a one-liner.
 */
export function loadPolicy(policyPath: string): any {
  return loadPolicyWithWarnings(policyPath).policy;
}

export function routeMethodWarnings(policy: Partial<import('../../types/policy').CDNSecurityFrameworkPolicy> | null): string[] {
  if (!Array.isArray(policy?.routes)) return [];
  return policy.routes.flatMap((route, index) =>
    route?.request?.allow_methods === undefined ? [] : [
      `[WARN] routes[${index}].request.allow_methods is not enforced on AWS or Cloudflare. ` +
      'Only request.allow_methods applies globally. Enforce per-route restrictions at the origin.',
    ]);
}

/** Return parser and policy warnings. Missing files have code ENOENT. */
export function loadPolicyWithWarnings(policyPath: string): PolicyLoadResult {
  const parsed = parsePolicyFile({ policyPath });
  if (!parsed.ok) {
    const message = parsed.errors.join('; ') || 'failed to parse policy';
    const err: PolicyLoadError = new Error(message);
    if (message.startsWith('policy file not found:')) {
      err.code = 'ENOENT';
    }
    throw err;
  }
  return { policy: parsed.policy, warnings: [...parsed.warnings, ...routeMethodWarnings(parsed.policy)] };
}

export function reportPolicyWarnings(warnings: string[], policyPath?: string, logger: Pick<Console, 'warn'> = console): void {
  if (warnings.length === 0) return;
  if (policyPath) {
    logger.warn('Policy parse warnings:', policyPath);
  } else {
    logger.warn('Policy parse warnings:');
  }
  for (const warning of warnings) {
    logger.warn('  - ' + warning);
  }
}

export function reportPolicyLoadError(policyPath: string, error: unknown, logger: Pick<Console, 'error'> = console): void {
  if (isErrnoException(error) && error.code === 'ENOENT') {
    logger.error('Error: policy file not found:', policyPath);
    return;
  }
  logger.error('Error: failed to parse policy YAML:', errorMessage(error));
}
