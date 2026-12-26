import { assertSupportedNode } from '../lib/node-engine';
assertSupportedNode(require.main === module);

const fs = require('fs');
const path = require('path');
const Ajv = require('ajv');

import type { ErrorObject, ValidateFunction } from 'ajv';
import type { CDNSecurityFrameworkPolicy } from '../types/policy';
import { routeMethodWarnings } from '../scripts/lib/policy-io';
import {
  errorMessage,
  isPolicyValidationError,
} from '../scripts/lib/errors';

const {
  validateAuthGates,
  parsePathPatterns,
} = require('../scripts/lib/compile-core');
const { collectWafHygieneWarnings } = require('../scripts/lib/waf-hygiene');

const DEFAULT_PKG_ROOT = path.join(__dirname, '..');
export type PolicyDraft = Partial<CDNSecurityFrameworkPolicy>;
let compiledSchema: { path: string; text: string; validate: ValidateFunction } | undefined;

type StringRecord = Record<string, unknown>;

export type ValidatePolicyOptions = {
  policy: PolicyDraft | null;
  pkgRoot?: string;
  env?: NodeJS.ProcessEnv;
};

export type ValidatePolicyResult = {
  ok: boolean;
  errors: string[];
  warnings: string[];
};

export function formatAjvErrors(errors: ErrorObject[] = []): string[] {
  return errors.map((err) => {
    const loc = err.instancePath || '(root)';
    const key =
      err.params && err.params.additionalProperty
        ? ` (property "${err.params.additionalProperty}")`
        : '';
    return `  - ${loc} ${err.message}${key}`;
  });
}

export function validateCorsCredentials(policy: PolicyDraft | null): string[] {
  const cors = policy && policy.response_headers && policy.response_headers.cors;
  if (!cors || cors.allow_credentials !== true || !Array.isArray(cors.allow_origins)) {
    return [];
  }
  if (!cors.allow_origins.includes('*')) {
    return [];
  }
  return [
    '  - response_headers.cors: allow_origins cannot include "*" when allow_credentials is true',
  ];
}

function getStringProp(value: unknown, key: string): string | undefined {
  if (!value || typeof value !== 'object') return undefined;
  const entry = (value as StringRecord)[key];
  return typeof entry === 'string' ? entry : undefined;
}

export function validatePolicy(opts: ValidatePolicyOptions): ValidatePolicyResult {
  const pkgRoot = (opts && opts.pkgRoot) || DEFAULT_PKG_ROOT;
  const policy = opts ? opts.policy : null;
  const env = (opts && opts.env) || process.env;
  const errors: string[] = [];
  const warnings: string[] = [];

  const schemaPath = path.resolve(pkgRoot, 'policy', 'schema.json');
  const cached = compiledSchema;
  let schema: unknown;
  let schemaText: string;
  try {
    schemaText = fs.readFileSync(schemaPath, 'utf8');
    if (!cached || cached.path !== schemaPath || cached.text !== schemaText) schema = JSON.parse(schemaText);
  } catch (e: unknown) {
    return { ok: false, errors: [`failed to load schema: ${errorMessage(e)}`], warnings };
  }
  let validate: ValidateFunction;
  if (cached && cached.path === schemaPath && cached.text === schemaText) {
    validate = cached.validate;
  } else {
    const ajv = new Ajv({ allErrors: true, strict: true, strictRequired: false, allowUnionTypes: true });
    validate = ajv.compile(schema);
    // Retain only one exact schema version; reads and env-dependent checks stay live.
    compiledSchema = { path: schemaPath, text: schemaText, validate };
  }
  if (!validate(policy)) {
    errors.push('Schema validation failed:');
    errors.push(...formatAjvErrors(validate.errors || []));
  }

  errors.push(...validateCorsCredentials(policy));

  try {
    const block = (policy && policy.request && policy.request.block) || {};
    if (block.path_patterns !== undefined) {
      parsePathPatterns(block.path_patterns);
    }
  } catch (e: unknown) {
    errors.push(`  - request.block.path_patterns: ${errorMessage(e)}`);
  }

  try {
    validateAuthGates(policy, {
      exitOnError: false,
      allowPlaceholderToken: true,
    });
  } catch (e: unknown) {
    if (isPolicyValidationError(e)) {
      errors.push('Auth gate validation failed:');
      e.validationErrors.forEach((msg: string) => errors.push('  - ' + msg));
    } else {
      errors.push('Auth gate validation error: ' + errorMessage(e));
    }
  }

  const waf = (policy && policy.firewall && policy.firewall.waf) || {};
  if (
    waf.fingerprint_action &&
    !['block', 'count'].includes(waf.fingerprint_action)
  ) {
    errors.push(
      '  - firewall.waf.fingerprint_action must be "block" or "count"',
    );
  }

  warnings.push(...routeMethodWarnings(policy), ...collectWafHygieneWarnings(policy));

  const originAuth = policy && policy.origin && policy.origin.auth;
  const originAuthType = getStringProp(originAuth, 'type');
  const originSecretEnv = getStringProp(originAuth, 'secret_env');
  if (originAuthType === 'custom_header' && originSecretEnv) {
    const envVal = env[originSecretEnv];
    if (envVal !== undefined && envVal.length === 0) {
      warnings.push(
        'origin.auth.secret_env "' +
          originSecretEnv +
          '" is set but empty in the current shell. The edge will refuse to forward the origin-auth header, breaking origin trust. Unset the env or supply a value.',
      );
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
  };
}
