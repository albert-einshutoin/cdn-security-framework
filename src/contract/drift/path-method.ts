import type { SecurityFindingV1 } from '../finding';
import {
  evidenceFor,
  makeFinding,
  normalizedPathShape,
  pathRelation,
  policyEvidence,
  stableFindings,
  createComparisonContext,
  type ComparisonContext,
  type ContractDriftInput,
} from './shared';

export function comparePathMethodContracts(input: ContractDriftInput): SecurityFindingV1[] {
  return comparePathMethodContractsInContext(createComparisonContext(input));
}

export function comparePathMethodContractsInContext(context: ComparisonContext): SecurityFindingV1[] {
  const { input } = context;
  const { declared, allowed } = input;
  const findings: SecurityFindingV1[] = [];
  const methodsPointer = allowed.defaults.methodSource === 'configured'
    ? '/request/allow_methods' : '/request';
  const operationsByPath = new Map<string, typeof declared.operations>();
  for (const operation of declared.operations) {
    const operations = operationsByPath.get(operation.path) ?? [];
    operations.push(operation);
    operationsByPath.set(operation.path, operations);

    if (!allowed.defaults.methods.includes(operation.method)) {
      const monitor = allowed.defaults.requestDecision === 'would-block';
      findings.push(makeFinding({
        ruleId: 'SC-EXPOSURE-002',
        severity: monitor ? 'warning' : 'error',
        confidence: 'deterministic',
        category: 'exposure',
        title: monitor ? 'Declared operation would be blocked in enforce mode' : 'Declared operation blocked by Policy',
        message: monitor
          ? 'The selected Edge target currently allows this operation only because monitor mode downgrades the method rejection.'
          : 'The selected Edge target rejects an operation declared by OpenAPI.',
        route: { method: operation.method, path: operation.path, operationId: operation.operationId },
        expected: { methods: [operation.method] },
        actual: { methods: allowed.defaults.methods, decision: allowed.defaults.requestDecision },
        evidence: evidenceFor(operation, allowed, methodsPointer, 'path-method-drift-v1'),
        remediation: {
          summary: 'Verify the operation is intended. Adding a method to request.allow_methods affects every route. Check origin restrictions before widening the global list.',
          safeAutoFix: false,
        },
      }));
    }
  }

  for (const [routePath, operations] of operationsByPath) {
    const declaredMethods = [...new Set(operations.map(({ method }) => method))].sort();
    const declaredMethodSet = new Set<string>(declaredMethods);
    const extraMethods = allowed.defaults.methods.filter((method) => !declaredMethodSet.has(method));
    const monitor = allowed.defaults.requestDecision === 'would-block';
    if ((extraMethods.length > 0 || monitor) && declared.capabilities.routes === 'complete') {
      findings.push(makeFinding({
        ruleId: 'SC-EXPOSURE-001',
        severity: monitor ? 'warning' : 'error',
        confidence: 'deterministic',
        category: 'exposure',
        title: monitor
          ? 'Monitor mode permits undeclared methods on a declared route'
          : 'Policy allows undeclared methods on a declared route',
        message: monitor
          ? 'Method rejections are observed but not blocked in monitor mode, so the Edge method surface is not restricted.'
          : 'The global Edge method allowlist includes methods not declared for this OpenAPI route.',
        route: { path: routePath },
        expected: { methods: declaredMethods },
        actual: {
          methods: allowed.defaults.methods,
          extraMethods,
          ...(monitor ? {
            decision: allowed.defaults.requestDecision,
            methodSurface: 'unrestricted-by-edge-in-monitor-mode',
          } : {}),
        },
        evidence: evidenceFor(operations[0], allowed, methodsPointer, 'path-method-drift-v1'),
        remediation: {
          summary: monitor
            ? 'Review would-block events and verify the global method list before enabling enforcement. Enforce per-route restrictions at the origin.'
            : extraMethods.includes('OPTIONS') && allowed.defaults.corsOptionsBypass
              ? 'Review CORS preflight separately. Check other routes before removing global methods. Enforce per-route restrictions at the origin.'
              : 'Check whether other routes need these methods before narrowing request.allow_methods. Enforce per-route restrictions at the origin. Declare only intended operations.',
          safeAutoFix: false,
        },
      }));
    }
  }

  const declaredShapes = new Set(declared.operations.map(({ path }) => normalizedPathShape(path)));
  for (const rule of allowed.orderedRules) {
    if (rule.methods.configuredButNotEnforced !== undefined) {
      findings.push(makeFinding({
        ruleId: 'SC-REQUEST-004',
        severity: 'warning',
        confidence: 'deterministic',
        category: 'misconfiguration',
        title: 'Per-route HTTP method filter is not enforced',
        message: 'AWS and Cloudflare use the global method filter. A route allowlist cannot restrict or expand it.',
        expected: { routeMethods: rule.methods.configuredButNotEnforced },
        actual: {
          methodSource: rule.methods.source,
          decision: allowed.defaults.requestDecision,
          corsOptionsBypass: allowed.defaults.corsOptionsBypass,
        },
        evidence: [
          policyEvidence(allowed, `${rule.pointer}/request/allow_methods`, 'path-method-drift-v1'),
          policyEvidence(allowed, methodsPointer, 'path-method-drift-v1'),
        ],
        remediation: {
          summary: 'Enforce route-specific methods at the origin and verify them before removing this setting. Review request.allow_methods across all routes.',
          safeAutoFix: false,
        },
      }));
    }
    if (rule.auth.kind === 'none') continue;
    const policyPaths = rule.auth.exactPath
      ? rule.match.authEffectiveValues
      : [...new Set([...rule.match.values, ...rule.match.authEffectiveValues])].sort();
    for (const prefix of policyPaths) {
      const exactRelations = rule.auth.exactPath
        ? declared.operations.map((operation) => pathRelation(operation, prefix, allowed, 'exact'))
        : [];
      if (rule.auth.exactPath
        && !declaredShapes.has(normalizedPathShape(prefix))
        && exactRelations.every((relation) => relation === 'definitely-disjoint')) {
        findings.push(makeFinding({
          ruleId: 'SC-INVENTORY-002',
          severity: declared.capabilities.routes === 'complete' ? 'error' : 'warning',
          confidence: 'deterministic',
          category: 'inventory',
          title: 'Exact Policy route is not declared',
          message: 'An exact Edge Policy route has no corresponding OpenAPI operation.',
          route: { path: prefix },
          expected: { declaredRoute: true },
          actual: { policyRule: rule.name, exactPath: true },
          evidence: [policyEvidence(
            allowed,
            rule.match.values.includes(prefix)
              ? `${rule.pointer}/match/path_prefixes`
              : `${rule.pointer}/auth_gate/exact_path`,
            'path-method-drift-v1',
          )],
          remediation: { summary: 'Declare the route or remove the exact Policy rule.', safeAutoFix: false },
        }));
      } else if (!rule.auth.exactPath
        && (allowed.defaults.requestDecision !== 'block' || allowed.defaults.methods.length > 0)) {
        const relations = declared.operations.map((operation) => pathRelation(operation, prefix, allowed));
        findings.push(makeFinding({
          ruleId: 'SC-EXPOSURE-003',
          severity: 'warning',
          confidence: 'heuristic',
          category: 'exposure',
          title: 'Broad Policy rule may exceed the declared surface',
          message: 'This prefix rule may cover routes outside the OpenAPI inventory; the analyzer does not promote this uncertainty to an Error.',
          route: { path: prefix },
          expected: { relation: 'declared-surface-only' },
          actual: {
            relations: [...new Set(relations.length === 0 ? ['unknown'] : relations)].sort(),
            policyRule: rule.name,
          },
          evidence: [policyEvidence(
            allowed,
            rule.match.values.includes(prefix)
              ? `${rule.pointer}/match/path_prefixes`
              : `${rule.pointer}/auth_gate`,
            'path-method-drift-v1',
          )],
          remediation: { summary: 'Narrow the prefix or document the intentionally broader Edge surface.', safeAutoFix: false },
        }));
      }
    }
  }
  return stableFindings(findings);
}
