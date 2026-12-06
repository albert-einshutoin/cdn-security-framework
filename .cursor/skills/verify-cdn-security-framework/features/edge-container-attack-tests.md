# Edge Container Attack Tests

Simulate real-world attack payloads (SQL injection, XSS, path traversal, etc.) against generated edge code and verify they are blocked or normalized. Tests security efficacy, not just syntax.

## Sub-features

- **edge-container-attack-tests** — Execute attack simulations
- **sql-injection-block** — Verify SQL injection patterns are blocked
- **xss-block** — Verify XSS payloads are blocked or sanitized
- **path-traversal-block** — Verify ../ and encoded traversal patterns are normalized
- **header-injection-block** — Verify CRLF and header injection attacks are blocked

## How to get to it (user POV)

From package.json scripts:
- `"test:edge-container": "npm run build:ts && node scripts/edge-container-attack-tests.js"`

From AGENTS.md or CI:
- Part of `npm run test:all` (not `test:ci`)

## Driving it

**Preconditions:**
- TypeScript built: `scripts/edge-container-attack-tests.js` exists
- Policy and edge code generated (or test will generate them)

**Commands:**

1. **Run edge container attack tests:**
   ```bash
   cd "$VERIFY_DIR"
   npm run test:edge-container
   ```
   - **Expected:** Exit 0. All attack payloads are blocked or normalized.
   - **Attack vectors tested (inferred):**
     - SQL injection: `' OR 1=1 --`, `1; DROP TABLE users;`
     - XSS: `<script>alert('XSS')</script>`, `javascript:alert(1)`
     - Path traversal: `../../etc/passwd`, `%2e%2e%2f`, `..%2F`
     - Command injection: `; ls -la`, `| cat /etc/passwd`
     - Header injection: `\r\nSet-Cookie: evil=1`
     - Null byte: `%00`, `\x00`
   - **Expected behavior:**
     - Request is **blocked** (403 or similar)
     - Or request is **normalized** (dangerous chars removed, path canonicalized)
     - Or request is **rejected** (400 Bad Request)
   - **Failure means:** Attack payload reached origin unmodified (security bug)

2. **Inspect attack payload samples:**
   ```bash
   cd "$VERIFY_DIR"
   # Attack payloads are likely hardcoded in the test script
   grep -A 5 "attack.*payload" scripts/edge-container-attack-tests.js | head -20
   ```
   - **Expected:** Shows sample attack strings used in tests

**Evidence to capture:**
- Exit code from `npm run test:edge-container`
- Number of attack vectors tested
- Number blocked, normalized, or rejected
- Any attack that passed through unmodified (security failure)
- Sample attack payloads and their outcomes

## Gotchas

- Attack tests use **known bad payloads**, not exhaustive fuzzing. Coverage is good but not complete. Real-world attacks may use novel encoding or obfuscation.
- Tests verify edge code **behavior**, not just pattern matching. Even if the policy says "block SQL injection", the generated code must actually block it.
- Some attacks may be **normalized** instead of blocked. Example: `../../etc/passwd` → `/etc/passwd`. Normalization is acceptable if the origin applies additional validation.
- Tests do not verify **origin-side security**. They only test edge code. If origin is vulnerable and edge passes requests through, the app is still vulnerable.
- Attack simulations are **synthetic**. They do not use real attacker tools or techniques. For penetration testing, hire a security professional.
- Tests may use **fixtures** (sample policies with known blocking rules). If your custom policy disables blocking, tests may fail (expected behavior, not a bug).
- Edge container tests are **runtime tests**, not static analysis. They execute generated code and send requests. Failures indicate the generated code is wrong.
- If attack tests fail, the **policy compiler or generated code** has a bug. This is a critical security issue. Report immediately.
- Main's CI is currently failing. If attack tests fail, record the exact attack payload and response, but do not fix product code (per user instructions).
