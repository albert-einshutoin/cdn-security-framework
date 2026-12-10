#!/usr/bin/env node

const fs = require('fs');
const path = require('path');
const { generatePolicyTypes } = require('./generate-policy-types');

const repoRoot = path.join(__dirname, '..');
const committedPath = path.join(repoRoot, 'src', 'types', 'policy.d.ts');

async function main() {
  const generated = await generatePolicyTypes();
  const committed = fs.existsSync(committedPath)
    ? fs.readFileSync(committedPath, 'utf8')
    : null;
  if (committed !== generated) {
    console.error('[types] src/types/policy.d.ts is out of sync. Run `npm run types:gen`.');
    process.exit(1);
  }
  console.log('[types] src/types/policy.d.ts is up to date.');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
