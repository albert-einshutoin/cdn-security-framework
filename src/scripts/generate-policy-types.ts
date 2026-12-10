#!/usr/bin/env node

// Generates src/types/policy.d.ts from policy/schema.json.
// `npm run types:gen` writes the file; check-generated-types compares against it.

const fs = require('fs');
const path = require('path');
const { compile } = require('json-schema-to-typescript');

const repoRoot = path.join(__dirname, '..');
const schemaPath = path.join(repoRoot, 'policy', 'schema.json');
const outputPath = path.join(repoRoot, 'src', 'types', 'policy.d.ts');

// json-schema-to-typescript 15 typed these objects as `{ [k: string]: unknown }`, because
// they combine `properties` with `allOf`. Version 16 types each property, which rejects
// values consumers could pass before, such as a `string[]` for signed_components or a
// `type` held in a `string` variable. Keep the published shape; the schema still
// validates these objects at runtime. test/types/policy-consumer-compat.ts guards this.
const OPEN_OBJECT_TS_TYPE = '{\n[k: string]: unknown;\n}';
const OPEN_OBJECT_POINTERS = [
  ['properties', 'response_headers', 'properties', 'cors'],
  ['properties', 'origin', 'properties', 'auth'],
];

function schemaNodeAt(schema: any, pointer: string[]) {
  const node = pointer.reduce((current, key) => (current == null ? undefined : current[key]), schema);
  if (node == null || typeof node !== 'object') {
    throw new Error(`[types] policy/schema.json has no node at /${pointer.join('/')}`);
  }
  return node;
}

function withOpenObjectTypes(schema: any) {
  const copy = structuredClone(schema);
  for (const pointer of OPEN_OBJECT_POINTERS) {
    schemaNodeAt(copy, pointer).tsType = OPEN_OBJECT_TS_TYPE;
  }
  return copy;
}

async function generatePolicyTypes(): Promise<string> {
  const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  // Same options as the json2ts CLI: `--unknownAny`, $refs resolved next to the schema.
  return compile(withOpenObjectTypes(schema), 'policy/schema.json', {
    cwd: path.dirname(schemaPath),
    unknownAny: true,
  });
}

async function main() {
  fs.writeFileSync(outputPath, await generatePolicyTypes());
  console.log('[types] wrote src/types/policy.d.ts');
}

if (require.main === module) {
  main().catch((error) => {
    console.error(error);
    process.exit(1);
  });
}

module.exports = { generatePolicyTypes };
