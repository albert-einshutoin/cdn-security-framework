// Consumer-side compile check for the published policy types (run by `npm run test:types`).
// Each snippet compiled against the types shipped before json-schema-to-typescript 16.
// A failure here means consumers would have to change their own annotations.
import { validatePolicy, type PolicyDraft } from 'cdn-security-framework/validator';

type SignedComponent = 'method' | 'path' | 'query' | 'body' | 'timestamp' | 'nonce';

// origin.auth from policy/archetypes/microservice-origin.yml, with signed_components
// held in a typed array variable instead of a literal.
const signedComponents: SignedComponent[] = ['method', 'path', 'query', 'body', 'timestamp', 'nonce'];
const microserviceOrigin: PolicyDraft = {
  version: 2,
  origin: {
    timeout: { connect: 5, read: 30 },
    auth: {
      type: 'hmac_signature',
      secret_env: 'ORIGIN_SECRET',
      header_prefix: 'X-CDN-Auth',
      timestamp_tolerance_seconds: 300,
      include_body_hash: false,
      signed_components: signedComponents,
    },
  },
};
validatePolicy({ policy: microserviceOrigin });

// origin.auth built separately without an annotation, so `type` widens to string.
const customHeaderAuth = { type: 'custom_header', header: 'X-Origin-Verify', secret_env: 'ORIGIN_SECRET' };
const customHeaderOrigin: PolicyDraft = { version: 2, origin: { auth: customHeaderAuth } };
validatePolicy({ policy: customHeaderOrigin });

// response_headers.cors assembled from typed variables.
const allowOrigins: string[] = ['https://app.example.com'];
const cors = { allow_origins: allowOrigins, allow_methods: ['GET', 'POST'], allow_credentials: true, max_age: 600 };
const corsPolicy: PolicyDraft = { version: 2, response_headers: { cors } };
validatePolicy({ policy: corsPolicy });
