# Next.js example (App Router)

- `app/secure-form.tsx` (client component) encrypts a message in the browser with the server's ML-KEM-768 public key.
- `app/api/messages/route.ts` (route handler) decrypts it and returns a receipt signed with ML-DSA-65.
- `app/actions.ts` (Server Action) signs a document on the server.
- `lib/keys.ts` loads the server keys from environment variables and is marked `server-only`, so private keys can never end up in a client bundle.

```sh
npm install
npm run dev        # or: npm run build && npm start
```

`package.json` points at the local package; build it first with `npm run build` in `packages/javascript`. In your own app use `npm install @pqckit/core`.

Set real keys in production (`.env.local`, Vercel project settings, or your secret manager):

```sh
PQC_ENCRYPTION_KEY=pqsk_...
PQC_SIGNING_KEY=pqsk_...
```

Without them each server bundle generates temporary keys, which is only suitable for trying the example.

Notes:

- No `next.config` changes are needed. The same `import { PQC } from "@pqckit/core"` works in client components, server components, route handlers, and Server Actions; the package picks the browser or Node.js build automatically.
- Use the Node.js runtime (`export const runtime = "nodejs"`, the default). The Edge runtime and other environments that forbid compiling WebAssembly from bytes at runtime are not supported yet.
- In this example's production build the home page weighs about 330 KB of JavaScript, most of it the embedded WebAssembly module. Load pqckit only on the pages that need it, or with `await import("@pqckit/core")` when the user takes the action.
