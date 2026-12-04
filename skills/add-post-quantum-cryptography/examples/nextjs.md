# Next.js (App Router)

Pattern: the browser encrypts with the server's public key; route handlers and Server Actions decrypt and sign with private keys that never leave the server. Based on `examples/nextjs` in the pqckit repository, which builds in CI.

No `next.config` changes are needed. Every route that uses pqckit must run on the Node.js runtime.

## `lib/pqc-keys.ts` (server only)

```ts
import "server-only";
import { PQC } from "@pqckit/core";

export const MESSAGE_CONTEXT = "myapp/messages/v1";

type Pair = { privateKey: string; publicKey: string };

async function load(variable: string, generate: () => Promise<{ privateKey: string }>): Promise<Pair> {
  let privateKey = process.env[variable];
  if (!privateKey) {
    if (process.env.NODE_ENV === "production") throw new Error(`${variable} is not set`);
    console.warn(`${variable} is not set; using a temporary development key.`);
    privateKey = (await generate()).privateKey;
  }
  return { privateKey, publicKey: await PQC.getPublicKey(privateKey) };
}

let keys: Promise<{ encryption: Pair; signing: Pair }> | undefined;

export function serverKeys() {
  keys ??= (async () => ({
    encryption: await load("PQC_ENCRYPTION_KEY", () => PQC.generateKeyPair()),
    signing: await load("PQC_SIGNING_KEY", () => PQC.generateSigningKeyPair()),
  }))();
  return keys;
}
```

`.env.example`:

```sh
# Generate with: pqckit keygen --public enc.pub --private enc.key (and --algorithm signing)
PQC_ENCRYPTION_KEY=
PQC_SIGNING_KEY=
```

## `app/api/keys/route.ts`

```ts
import { serverKeys } from "@/lib/pqc-keys";

export const runtime = "nodejs";

export async function GET() {
  const { encryption, signing } = await serverKeys();
  return Response.json({ encryptionKey: encryption.publicKey, signingKey: signing.publicKey });
}
```

## `app/api/messages/route.ts`

```ts
import { PQC, PQCError } from "@pqckit/core";
import { MESSAGE_CONTEXT, serverKeys } from "@/lib/pqc-keys";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const { encryption, signing } = await serverKeys();
  try {
    const { ciphertext } = await request.json();
    const message = await PQC.decryptJSON<{ text: string }>(ciphertext, encryption.privateKey, {
      context: MESSAGE_CONTEXT,
    });
    if (typeof message?.text !== "string") return Response.json({ error: "INVALID_INPUT" }, { status: 400 });
    const receipt = JSON.stringify({ received: message.text.length, at: new Date().toISOString() });
    return Response.json({ receipt, signature: await PQC.sign(receipt, signing.privateKey) });
  } catch (error) {
    if (error instanceof PQCError) return Response.json({ error: error.code }, { status: 400 });
    throw error;
  }
}
```

## `app/secure-form.tsx` (client component)

```tsx
"use client";

import { useState } from "react";

const MESSAGE_CONTEXT = "myapp/messages/v1";

export function SecureForm() {
  const [status, setStatus] = useState("");

  async function send(text: string) {
    const { PQC } = await import("@pqckit/core"); // lazy: keeps the WebAssembly out of the initial bundle
    const keys = await (await fetch("/api/keys")).json();
    const ciphertext = await PQC.encryptJSON({ text }, keys.encryptionKey, { context: MESSAGE_CONTEXT });
    const response = await fetch("/api/messages", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ciphertext }),
    });
    const { receipt, signature, error } = await response.json();
    if (error) return setStatus(`Error: ${error}`);
    setStatus((await PQC.verify(receipt, signature, keys.signingKey)) ? "Delivered (signed receipt verified)" : "Receipt signature invalid");
  }

  return (
    <form action={(data) => send(String(data.get("text") ?? ""))}>
      <textarea name="text" />
      <button type="submit">Send encrypted</button>
      <p>{status}</p>
    </form>
  );
}
```

To pin the key, ship the server's public encryption key or its fingerprint as `NEXT_PUBLIC_PQC_ENCRYPTION_KEY` (public keys are safe to expose) and use it instead of fetching `/api/keys`.

## Server Action

```ts
"use server";
import { PQC } from "@pqckit/core";
import { serverKeys } from "@/lib/pqc-keys";

export async function signDocument(text: string) {
  const { signing } = await serverKeys();
  return { signature: await PQC.sign(text, signing.privateKey), publicKey: signing.publicKey };
}
```

## Encrypting database fields (server)

```ts
const stored = await PQC.encrypt(user.ssn, encryption.publicKey, { context: `users/${user.id}/ssn` });
const ssn = await PQC.decrypt(row.ssn, encryption.privateKey, { context: `users/${row.id}/ssn` });
```

## Checklist

- `export const runtime = "nodejs"` in every route or middleware that imports pqckit (Edge is not supported).
- Private-key modules start with `import "server-only"`; no `NEXT_PUBLIC_` private keys.
- If the site sends a Content Security Policy, add `'wasm-unsafe-eval'` to `script-src`.
- `next build` passes; exercise the form in a browser and confirm the receipt verifies.
