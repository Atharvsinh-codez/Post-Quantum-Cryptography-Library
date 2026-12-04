# Express (or any Node.js server) with a React / browser client

Based on `examples/express` and `examples/react` in the pqckit repository.

## Server (`server.mjs`)

```js
import express from "express";
import { PQC, PQCError } from "@pqckit/core";

const CONTEXT = "myapp/messages/v1";

async function loadKey(variable, generate) {
  let privateKey = process.env[variable];
  if (!privateKey) {
    if (process.env.NODE_ENV === "production") throw new Error(`${variable} is not set`);
    console.warn(`${variable} is not set; using a temporary development key.`);
    privateKey = (await generate()).privateKey;
  }
  return { privateKey, publicKey: await PQC.getPublicKey(privateKey) };
}

const encryption = await loadKey("PQC_ENCRYPTION_KEY", () => PQC.generateKeyPair());
const signing = await loadKey("PQC_SIGNING_KEY", () => PQC.generateSigningKeyPair());

const app = express();
app.use(express.json({ limit: "1mb" }));

app.get("/api/keys", async (_req, res) => {
  res.json({
    encryptionKey: encryption.publicKey,
    signingKey: signing.publicKey,
    fingerprint: (await PQC.inspectKey(encryption.publicKey)).fingerprint,
  });
});

app.post("/api/messages", async (req, res, next) => {
  try {
    const message = await PQC.decryptJSON(req.body.ciphertext, encryption.privateKey, { context: CONTEXT });
    const receipt = JSON.stringify({ received: true, at: new Date().toISOString() });
    res.json({ receipt, signature: await PQC.sign(receipt, signing.privateKey) });
  } catch (error) {
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  if (error instanceof PQCError) return res.status(400).json({ error: error.code });
  console.error(error);
  res.status(500).json({ error: "INTERNAL_ERROR" });
});

app.listen(Number(process.env.PORT ?? 3000));
```

CommonJS works too: `const { PQC, PQCError } = require("@pqckit/core");`.

## Browser client (React hook)

```ts
import { useCallback } from "react";

const CONTEXT = "myapp/messages/v1";
const PINNED_FINGERPRINT = import.meta.env.VITE_PQC_FINGERPRINT; // public value, safe in the bundle

export function useSecureSend() {
  return useCallback(async (value: unknown) => {
    const { PQC } = await import("@pqckit/core");
    const keys = await (await fetch("/api/keys")).json();
    if (PINNED_FINGERPRINT && (await PQC.inspectKey(keys.encryptionKey)).fingerprint !== PINNED_FINGERPRINT) {
      throw new Error("Server key does not match the pinned fingerprint");
    }
    const ciphertext = await PQC.encryptJSON(value, keys.encryptionKey, { context: CONTEXT });
    const response = await fetch("/api/messages", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ciphertext }),
    });
    const { receipt, signature, error } = await response.json();
    if (error) throw new Error(error);
    if (!(await PQC.verify(receipt, signature, keys.signingKey))) throw new Error("Invalid receipt signature");
    return JSON.parse(receipt);
  }, []);
}
```

Vue, Svelte, Angular, and plain JavaScript use the same calls; only the framework wiring differs.

## Files and streams

```js
await PQC.encryptFile("backup.tar", "backup.tar.pqc", publicKey);         // Node.js, bounded memory
await PQC.decryptFile("backup.tar.pqc", "backup.tar", privateKey);

// Browser: encrypt a large File in chunks instead of one big buffer
const encrypted = await new Response(file.stream().pipeThrough(PQC.encryptStream(publicKey))).blob();
await fetch("/upload", { method: "POST", body: encrypted });
```

## Checklist

- Private keys only in server env vars; `.env` is git-ignored; `.env.example` has empty placeholders.
- Errors return only `error.code`.
- For heavy bulk work in a busy server, move pqckit calls to a `worker_threads` worker.
