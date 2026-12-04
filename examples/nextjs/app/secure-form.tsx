"use client";

import { useState } from "react";
import { PQC } from "@pqckit/core";
import { signDocument } from "./actions";

const MESSAGE_CONTEXT = "example/nextjs/messages";

export function SecureForm() {
  const [text, setText] = useState("Hello, World!");
  const [log, setLog] = useState<string[]>([]);
  const add = (line: string) => setLog((lines) => [...lines, line]);

  async function send() {
    setLog([]);
    const keys = await (await fetch("/api/keys")).json();
    const ciphertext = await PQC.encryptJSON({ text }, keys.encryptionKey, { context: MESSAGE_CONTEXT });
    add(`encrypted in the browser: ${ciphertext.slice(0, 48)}... (${ciphertext.length} chars)`);

    const response = await fetch("/api/messages", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ciphertext }),
    });
    const { receipt, signature, error } = await response.json();
    if (error) return add(`server error: ${error}`);
    const valid = await PQC.verify(receipt, signature, keys.signingKey);
    add(`receipt ${valid ? "verified" : "REJECTED"}: ${receipt}`);
  }

  async function sign() {
    setLog([]);
    const { signature, publicKey } = await signDocument(text);
    add(`server action signature valid: ${await PQC.verify(text, signature, publicKey)}`);
  }

  return (
    <section>
      <textarea value={text} onChange={(e) => setText(e.target.value)} rows={3} style={{ width: "100%" }} />
      <p>
        <button onClick={send}>Encrypt and send</button> <button onClick={sign}>Sign on server</button>
      </p>
      <pre style={{ whiteSpace: "pre-wrap" }}>{log.join("\n")}</pre>
    </section>
  );
}
