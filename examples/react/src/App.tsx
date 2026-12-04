import { useState } from "react";
import { PQC, PQCError } from "@pqckit/core";
import { useKeyPair } from "./usePQC";

export function App() {
  const encryption = useKeyPair("encryption");
  const signing = useKeyPair("signing");
  const [text, setText] = useState("Hello, World!");
  const [ciphertext, setCiphertext] = useState("");
  const [output, setOutput] = useState("");

  if (!encryption || !signing) return <p>Generating keys...</p>;

  async function run(action: () => Promise<string>) {
    try {
      setOutput(await action());
    } catch (error) {
      setOutput(error instanceof PQCError ? `Error: ${error.code}` : String(error));
    }
  }

  return (
    <main style={{ maxWidth: 640, margin: "3rem auto", fontFamily: "system-ui, sans-serif" }}>
      <h1>pqckit with React</h1>
      <textarea value={text} onChange={(e) => setText(e.target.value)} rows={3} style={{ width: "100%" }} />
      <p>
        <button
          onClick={() =>
            run(async () => {
              const encrypted = await PQC.encrypt(text, encryption.publicKey);
              setCiphertext(encrypted);
              return `Encrypted (${encrypted.length} chars): ${encrypted.slice(0, 60)}...`;
            })
          }
        >
          Encrypt
        </button>{" "}
        <button
          disabled={!ciphertext}
          onClick={() => run(async () => `Decrypted: ${await PQC.decrypt(ciphertext, encryption.privateKey)}`)}
        >
          Decrypt
        </button>{" "}
        <button
          onClick={() =>
            run(async () => {
              const signature = await PQC.sign(text, signing.privateKey);
              const valid = await PQC.verify(text, signature, signing.publicKey);
              return `Signed with ML-DSA-65 (${signature.length} chars). Valid: ${valid}`;
            })
          }
        >
          Sign and verify
        </button>
      </p>
      <output style={{ display: "block", whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{output}</output>
    </main>
  );
}
