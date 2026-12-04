// Encrypts a message to the server and verifies the signed receipt.
import { PQC } from "@pqckit/core";

const base = process.env.SERVER_URL ?? "http://localhost:3000";
const keys = await (await fetch(`${base}/api/keys`)).json();

const ciphertext = await PQC.encryptJSON({ text: "Hello, World!" }, keys.encryptionKey, {
  context: "example/messages",
});
const response = await fetch(`${base}/api/messages`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ ciphertext }),
});
const { receipt, signature } = await response.json();

if (!(await PQC.verify(receipt, signature, keys.signingKey))) {
  throw new Error("receipt signature is invalid");
}
console.log("verified receipt:", receipt);
