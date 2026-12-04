// Cross-language interoperability check, JavaScript side. See interop.py for usage.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { PQC } from "../../packages/javascript/dist/node.js";

const MESSAGE = "interop: Grüße 🔐";
const [command, directory, producer] = process.argv.slice(2);
const hex = (bytes) => Buffer.from(bytes).toString("hex");

if (command === "produce") {
  const enc = await PQC.generateKeyPair();
  const hybrid = await PQC.generateKeyPair({ algorithm: "X-Wing" });
  const signing = await PQC.generateSigningKeyPair();
  const slh = await PQC.generateSigningKeyPair({ algorithm: "SLH-DSA-SHA2-128f" });
  const kem = await PQC.encapsulate(enc.publicKey);
  const artifacts = {
    encryption: { ...enc, ciphertext: await PQC.encrypt(MESSAGE, enc.publicKey, { context: "ctx" }) },
    hybrid: { ...hybrid, ciphertext: await PQC.encrypt(MESSAGE, hybrid.publicKey) },
    json: { ciphertext: await PQC.encryptJSON({ a: [1, 2, 3], b: MESSAGE }, enc.publicKey) },
    signing: { ...signing, signature: await PQC.sign(MESSAGE, signing.privateKey, { context: "ctx" }) },
    slh: { ...slh, signature: await PQC.sign(MESSAGE, slh.privateKey) },
    kem: { sharedSecret: hex(kem.sharedSecret), ciphertext: hex(kem.ciphertext) },
  };
  await writeFile(join(directory, "javascript.json"), JSON.stringify(artifacts));
  await PQC.encryptFile(join(directory, "message.txt"), join(directory, "javascript.pqc"), enc.publicKey);
} else {
  const a = JSON.parse(await readFile(join(directory, `${producer}.json`), "utf8"));
  assert.equal(await PQC.decrypt(a.encryption.ciphertext, a.encryption.privateKey, { context: "ctx" }), MESSAGE);
  assert.equal(await PQC.decrypt(a.hybrid.ciphertext, a.hybrid.privateKey), MESSAGE);
  assert.deepEqual(await PQC.decryptJSON(a.json.ciphertext, a.encryption.privateKey), { a: [1, 2, 3], b: MESSAGE });
  assert.equal(await PQC.verify(MESSAGE, a.signing.signature, a.signing.publicKey, { context: "ctx" }), true);
  assert.equal(await PQC.verify(MESSAGE, a.signing.signature, a.signing.publicKey), false);
  assert.equal(await PQC.verify(MESSAGE, a.slh.signature, a.slh.publicKey), true);
  const secret = await PQC.decapsulate(Buffer.from(a.kem.ciphertext, "hex"), a.encryption.privateKey);
  assert.equal(hex(secret), a.kem.sharedSecret);
  await PQC.decryptFile(join(directory, `${producer}.pqc`), join(directory, `${producer}.js.out`), a.encryption.privateKey);
  assert.equal(await readFile(join(directory, `${producer}.js.out`), "utf8"), MESSAGE);
  console.log(`javascript: verified artifacts from ${producer}`);
}
