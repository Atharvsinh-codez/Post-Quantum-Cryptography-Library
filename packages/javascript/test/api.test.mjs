import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { PQC, PQCError } from "../dist/node.js";

const rejectsWith = (promise, code) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof PQCError, `expected PQCError, got ${error}`);
    assert.equal(error.code, code);
    return true;
  });

test("quick start: encrypt and decrypt text", async () => {
  const { publicKey, privateKey } = await PQC.generateKeyPair();
  assert.match(publicKey, /^pqpk_/);
  assert.match(privateKey, /^pqsk_/);
  const encrypted = await PQC.encrypt("Hello, World!", publicKey);
  assert.match(encrypted, /^pqct_[A-Za-z0-9_-]+$/);
  assert.equal(await PQC.decrypt(encrypted, privateKey), "Hello, World!");
  assert.notEqual(await PQC.encrypt("Hello, World!", publicKey), encrypted);
  assert.equal(await PQC.decrypt(await PQC.encrypt("π ≈ 3.14 🔐", publicKey), privateKey), "π ≈ 3.14 🔐");
});

test("quick start: sign and verify", async () => {
  const { publicKey, privateKey } = await PQC.generateSigningKeyPair();
  const signature = await PQC.sign("message", privateKey);
  assert.equal(typeof signature, "string");
  assert.equal(await PQC.verify("message", signature, publicKey), true);
  assert.equal(await PQC.verify("message!", signature, publicKey), false);
  assert.equal(await PQC.verify("message", "not base64url !!", publicKey), false);
  assert.equal(await PQC.verify("message", signature.slice(0, -4), publicKey), false);
  const raw = await PQC.signBytes(new TextEncoder().encode("message"), privateKey);
  assert.equal(raw.length, 3309);
  assert.equal(await PQC.verify("message", raw, publicKey), true);
  const scoped = await PQC.sign("message", privateKey, { context: "login" });
  assert.equal(await PQC.verify("message", scoped, publicKey, { context: "login" }), true);
  assert.equal(await PQC.verify("message", scoped, publicKey), false);
  await rejectsWith(PQC.sign("m", privateKey, { context: "x".repeat(256) }), "INVALID_INPUT");
});

test("JSON and binary data", async () => {
  const { publicKey, privateKey } = await PQC.generateKeyPair();
  const value = { user: "ada", roles: ["admin"], nested: { n: 1.5, ok: true, none: null } };
  assert.deepEqual(await PQC.decryptJSON(await PQC.encryptJSON(value, publicKey), privateKey), value);
  await rejectsWith(PQC.encryptJSON(undefined, publicKey), "INVALID_INPUT");
  await rejectsWith(PQC.decryptJSON(await PQC.encrypt("not json", publicKey), privateKey), "INVALID_INPUT");
  const bytes = new Uint8Array([0, 255, 128, 7]);
  const ciphertext = await PQC.encryptBytes(bytes, publicKey);
  assert.ok(ciphertext instanceof Uint8Array);
  assert.deepEqual(await PQC.decryptBytes(ciphertext, privateKey), bytes);
  await rejectsWith(PQC.decrypt(ciphertext, privateKey), "INVALID_INPUT");
  const viaBuffer = await PQC.encrypt(Buffer.from("from a Buffer"), publicKey);
  assert.equal(await PQC.decrypt(Buffer.from(viaBuffer), privateKey), "from a Buffer");
  const offsetView = new Uint8Array(new Uint8Array([9, 9, 1, 2, 3]).buffer, 2, 3);
  assert.deepEqual(await PQC.decryptBytes(await PQC.encryptBytes(offsetView, publicKey), privateKey), new Uint8Array([1, 2, 3]));
});

test("context binds a ciphertext to its purpose", async () => {
  const { publicKey, privateKey } = await PQC.generateKeyPair();
  const encrypted = await PQC.encrypt("42", publicKey, { context: "user:7" });
  assert.equal(await PQC.decrypt(encrypted, privateKey, { context: "user:7" }), "42");
  await rejectsWith(PQC.decrypt(encrypted, privateKey, { context: "user:8" }), "DECRYPTION_FAILED");
  await rejectsWith(PQC.decrypt(encrypted, privateKey), "DECRYPTION_FAILED");
});

test("every encryption algorithm, including the hybrid", async () => {
  for (const algorithm of ["ML-KEM-768", "ML-KEM-1024", "X-Wing"]) {
    const { publicKey, privateKey } = await PQC.generateKeyPair({ algorithm });
    assert.equal((await PQC.inspectKey(publicKey)).algorithm, algorithm);
    assert.equal(await PQC.decrypt(await PQC.encrypt(algorithm, publicKey), privateKey), algorithm);
  }
});

test("signature algorithms", async () => {
  for (const algorithm of ["ML-DSA-44", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"]) {
    const { publicKey, privateKey } = await PQC.generateSigningKeyPair({ algorithm });
    const signature = await PQC.sign(algorithm, privateKey);
    assert.equal(await PQC.verify(algorithm, signature, publicKey), true, algorithm);
    assert.equal(await PQC.verify("x", signature, publicKey), false, algorithm);
  }
});

test("tampering and wrong keys are rejected", async () => {
  const alice = await PQC.generateKeyPair();
  const bob = await PQC.generateKeyPair();
  const ciphertext = await PQC.encryptBytes("secret", alice.publicKey);
  await rejectsWith(PQC.decryptBytes(ciphertext, bob.privateKey), "DECRYPTION_FAILED");
  for (const index of [5, 600, ciphertext.length - 1]) {
    const modified = ciphertext.slice();
    modified[index] ^= 1;
    await rejectsWith(PQC.decryptBytes(modified, alice.privateKey), "DECRYPTION_FAILED");
  }
  await rejectsWith(PQC.decryptBytes(ciphertext.slice(0, 200), alice.privateKey), "INVALID_CIPHERTEXT");
  await rejectsWith(PQC.decrypt("hello", alice.privateKey), "INVALID_CIPHERTEXT");
  await rejectsWith(PQC.decrypt("pqct_AAAA", alice.privateKey), "INVALID_CIPHERTEXT");
  const future = ciphertext.slice();
  future[3] = 2;
  await rejectsWith(PQC.decryptBytes(future, alice.privateKey), "UNSUPPORTED_VERSION");
});

test("keys cannot be misused", async () => {
  const encryption = await PQC.generateKeyPair();
  const signing = await PQC.generateSigningKeyPair();
  await rejectsWith(PQC.encrypt("x", signing.publicKey), "WRONG_KEY_TYPE");
  await rejectsWith(PQC.encrypt("x", encryption.privateKey), "WRONG_KEY_TYPE");
  await rejectsWith(PQC.decrypt(await PQC.encrypt("x", encryption.publicKey), encryption.publicKey), "WRONG_KEY_TYPE");
  await rejectsWith(PQC.sign("x", encryption.privateKey), "WRONG_KEY_TYPE");
  await rejectsWith(PQC.verify("x", "AAAA", encryption.publicKey), "WRONG_KEY_TYPE");
  await rejectsWith(PQC.encrypt("x", "not a key"), "INVALID_KEY");
  await rejectsWith(PQC.encrypt("x", encryption), "INVALID_KEY");
  await rejectsWith(PQC.encrypt("x", undefined), "INVALID_KEY");
  await rejectsWith(PQC.encrypt(42, encryption.publicKey), "INVALID_INPUT");
  await rejectsWith(PQC.generateKeyPair({ algorithm: "RSA-2048" }), "UNSUPPORTED_ALGORITHM");
  await rejectsWith(PQC.generateKeyPair({ algorithm: "ML-DSA-65" }), "INVALID_INPUT");
  const strong = await PQC.generateKeyPair({ algorithm: "ML-KEM-1024" });
  await rejectsWith(PQC.decrypt(await PQC.encrypt("x", strong.publicKey), encryption.privateKey), "WRONG_KEY_TYPE");
});

test("errors never contain key material", async () => {
  const { privateKey } = await PQC.generateKeyPair();
  const error = await PQC.decrypt("pqct_AAAA", privateKey.slice(0, -5)).catch((e) => e);
  assert.ok(error instanceof PQCError);
  assert.ok(!error.message.includes(privateKey.slice(5, 30)));
});

test("shared secrets, key derivation and symmetric encryption", async () => {
  const { publicKey, privateKey } = await PQC.generateKeyPair();
  const { sharedSecret, ciphertext } = await PQC.encapsulate(publicKey);
  assert.equal(sharedSecret.length, 32);
  assert.equal(ciphertext.length, 1088);
  assert.deepEqual(await PQC.decapsulate(ciphertext, privateKey), sharedSecret);
  const key = await PQC.deriveKey(sharedSecret, { info: "test session" });
  assert.equal(key.length, 32);
  assert.notDeepEqual(await PQC.deriveKey(sharedSecret, { info: "other" }), key);
  await rejectsWith(PQC.deriveKey(sharedSecret, {}), "INVALID_INPUT");
  const sealed = await PQC.symmetricEncrypt("ping", key, { aad: "seq=1" });
  assert.equal(new TextDecoder().decode(await PQC.symmetricDecrypt(sealed, key, { aad: "seq=1" })), "ping");
  await rejectsWith(PQC.symmetricDecrypt(sealed, key, { aad: "seq=2" }), "DECRYPTION_FAILED");
  await rejectsWith(PQC.symmetricEncrypt("ping", new Uint8Array(16)), "INVALID_KEY");
});

test("RFC 5869 HKDF-SHA256 test case 1", async () => {
  const okm = await PQC.deriveKey(Buffer.alloc(22, 0x0b), {
    salt: Buffer.from("000102030405060708090a0b0c", "hex"),
    info: Buffer.from("f0f1f2f3f4f5f6f7f8f9", "hex"),
    length: 42,
  });
  assert.equal(
    Buffer.from(okm).toString("hex"),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  );
});

test("key import, export and inspection", async () => {
  const { publicKey, privateKey } = await PQC.generateKeyPair();
  assert.equal(await PQC.getPublicKey(privateKey), publicKey);
  const info = await PQC.inspectKey(privateKey);
  assert.deepEqual(
    { type: info.type, algorithm: info.algorithm, usage: info.usage },
    { type: "private", algorithm: "ML-KEM-768", usage: "encryption" },
  );
  assert.equal(info.fingerprint, (await PQC.inspectKey(publicKey)).fingerprint);
  assert.equal(await PQC.exportKey(publicKey), publicKey);
  assert.equal(await PQC.importKey(`  ${publicKey}\n`), publicKey);
  assert.equal(await PQC.importKey(await PQC.exportKey(privateKey, "bytes")), privateKey);
  const raw = await PQC.exportKey(publicKey, "raw");
  assert.equal(raw.length, 1184);
  assert.equal(await PQC.importKey(raw, { format: "raw", type: "public", algorithm: "ML-KEM-768" }), publicKey);
  await rejectsWith(PQC.importKey(raw, { format: "raw", type: "public", algorithm: "ML-KEM-1024" }), "INVALID_KEY");
  await rejectsWith(PQC.importKey(raw, { format: "raw", algorithm: "ML-KEM-768" }), "INVALID_INPUT");
  await rejectsWith(PQC.importKey("pqpk_AAAA"), "INVALID_KEY");
});

test("algorithm listing and version", async () => {
  const algorithms = await PQC.algorithms();
  assert.equal(algorithms.length, 18);
  assert.deepEqual(algorithms.filter((a) => a.isDefault).map((a) => a.name), ["ML-KEM-768", "ML-DSA-65"]);
  assert.deepEqual(algorithms.find((a) => a.name === "ML-KEM-768"), {
    name: "ML-KEM-768", usage: "encryption", standard: "FIPS 203", securityCategory: 3,
    isDefault: true, isHybrid: false, publicKeyBytes: 1184, privateKeyBytes: 64, ciphertextBytes: 1088,
  });
  assert.equal(PQC.version, JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8")).version);
});

test("file encryption streams and is atomic", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pqckit-js-"));
  try {
    const { publicKey, privateKey } = await PQC.generateKeyPair();
    const data = Buffer.alloc(300_000);
    for (let i = 0; i < data.length; i++) data[i] = i % 251;
    await writeFile(join(dir, "plain.bin"), data);
    await PQC.encryptFile(join(dir, "plain.bin"), join(dir, "sealed.pqc"), publicKey);
    await PQC.decryptFile(join(dir, "sealed.pqc"), join(dir, "opened.bin"), privateKey);
    assert.deepEqual(await readFile(join(dir, "opened.bin")), data);
    const sealed = await readFile(join(dir, "sealed.pqc"));
    assert.deepEqual(Buffer.from(await PQC.decryptBytes(sealed, privateKey)), data);
    await writeFile(join(dir, "sealed.pqc"), sealed.subarray(0, sealed.length - 30));
    await rejectsWith(PQC.decryptFile(join(dir, "sealed.pqc"), join(dir, "rejected.bin"), privateKey), "DECRYPTION_FAILED");
    assert.deepEqual((await readdir(dir)).sort(), ["opened.bin", "plain.bin", "sealed.pqc"]);
    await rejectsWith(PQC.encryptFile(join(dir, "missing"), join(dir, "out"), publicKey), "IO_ERROR");
  } finally {
    await rm(dir, { recursive: true });
  }
});

test("web streams", async () => {
  const { publicKey, privateKey } = await PQC.generateKeyPair();
  const data = new Uint8Array(200_000).map((_, i) => i % 249);
  const encrypted = new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(PQC.encryptStream(publicKey))).arrayBuffer());
  assert.deepEqual(await PQC.decryptBytes(encrypted, privateKey), data);
  const decrypted = new Blob([encrypted]).stream().pipeThrough(PQC.decryptStream(privateKey));
  assert.deepEqual(new Uint8Array(await new Response(decrypted).arrayBuffer()), data);
  const truncated = new Blob([encrypted.subarray(0, encrypted.length - 10)]).stream();
  await assert.rejects(new Response(truncated.pipeThrough(PQC.decryptStream(privateKey))).arrayBuffer());
  await assert.rejects(new Response(new Blob([data]).stream().pipeThrough(PQC.encryptStream("bad key"))).arrayBuffer());
});

test("CommonJS entry point works", async () => {
  const { createRequire } = await import("node:module");
  const { PQC: CJS } = createRequire(import.meta.url)("../dist/node.cjs");
  const { publicKey, privateKey } = await CJS.generateKeyPair();
  assert.equal(await CJS.decrypt(await CJS.encrypt("cjs", publicKey), privateKey), "cjs");
});
