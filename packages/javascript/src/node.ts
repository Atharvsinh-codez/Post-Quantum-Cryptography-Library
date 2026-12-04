import { randomBytes, webcrypto } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { rename, unlink } from "node:fs/promises";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { PQCError, createPQC, createStreamCipher, type ContextOptions } from "./api.js";

export * from "./types.js";

// Node.js 18 only exposes Web Crypto as a global behind a flag; the WebAssembly module needs it.
if (typeof globalThis.crypto?.getRandomValues !== "function") {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto, configurable: true, writable: true });
}

async function transformFile(
  direction: "encrypt" | "decrypt",
  source: string,
  destination: string,
  key: string,
  options: ContextOptions | undefined,
): Promise<void> {
  const cipher = await createStreamCipher(direction, key, options);
  const transform = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      try {
        done(null, cipher.update(chunk));
      } catch (error) {
        done(error as Error);
      }
    },
    flush(done) {
      try {
        done(null, cipher.finish());
      } catch (error) {
        done(error as Error);
      }
    },
  });
  // Write through a temporary file so the destination only ever holds a complete result.
  const temporary = `${destination}.pqckit-${randomBytes(6).toString("hex")}.tmp`;
  try {
    await pipeline(createReadStream(source), transform, createWriteStream(temporary));
    await rename(temporary, destination);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    if (error instanceof PQCError) throw error;
    throw new PQCError("IO_ERROR", error instanceof Error ? error.message : String(error));
  } finally {
    cipher.free();
  }
}

/** The pqckit API. Every method is asynchronous. */
export const PQC = createPQC({
  encryptFile: (source, destination, publicKey, options) =>
    transformFile("encrypt", source, destination, publicKey, options),
  decryptFile: (source, destination, privateKey, options) =>
    transformFile("decrypt", source, destination, privateKey, options),
});
export default PQC;
