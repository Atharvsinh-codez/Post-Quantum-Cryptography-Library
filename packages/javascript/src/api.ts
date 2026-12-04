import init, * as wasm from "./generated/pqckit_wasm.js";
import { WASM_BASE64 } from "./generated/wasm-bytes.js";

/** Stable error codes, identical in every pqckit language binding. */
export type PQCErrorCode =
  | "UNSUPPORTED_ALGORITHM"
  | "INVALID_KEY"
  | "WRONG_KEY_TYPE"
  | "INVALID_CIPHERTEXT"
  | "UNSUPPORTED_VERSION"
  | "DECRYPTION_FAILED"
  | "INVALID_INPUT"
  | "RANDOM_FAILURE"
  | "IO_ERROR"
  | "UNSUPPORTED_ENVIRONMENT";

/** Every error thrown by pqckit. Messages never contain keys, secrets or plaintext. */
export class PQCError extends Error {
  readonly code: PQCErrorCode;

  constructor(code: PQCErrorCode, message: string) {
    super(message);
    this.name = "PQCError";
    this.code = code;
  }
}

/** Text, or any binary buffer. Strings are encoded as UTF-8. */
export type Data = string | ArrayBuffer | ArrayBufferView;

export type EncryptionAlgorithm = "ML-KEM-768" | "ML-KEM-1024" | "X-Wing";

export type SignatureAlgorithm =
  | "ML-DSA-44"
  | "ML-DSA-65"
  | "ML-DSA-87"
  | "SLH-DSA-SHA2-128s"
  | "SLH-DSA-SHA2-128f"
  | "SLH-DSA-SHA2-192s"
  | "SLH-DSA-SHA2-192f"
  | "SLH-DSA-SHA2-256s"
  | "SLH-DSA-SHA2-256f"
  | "SLH-DSA-SHAKE-128s"
  | "SLH-DSA-SHAKE-128f"
  | "SLH-DSA-SHAKE-192s"
  | "SLH-DSA-SHAKE-192f"
  | "SLH-DSA-SHAKE-256s"
  | "SLH-DSA-SHAKE-256f";

/** A key pair in text form. Both keys are plain strings that can be stored and transmitted. */
export interface KeyPair {
  /** Share this key. Starts with `pqpk_`. */
  publicKey: string;
  /** Keep this key secret. Starts with `pqsk_`. */
  privateKey: string;
}

export interface KeyPairOptions {
  /** Defaults to `"ML-KEM-768"`. Use `"X-Wing"` for a classical + post-quantum hybrid. */
  algorithm?: EncryptionAlgorithm;
}

export interface SigningKeyPairOptions {
  /** Defaults to `"ML-DSA-65"`. */
  algorithm?: SignatureAlgorithm;
}

export interface ContextOptions {
  /**
   * Optional domain-separation value that is authenticated but not stored. The same value must be
   * passed to the matching decrypt or verify call. For signatures it is limited to 255 bytes.
   */
  context?: Data;
}

export interface Encapsulation {
  /** 32-byte secret shared with the key owner. Never transmit it. */
  sharedSecret: Uint8Array;
  /** Send this to the key owner, who passes it to `decapsulate`. */
  ciphertext: Uint8Array;
}

export interface DeriveKeyOptions {
  /** Names the purpose of the derived key, for example `"myapp v1 websocket"`. */
  info: Data;
  /** Optional non-secret salt. */
  salt?: Data;
  /** Output length in bytes. Defaults to 32. */
  length?: number;
}

export interface SymmetricOptions {
  /** Additional data that is authenticated but not encrypted. */
  aad?: Data;
}

export interface KeyInfo {
  type: "public" | "private";
  algorithm: EncryptionAlgorithm | SignatureAlgorithm;
  usage: "encryption" | "signing";
  /** SHA-256 fingerprint of the public key as lowercase hex. Identical for both halves of a pair. */
  fingerprint: string;
}

export type KeyFormat = "text" | "bytes" | "raw";

export interface ImportKeyOptions {
  /** Defaults to `"text"` for strings and `"bytes"` for binary data. */
  format?: KeyFormat;
  /** Required for the `"raw"` format. */
  type?: "public" | "private";
  /** Required for the `"raw"` format. */
  algorithm?: EncryptionAlgorithm | SignatureAlgorithm;
}

export interface AlgorithmInfo {
  name: EncryptionAlgorithm | SignatureAlgorithm;
  usage: "encryption" | "signing";
  standard: string;
  /** NIST security category: 1, 2, 3 or 5. */
  securityCategory: number;
  isDefault: boolean;
  isHybrid: boolean;
  publicKeyBytes: number;
  privateKeyBytes: number;
  ciphertextBytes?: number;
  signatureBytes?: number;
}

export interface PQCApi {
  /** Library version. */
  readonly version: string;

  /** Loads the WebAssembly module. Optional: every method awaits it for you. */
  ready(): Promise<void>;

  /** Lists the supported algorithms with their sizes and standards. */
  algorithms(): Promise<AlgorithmInfo[]>;

  /** Generates an encryption key pair (ML-KEM-768 by default). */
  generateKeyPair(options?: KeyPairOptions): Promise<KeyPair>;

  /** Generates a signing key pair (ML-DSA-65 by default). */
  generateSigningKeyPair(options?: SigningKeyPairOptions): Promise<KeyPair>;

  /** Encrypts text or bytes. Returns a text ciphertext (`pqct_...`). */
  encrypt(data: Data, publicKey: string, options?: ContextOptions): Promise<string>;

  /** Decrypts to text. Accepts a text or binary ciphertext. */
  decrypt(ciphertext: Data, privateKey: string, options?: ContextOptions): Promise<string>;

  /** Encrypts any JSON-serializable value. Returns a text ciphertext. */
  encryptJSON(value: unknown, publicKey: string, options?: ContextOptions): Promise<string>;

  /** Decrypts and parses a JSON value. */
  decryptJSON<T = unknown>(ciphertext: Data, privateKey: string, options?: ContextOptions): Promise<T>;

  /** Encrypts text or bytes. Returns the compact binary ciphertext. */
  encryptBytes(data: Data, publicKey: string, options?: ContextOptions): Promise<Uint8Array>;

  /** Decrypts to bytes. Accepts a text or binary ciphertext. */
  decryptBytes(ciphertext: Data, privateKey: string, options?: ContextOptions): Promise<Uint8Array>;

  /**
   * Encrypts a file with bounded memory. Node.js only; in browsers use `encryptStream` with
   * `file.stream()` or `encryptBytes`.
   */
  encryptFile(source: string, destination: string, publicKey: string, options?: ContextOptions): Promise<void>;

  /** Decrypts a file. The destination is only created if the whole file authenticates. Node.js only. */
  decryptFile(source: string, destination: string, privateKey: string, options?: ContextOptions): Promise<void>;

  /** A web `TransformStream` that encrypts with bounded memory. */
  encryptStream(publicKey: string, options?: ContextOptions): TransformStream<Data, Uint8Array>;

  /**
   * A web `TransformStream` that decrypts with bounded memory. Each chunk is authenticated before
   * it is emitted, but truncation is only detected at the end: if the stream errors, discard
   * everything it produced.
   */
  decryptStream(privateKey: string, options?: ContextOptions): TransformStream<Data, Uint8Array>;

  /** Signs text or bytes. Returns the signature as base64url text. */
  sign(message: Data, privateKey: string, options?: ContextOptions): Promise<string>;

  /** Signs text or bytes. Returns the raw FIPS 204 / FIPS 205 signature. */
  signBytes(message: Data, privateKey: string, options?: ContextOptions): Promise<Uint8Array>;

  /**
   * Verifies a signature given as base64url text or raw bytes. Resolves to `false` when the
   * signature does not match; rejects only when the key is unusable.
   */
  verify(message: Data, signature: Data, publicKey: string, options?: ContextOptions): Promise<boolean>;

  /** Establishes a shared secret with the owner of `publicKey` (replaces ECDH / X25519). */
  encapsulate(publicKey: string): Promise<Encapsulation>;

  /** Recovers the shared secret from a KEM ciphertext. */
  decapsulate(ciphertext: Data, privateKey: string): Promise<Uint8Array>;

  /** Derives key material from a shared secret with HKDF-SHA256. */
  deriveKey(secret: Data, options: DeriveKeyOptions): Promise<Uint8Array>;

  /** AES-256-GCM encryption with a 32-byte key, for sessions established with `encapsulate`. */
  symmetricEncrypt(data: Data, key: Data, options?: SymmetricOptions): Promise<Uint8Array>;

  /** Decrypts the output of `symmetricEncrypt`. */
  symmetricDecrypt(ciphertext: Data, key: Data, options?: SymmetricOptions): Promise<Uint8Array>;

  /** Exports a key. `"text"` returns a string; `"bytes"` and `"raw"` return a `Uint8Array`. */
  exportKey(key: string, format?: "text"): Promise<string>;
  exportKey(key: string, format: "bytes" | "raw"): Promise<Uint8Array>;

  /** Imports and validates a key. Returns its text form. */
  importKey(data: Data, options?: ImportKeyOptions): Promise<string>;

  /** Recomputes the public key that belongs to a private key. */
  getPublicKey(privateKey: string): Promise<string>;

  /** Describes a key without revealing it. */
  inspectKey(key: string): Promise<KeyInfo>;

  /** Cryptographically secure random bytes. */
  randomBytes(length: number): Promise<Uint8Array>;
}

// ---------------------------------------------------------------------------------------------

const encoder = new TextEncoder();
const EMPTY = new Uint8Array(0);

function decodeBase64(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

let loading: Promise<void> | undefined;

async function load(): Promise<void> {
  if (typeof WebAssembly !== "object" || typeof WebAssembly.instantiate !== "function") {
    throw new PQCError(
      "UNSUPPORTED_ENVIRONMENT",
      "pqckit needs WebAssembly, which this JavaScript runtime does not provide. " +
        "On React Native use the native iOS/Android bindings instead.",
    );
  }
  if (typeof globalThis.crypto?.getRandomValues !== "function") {
    throw new PQCError(
      "UNSUPPORTED_ENVIRONMENT",
      "pqckit needs crypto.getRandomValues (Web Crypto), which this JavaScript runtime does not provide.",
    );
  }
  try {
    await init({ module_or_path: decodeBase64(WASM_BASE64) });
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new PQCError("UNSUPPORTED_ENVIRONMENT", `pqckit could not start its WebAssembly module: ${detail}`);
  }
}

/** Loads the WebAssembly module once. Every API method awaits this for you. */
export function ready(): Promise<void> {
  if (!loading) {
    loading = load().catch((error) => {
      loading = undefined;
      throw error;
    });
  }
  return loading;
}

function invalid(message: string): PQCError {
  return new PQCError("INVALID_INPUT", message);
}

/** Converts any accepted input to bytes without copying binary buffers. */
export function toBytes(data: Data, name = "data"): Uint8Array {
  if (typeof data === "string") return encoder.encode(data);
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  throw invalid(`${name} must be a string, ArrayBuffer or typed array`);
}

function optionalBytes(data: Data | undefined, name: string): Uint8Array {
  return data === undefined ? EMPTY : toBytes(data, name);
}

function keyText(key: unknown, name: string): string {
  if (typeof key !== "string") {
    throw new PQCError(
      "INVALID_KEY",
      `${name} must be a key string (pqpk_... or pqsk_...). Pass keyPair.publicKey or keyPair.privateKey, not the pair itself.`,
    );
  }
  return key;
}

/** Runs a WebAssembly call and converts its errors to `PQCError`. */
function call<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    if (error instanceof PQCError) throw error;
    const code = (error as { code?: unknown } | null)?.code;
    const message = error instanceof Error ? error.message : String(error);
    throw new PQCError(typeof code === "string" ? (code as PQCErrorCode) : "INVALID_INPUT", message);
  }
}

function decodeText(bytes: Uint8Array, hint: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw invalid(`plaintext is not UTF-8 text; use ${hint}`);
  }
}

/** One step of a streaming operation. */
export interface StreamCipher {
  update(chunk: Uint8Array): Uint8Array;
  finish(): Uint8Array;
  free(): void;
}

/** Internal: used by the file helpers of the Node.js entry point. */
export async function createStreamCipher(
  direction: "encrypt" | "decrypt",
  key: string,
  options: ContextOptions | undefined,
): Promise<StreamCipher> {
  await ready();
  const context = optionalBytes(options?.context, "context");
  const inner = call(() =>
    direction === "encrypt"
      ? new wasm.Encryptor(keyText(key, "publicKey"), context)
      : new wasm.Decryptor(keyText(key, "privateKey"), context),
  );
  return {
    update: (chunk) => call(() => inner.update(chunk)),
    finish: () => call(() => inner.finish()),
    free: () => inner.free(),
  };
}

function transformStream(
  direction: "encrypt" | "decrypt",
  key: string,
  options: ContextOptions | undefined,
): TransformStream<Data, Uint8Array> {
  let cipher: StreamCipher | undefined;
  return new TransformStream<Data, Uint8Array>({
    async start() {
      cipher = await createStreamCipher(direction, key, options);
    },
    transform(chunk, controller) {
      const out = cipher!.update(toBytes(chunk, "chunk"));
      if (out.length > 0) controller.enqueue(out);
    },
    flush(controller) {
      try {
        const out = cipher!.finish();
        if (out.length > 0) controller.enqueue(out);
      } finally {
        cipher!.free();
      }
    },
  });
}

function unsupportedFiles(): never {
  throw new PQCError(
    "UNSUPPORTED_ENVIRONMENT",
    "encryptFile and decryptFile need Node.js. In a browser use encryptStream with file.stream(), or encryptBytes.",
  );
}

/** File operations supplied by the platform entry point. */
export interface FileOperations {
  encryptFile: PQCApi["encryptFile"];
  decryptFile: PQCApi["decryptFile"];
}

export function createPQC(files?: FileOperations): PQCApi {
  const api: PQCApi = {
    version: "0.1.0",
    ready,

    async algorithms() {
      await ready();
      return wasm.algorithms() as AlgorithmInfo[];
    },

    async generateKeyPair(options) {
      await ready();
      return call(() => wasm.generateKeyPair(options?.algorithm ?? "")) as KeyPair;
    },

    async generateSigningKeyPair(options) {
      await ready();
      return call(() => wasm.generateSigningKeyPair(options?.algorithm ?? "")) as KeyPair;
    },

    async encrypt(data, publicKey, options) {
      await ready();
      const context = optionalBytes(options?.context, "context");
      return call(() => wasm.encryptToText(toBytes(data), keyText(publicKey, "publicKey"), context));
    },

    async decrypt(ciphertext, privateKey, options) {
      return decodeText(await api.decryptBytes(ciphertext, privateKey, options), "decryptBytes");
    },

    async encryptJSON(value, publicKey, options) {
      const json = JSON.stringify(value);
      if (json === undefined) throw invalid("value cannot be serialized as JSON");
      return api.encrypt(json, publicKey, options);
    },

    async decryptJSON<T>(ciphertext: Data, privateKey: string, options?: ContextOptions) {
      const text = await api.decrypt(ciphertext, privateKey, options);
      try {
        return JSON.parse(text) as T;
      } catch {
        throw invalid("plaintext is not JSON");
      }
    },

    async encryptBytes(data, publicKey, options) {
      await ready();
      const context = optionalBytes(options?.context, "context");
      return call(() => wasm.encrypt(toBytes(data), keyText(publicKey, "publicKey"), context));
    },

    async decryptBytes(ciphertext, privateKey, options) {
      await ready();
      const context = optionalBytes(options?.context, "context");
      return call(() => wasm.decrypt(toBytes(ciphertext, "ciphertext"), keyText(privateKey, "privateKey"), context));
    },

    encryptFile: files?.encryptFile ?? (async () => unsupportedFiles()),
    decryptFile: files?.decryptFile ?? (async () => unsupportedFiles()),

    encryptStream: (publicKey, options) => transformStream("encrypt", publicKey, options),
    decryptStream: (privateKey, options) => transformStream("decrypt", privateKey, options),

    async sign(message, privateKey, options) {
      return wasm.base64UrlEncode(await api.signBytes(message, privateKey, options));
    },

    async signBytes(message, privateKey, options) {
      await ready();
      const context = optionalBytes(options?.context, "context");
      return call(() => wasm.sign(toBytes(message, "message"), keyText(privateKey, "privateKey"), context));
    },

    async verify(message, signature, publicKey, options) {
      await ready();
      const context = optionalBytes(options?.context, "context");
      let raw: Uint8Array;
      if (typeof signature === "string") {
        try {
          raw = wasm.base64UrlDecode(signature);
        } catch {
          // Not base64url: it cannot be a valid signature, but the key is still checked below.
          raw = EMPTY;
        }
      } else {
        raw = toBytes(signature, "signature");
      }
      return call(() => wasm.verify(toBytes(message, "message"), raw, keyText(publicKey, "publicKey"), context));
    },

    async encapsulate(publicKey) {
      await ready();
      return call(() => wasm.encapsulate(keyText(publicKey, "publicKey"))) as Encapsulation;
    },

    async decapsulate(ciphertext, privateKey) {
      await ready();
      return call(() => wasm.decapsulate(toBytes(ciphertext, "ciphertext"), keyText(privateKey, "privateKey")));
    },

    async deriveKey(secret, options) {
      await ready();
      if (!options || options.info === undefined) {
        throw invalid("deriveKey needs options.info, a label naming the purpose of the key");
      }
      const length = options.length ?? 32;
      if (!Number.isInteger(length)) throw invalid("length must be an integer");
      return call(() =>
        wasm.deriveKey(
          toBytes(secret, "secret"),
          optionalBytes(options.salt, "salt"),
          toBytes(options.info, "info"),
          length,
        ),
      );
    },

    async symmetricEncrypt(data, key, options) {
      await ready();
      return call(() => wasm.symmetricEncrypt(toBytes(data), toBytes(key, "key"), optionalBytes(options?.aad, "aad")));
    },

    async symmetricDecrypt(ciphertext, key, options) {
      await ready();
      return call(() =>
        wasm.symmetricDecrypt(toBytes(ciphertext, "ciphertext"), toBytes(key, "key"), optionalBytes(options?.aad, "aad")),
      );
    },

    exportKey: (async (key: string, format: KeyFormat = "text") => {
      await ready();
      const text = keyText(key, "key");
      if (format === "text") return call(() => wasm.importKey(encoder.encode(text), "text", "", ""));
      return call(() => wasm.exportKey(text, format));
    }) as PQCApi["exportKey"],

    async importKey(data, options) {
      await ready();
      const format = options?.format ?? (typeof data === "string" ? "text" : "bytes");
      return call(() => wasm.importKey(toBytes(data, "key"), format, options?.type ?? "", options?.algorithm ?? ""));
    },

    async getPublicKey(privateKey) {
      await ready();
      return call(() => wasm.publicKeyFromPrivate(keyText(privateKey, "privateKey")));
    },

    async inspectKey(key) {
      await ready();
      return call(() => wasm.keyInfo(keyText(key, "key"))) as KeyInfo;
    },

    async randomBytes(length) {
      await ready();
      if (!Number.isInteger(length) || length < 0) throw invalid("length must be a non-negative integer");
      return call(() => wasm.randomBytes(length));
    },
  };
  return api;
}
