import CPQCKit
import Foundation

/// Every error thrown by pqckit. `code` is stable across all language bindings.
public struct PQCError: Error, CustomStringConvertible, Equatable {
    public let code: String
    public let message: String
    public var description: String { "\(code): \(message)" }
}

/// A key pair in text form. `description` never prints the private key.
public struct KeyPair: CustomStringConvertible, Sendable {
    public let publicKey: String
    public let privateKey: String
    public var description: String { "KeyPair(publicKey: \(publicKey.prefix(16))..., privateKey: [redacted])" }
}

/// The result of `PQC.encapsulate`. Never transmit `sharedSecret`; send `ciphertext`.
public struct Encapsulation: Sendable {
    public let sharedSecret: Data
    public let ciphertext: Data
}

/// What a key is, without revealing it.
public struct KeyInfo: Equatable, Sendable {
    public let type: String
    public let algorithm: String
    public let usage: String
    public let fingerprint: String
}

/// Post-quantum cryptography for iOS, macOS, and other Swift platforms.
///
/// ```swift
/// let keys = try PQC.generateKeyPair()
/// let encrypted = try PQC.encrypt("Hello, World!", publicKey: keys.publicKey)
/// let decrypted = try PQC.decrypt(encrypted, privateKey: keys.privateKey)
/// ```
///
/// All functions are thread-safe, synchronous, and CPU-bound. Call them off the main thread.
public enum PQC {
    public static var version: String { String(cString: pqc_version()) }

    // MARK: Keys

    /// Encryption key pair. Defaults to ML-KEM-768; also "ML-KEM-1024" and the hybrid "X-Wing".
    public static func generateKeyPair(_ algorithm: String? = nil) throws -> KeyPair {
        var pub = PqcBuffer(), priv = PqcBuffer()
        try call { pqc_generate_key_pair(algorithm, &pub, &priv) }
        return KeyPair(publicKey: take(&pub), privateKey: take(&priv))
    }

    /// Signing key pair. Defaults to ML-DSA-65; also ML-DSA-44/87 and SLH-DSA parameter sets.
    public static func generateSigningKeyPair(_ algorithm: String? = nil) throws -> KeyPair {
        var pub = PqcBuffer(), priv = PqcBuffer()
        try call { pqc_generate_signing_key_pair(algorithm, &pub, &priv) }
        return KeyPair(publicKey: take(&pub), privateKey: take(&priv))
    }

    public static func getPublicKey(_ privateKey: String) throws -> String {
        var out = PqcBuffer()
        try call { pqc_public_key_from_private(privateKey, &out) }
        return take(&out)
    }

    public static func inspectKey(_ key: String) throws -> KeyInfo {
        var out = PqcBuffer()
        try call { pqc_key_info(key, &out) }
        let parts = take(&out).split(separator: " ").map(String.init)
        return KeyInfo(type: parts[0], algorithm: parts[1], usage: parts[2], fingerprint: parts[3])
    }

    /// `format` is "bytes" (versioned binary) or "raw" (standard encoding).
    public static func exportKey(_ key: String, format: String) throws -> Data {
        var out = PqcBuffer()
        try call { pqc_export_key(key, format, &out) }
        return takeData(&out)
    }

    /// Imports a key from "text", "bytes" or "raw" (raw also needs `type` and `algorithm`).
    public static func importKey(_ data: Data, format: String, type: String? = nil, algorithm: String? = nil) throws -> String {
        var out = PqcBuffer()
        try withBytes(data) { p, n in try call { pqc_import_key(p, n, format, type, algorithm, &out) } }
        return take(&out)
    }

    // MARK: Encryption

    /// Encrypts text. Returns a text ciphertext (`pqct_...`).
    public static func encrypt(_ text: String, publicKey: String, context: String? = nil) throws -> String {
        var out = PqcBuffer()
        try encryptRaw(Data(text.utf8), publicKey, context.map { Data($0.utf8) } ?? Data(), asText: true, &out)
        return take(&out)
    }

    /// Decrypts a text ciphertext to text.
    public static func decrypt(_ ciphertext: String, privateKey: String, context: String? = nil) throws -> String {
        var plaintext = try decryptBytes(Data(ciphertext.utf8), privateKey: privateKey, context: context.map { Data($0.utf8) } ?? Data())
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        guard let text = String(data: plaintext, encoding: .utf8) else {
            throw PQCError(code: "INVALID_INPUT", message: "plaintext is not UTF-8 text; use decryptBytes")
        }
        return text
    }

    /// Encrypts bytes. Returns the binary ciphertext.
    public static func encryptBytes(_ data: Data, publicKey: String, context: Data = Data()) throws -> Data {
        var out = PqcBuffer()
        try encryptRaw(data, publicKey, context, asText: false, &out)
        return takeData(&out)
    }

    /// Decrypts a binary or text ciphertext to bytes.
    public static func decryptBytes(_ ciphertext: Data, privateKey: String, context: Data = Data()) throws -> Data {
        var out = PqcBuffer()
        try withBytes(ciphertext) { c, cn in
            try withBytes(context) { x, xn in try call { pqc_decrypt(c, cn, privateKey, x, xn, &out) } }
        }
        return takeData(&out)
    }

    /// Encrypts a JSON-encodable value.
    public static func encryptJSON<T: Encodable>(_ value: T, publicKey: String, context: String? = nil) throws -> String {
        let json = try JSONEncoder().encode(value)
        var out = PqcBuffer()
        try encryptRaw(json, publicKey, context.map { Data($0.utf8) } ?? Data(), asText: true, &out)
        return take(&out)
    }

    public static func decryptJSON<T: Decodable>(_ type: T.Type, from ciphertext: String, privateKey: String, context: String? = nil) throws -> T {
        let json = try decryptBytes(Data(ciphertext.utf8), privateKey: privateKey, context: context.map { Data($0.utf8) } ?? Data())
        return try JSONDecoder().decode(type, from: json)
    }

    /// Encrypts a file with bounded memory.
    public static func encryptFile(_ source: URL, to destination: URL, publicKey: String, context: Data = Data()) throws {
        try withBytes(context) { x, xn in
            try call { pqc_encrypt_file(source.path, destination.path, publicKey, x, xn) }
        }
    }

    /// Decrypts a file. The destination is only created if the whole file authenticates.
    public static func decryptFile(_ source: URL, to destination: URL, privateKey: String, context: Data = Data()) throws {
        try withBytes(context) { x, xn in
            try call { pqc_decrypt_file(source.path, destination.path, privateKey, x, xn) }
        }
    }

    // MARK: Signatures

    /// Signs text. Returns the signature as base64url text.
    public static func sign(_ message: String, privateKey: String, context: String? = nil) throws -> String {
        let signature = try signBytes(Data(message.utf8), privateKey: privateKey, context: context.map { Data($0.utf8) } ?? Data())
        var out = PqcBuffer()
        try withBytes(signature) { p, n in try call { pqc_base64url_encode(p, n, &out) } }
        return take(&out)
    }

    /// Signs bytes. Returns the raw FIPS 204 / FIPS 205 signature.
    public static func signBytes(_ message: Data, privateKey: String, context: Data = Data()) throws -> Data {
        var out = PqcBuffer()
        try withBytes(message) { m, mn in
            try withBytes(context) { x, xn in try call { pqc_sign(m, mn, privateKey, x, xn, &out) } }
        }
        return takeData(&out)
    }

    /// Verifies a base64url signature. Returns false when it does not match.
    public static func verify(_ message: String, signature: String, publicKey: String, context: String? = nil) throws -> Bool {
        var raw = PqcBuffer()
        guard pqc_base64url_decode(signature, &raw) == PQC_OK else { return false }
        let bytes = takeData(&raw)
        return try verifyBytes(Data(message.utf8), signature: bytes, publicKey: publicKey, context: context.map { Data($0.utf8) } ?? Data())
    }

    /// Verifies a raw signature. Returns false when it does not match.
    public static func verifyBytes(_ message: Data, signature: Data, publicKey: String, context: Data = Data()) throws -> Bool {
        var valid: Int32 = 0
        try withBytes(message) { m, mn in
            try withBytes(signature) { s, sn in
                try withBytes(context) { x, xn in try call { pqc_verify(m, mn, s, sn, publicKey, x, xn, &valid) } }
            }
        }
        return valid == 1
    }

    // MARK: Key establishment and symmetric helpers

    /// Establishes a shared secret with the owner of `publicKey` (replaces ECDH / X25519).
    public static func encapsulate(_ publicKey: String) throws -> Encapsulation {
        var secret = PqcBuffer(), ciphertext = PqcBuffer()
        try call { pqc_encapsulate(publicKey, &secret, &ciphertext) }
        return Encapsulation(sharedSecret: takeData(&secret), ciphertext: takeData(&ciphertext))
    }

    /// Recovers the shared secret from a KEM ciphertext.
    public static func decapsulate(_ ciphertext: Data, privateKey: String) throws -> Data {
        var out = PqcBuffer()
        try withBytes(ciphertext) { c, n in try call { pqc_decapsulate(c, n, privateKey, &out) } }
        return takeData(&out)
    }

    /// HKDF-SHA256. `info` names the purpose of the derived key.
    public static func deriveKey(_ secret: Data, info: String, salt: Data = Data(), length: Int = 32) throws -> Data {
        var out = PqcBuffer()
        let infoBytes = Data(info.utf8)
        try withBytes(secret) { s, sn in
            try withBytes(salt) { a, an in
                try withBytes(infoBytes) { i, inn in try call { pqc_derive_key(s, sn, a, an, i, inn, length, &out) } }
            }
        }
        return takeData(&out)
    }

    /// AES-256-GCM with a 32-byte key.
    public static func symmetricEncrypt(_ data: Data, key: Data, aad: Data = Data()) throws -> Data {
        var out = PqcBuffer()
        try withBytes(data) { d, dn in
            try withBytes(key) { k, kn in
                try withBytes(aad) { a, an in try call { pqc_symmetric_encrypt(d, dn, k, kn, a, an, &out) } }
            }
        }
        return takeData(&out)
    }

    public static func symmetricDecrypt(_ ciphertext: Data, key: Data, aad: Data = Data()) throws -> Data {
        var out = PqcBuffer()
        try withBytes(ciphertext) { c, cn in
            try withBytes(key) { k, kn in
                try withBytes(aad) { a, an in try call { pqc_symmetric_decrypt(c, cn, k, kn, a, an, &out) } }
            }
        }
        return takeData(&out)
    }

    public static func randomBytes(_ count: Int) throws -> Data {
        var data = Data(count: count)
        try data.withUnsafeMutableBytes { raw in
            try call { pqc_random_bytes(raw.bindMemory(to: UInt8.self).baseAddress, count) }
        }
        return data
    }

    // MARK: Internals

    private static func encryptRaw(_ data: Data, _ key: String, _ context: Data, asText: Bool, _ out: inout PqcBuffer) throws {
        try withBytes(data) { d, dn in
            try withBytes(context) { x, xn in try call { pqc_encrypt(d, dn, key, x, xn, asText ? 1 : 0, &out) } }
        }
    }

    private static func call(_ body: () -> Int32) throws {
        let status = body()
        guard status == PQC_OK else {
            throw PQCError(code: String(cString: pqc_status_name(status)), message: String(cString: pqc_last_error()))
        }
    }

    private static func withBytes<R>(_ data: Data, _ body: (UnsafePointer<UInt8>?, Int) throws -> R) rethrows -> R {
        try data.withUnsafeBytes { raw in try body(raw.bindMemory(to: UInt8.self).baseAddress, raw.count) }
    }

    private static func take(_ buffer: inout PqcBuffer) -> String {
        defer { pqc_buffer_free(&buffer) }
        guard let data = buffer.data else { return "" }
        return String(decoding: UnsafeBufferPointer(start: data, count: buffer.len), as: UTF8.self)
    }

    private static func takeData(_ buffer: inout PqcBuffer) -> Data {
        defer { pqc_buffer_free(&buffer) }
        guard let data = buffer.data else { return Data() }
        return Data(bytes: data, count: buffer.len)
    }
}
