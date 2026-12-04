package io.github.pqckit

import java.io.File

/** Every error thrown by pqckit. [code] is stable across all language bindings. */
class PQCException(val code: String, message: String) : Exception(message)

/** A key pair in text form. `toString()` never prints the private key. */
data class KeyPair(val publicKey: String, val privateKey: String) {
    override fun toString(): String = "KeyPair(publicKey=${publicKey.take(16)}..., privateKey=[redacted])"
}

/** The result of [PQC.encapsulate]. Never transmit [sharedSecret]; send [ciphertext]. */
class Encapsulation(val sharedSecret: ByteArray, val ciphertext: ByteArray)

/** What a key is, without revealing it. */
data class KeyInfo(val type: String, val algorithm: String, val usage: String, val fingerprint: String)

/**
 * Post-quantum cryptography for Android and the JVM.
 *
 * ```kotlin
 * val keys = PQC.generateKeyPair()
 * val encrypted = PQC.encrypt("Hello, World!", keys.publicKey)
 * val decrypted = PQC.decrypt(encrypted, keys.privateKey)
 * ```
 *
 * Operations are CPU-bound and synchronous; call them off the main thread
 * (for example `withContext(Dispatchers.Default) { ... }`).
 */
object PQC {
    private val EMPTY = ByteArray(0)
    private fun bytes(text: String?) = text?.toByteArray(Charsets.UTF_8) ?: EMPTY

    val version: String get() = PQCNative.version()

    /** Encryption key pair. Defaults to ML-KEM-768; also "ML-KEM-1024" and the hybrid "X-Wing". */
    fun generateKeyPair(algorithm: String? = null): KeyPair =
        PQCNative.generateKeyPair(algorithm ?: "").let { KeyPair(it[0], it[1]) }

    /** Signing key pair. Defaults to ML-DSA-65. */
    fun generateSigningKeyPair(algorithm: String? = null): KeyPair =
        PQCNative.generateSigningKeyPair(algorithm ?: "").let { KeyPair(it[0], it[1]) }

    /** Encrypts text. Returns a text ciphertext (`pqct_...`). */
    fun encrypt(text: String, publicKey: String, context: String? = null): String =
        PQCNative.encryptToText(bytes(text), publicKey, bytes(context))

    /** Decrypts a text ciphertext to text. */
    fun decrypt(ciphertext: String, privateKey: String, context: String? = null): String {
        val plaintext = PQCNative.decrypt(bytes(ciphertext), privateKey, bytes(context))
        val decoder = Charsets.UTF_8.newDecoder()
        return try {
            decoder.decode(java.nio.ByteBuffer.wrap(plaintext)).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw PQCException("INVALID_INPUT", "plaintext is not UTF-8 text; use decryptBytes")
        } finally {
            plaintext.fill(0)
        }
    }

    /** Encrypts bytes. Returns the binary ciphertext. */
    fun encryptBytes(data: ByteArray, publicKey: String, context: ByteArray = EMPTY): ByteArray =
        PQCNative.encrypt(data, publicKey, context)

    /** Decrypts a binary or text ciphertext to bytes. */
    fun decryptBytes(ciphertext: ByteArray, privateKey: String, context: ByteArray = EMPTY): ByteArray =
        PQCNative.decrypt(ciphertext, privateKey, context)

    /** Encrypts a file with bounded memory. Returns the number of plaintext bytes. */
    fun encryptFile(source: File, destination: File, publicKey: String, context: ByteArray = EMPTY): Long =
        PQCNative.encryptFile(source.path, destination.path, publicKey, context)

    /** Decrypts a file. The destination is only created if the whole file authenticates. */
    fun decryptFile(source: File, destination: File, privateKey: String, context: ByteArray = EMPTY): Long =
        PQCNative.decryptFile(source.path, destination.path, privateKey, context)

    /** Signs text. Returns the signature as base64url text. */
    fun sign(message: String, privateKey: String, context: String? = null): String =
        PQCNative.base64UrlEncode(PQCNative.sign(bytes(message), privateKey, bytes(context)))

    /** Signs bytes. Returns the raw FIPS 204 / FIPS 205 signature. */
    fun signBytes(message: ByteArray, privateKey: String, context: ByteArray = EMPTY): ByteArray =
        PQCNative.sign(message, privateKey, context)

    /** Verifies a base64url signature. Returns false when it does not match. */
    fun verify(message: String, signature: String, publicKey: String, context: String? = null): Boolean {
        val raw = try { PQCNative.base64UrlDecode(signature) } catch (e: PQCException) { EMPTY }
        return PQCNative.verify(bytes(message), raw, publicKey, bytes(context))
    }

    /** Verifies a raw signature. Returns false when it does not match. */
    fun verifyBytes(message: ByteArray, signature: ByteArray, publicKey: String, context: ByteArray = EMPTY): Boolean =
        PQCNative.verify(message, signature, publicKey, context)

    /** Establishes a shared secret with the owner of [publicKey] (replaces ECDH / X25519). */
    fun encapsulate(publicKey: String): Encapsulation =
        PQCNative.encapsulate(publicKey).let { Encapsulation(it[0], it[1]) }

    /** Recovers the shared secret from a KEM ciphertext. */
    fun decapsulate(ciphertext: ByteArray, privateKey: String): ByteArray =
        PQCNative.decapsulate(ciphertext, privateKey)

    /** HKDF-SHA256. [info] names the purpose of the derived key. */
    fun deriveKey(secret: ByteArray, info: String, salt: ByteArray = EMPTY, length: Int = 32): ByteArray =
        PQCNative.deriveKey(secret, salt, bytes(info), length)

    /** AES-256-GCM with a 32-byte key. */
    fun symmetricEncrypt(data: ByteArray, key: ByteArray, aad: ByteArray = EMPTY): ByteArray =
        PQCNative.symmetricEncrypt(data, key, aad)

    fun symmetricDecrypt(ciphertext: ByteArray, key: ByteArray, aad: ByteArray = EMPTY): ByteArray =
        PQCNative.symmetricDecrypt(ciphertext, key, aad)

    fun getPublicKey(privateKey: String): String = PQCNative.publicKeyFromPrivate(privateKey)

    fun inspectKey(key: String): KeyInfo = PQCNative.keyInfo(key).let { KeyInfo(it[0], it[1], it[2], it[3]) }

    /** "bytes" (versioned binary) or "raw" (standard encoding). */
    fun exportKey(key: String, format: String): ByteArray = PQCNative.exportKey(key, format)

    /** Imports a key from "text", "bytes" or "raw" (raw also needs [type] and [algorithm]). */
    fun importKey(data: ByteArray, format: String, type: String? = null, algorithm: String? = null): String =
        PQCNative.importKey(data, format, type ?: "", algorithm ?: "")

    fun randomBytes(length: Int): ByteArray = PQCNative.randomBytes(length)
}

/** Raw JNI entry points implemented by the pqckit native library. Use [PQC] instead. */
object PQCNative {
    init {
        System.loadLibrary("pqckit")
    }

    @JvmStatic external fun version(): String
    @JvmStatic external fun generateKeyPair(algorithm: String): Array<String>
    @JvmStatic external fun generateSigningKeyPair(algorithm: String): Array<String>
    @JvmStatic external fun encrypt(data: ByteArray, key: String, context: ByteArray): ByteArray
    @JvmStatic external fun encryptToText(data: ByteArray, key: String, context: ByteArray): String
    @JvmStatic external fun decrypt(ciphertext: ByteArray, key: String, context: ByteArray): ByteArray
    @JvmStatic external fun encryptFile(source: String, destination: String, key: String, context: ByteArray): Long
    @JvmStatic external fun decryptFile(source: String, destination: String, key: String, context: ByteArray): Long
    @JvmStatic external fun sign(message: ByteArray, key: String, context: ByteArray): ByteArray
    @JvmStatic external fun verify(message: ByteArray, signature: ByteArray, key: String, context: ByteArray): Boolean
    @JvmStatic external fun encapsulate(key: String): Array<ByteArray>
    @JvmStatic external fun decapsulate(ciphertext: ByteArray, key: String): ByteArray
    @JvmStatic external fun deriveKey(secret: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray
    @JvmStatic external fun symmetricEncrypt(data: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    @JvmStatic external fun symmetricDecrypt(ciphertext: ByteArray, key: ByteArray, aad: ByteArray): ByteArray
    @JvmStatic external fun publicKeyFromPrivate(key: String): String
    @JvmStatic external fun keyInfo(key: String): Array<String>
    @JvmStatic external fun exportKey(key: String, format: String): ByteArray
    @JvmStatic external fun importKey(data: ByteArray, format: String, kind: String, algorithm: String): String
    @JvmStatic external fun randomBytes(length: Int): ByteArray
    @JvmStatic external fun base64UrlEncode(data: ByteArray): String
    @JvmStatic external fun base64UrlDecode(text: String): ByteArray
}
