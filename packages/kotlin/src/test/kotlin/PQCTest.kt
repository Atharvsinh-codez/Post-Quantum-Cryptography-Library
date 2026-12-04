// Runs on the desktop JVM against the same native library that ships in the Android AAR.
import io.github.pqckit.PQC
import io.github.pqckit.PQCException
import java.io.File

fun check(condition: Boolean, what: String) { if (!condition) throw AssertionError(what) }

inline fun expectCode(code: String, block: () -> Unit) {
    try { block(); throw AssertionError("expected $code") } catch (e: PQCException) {
        check(e.code == code, "expected $code, got ${e.code}: ${e.message}")
    }
}

fun main() {
    val keys = PQC.generateKeyPair()
    val encrypted = PQC.encrypt("Hello, World!", keys.publicKey)
    check(encrypted.startsWith("pqct_"), "text ciphertext")
    check(PQC.decrypt(encrypted, keys.privateKey) == "Hello, World!", "roundtrip")
    check(!keys.toString().contains(keys.privateKey.substring(5, 20)), "private key redacted")
    expectCode("DECRYPTION_FAILED") { PQC.decrypt(encrypted, keys.privateKey, context = "other") }
    expectCode("WRONG_KEY_TYPE") { PQC.encrypt("x", keys.privateKey) }
    expectCode("UNSUPPORTED_ALGORITHM") { PQC.generateKeyPair("RSA-2048") }

    val hybrid = PQC.generateKeyPair("X-Wing")
    check(PQC.decryptBytes(PQC.encryptBytes(byteArrayOf(1, 2, 3), hybrid.publicKey), hybrid.privateKey).contentEquals(byteArrayOf(1, 2, 3)), "hybrid")

    val signing = PQC.generateSigningKeyPair()
    val signature = PQC.sign("message", signing.privateKey)
    check(PQC.verify("message", signature, signing.publicKey), "verify")
    check(!PQC.verify("other", signature, signing.publicKey), "reject")
    check(!PQC.verify("message", "!!", signing.publicKey), "bad base64")
    expectCode("WRONG_KEY_TYPE") { PQC.sign("x", keys.privateKey) }

    val sent = PQC.encapsulate(keys.publicKey)
    check(PQC.decapsulate(sent.ciphertext, keys.privateKey).contentEquals(sent.sharedSecret), "kem")
    val sessionKey = PQC.deriveKey(sent.sharedSecret, "session")
    check(PQC.symmetricDecrypt(PQC.symmetricEncrypt("ping".toByteArray(), sessionKey), sessionKey).decodeToString() == "ping", "aes")

    val info = PQC.inspectKey(keys.privateKey)
    check(info.type == "private" && info.algorithm == "ML-KEM-768" && info.usage == "encryption", "info")
    check(PQC.getPublicKey(keys.privateKey) == keys.publicKey, "public from private")
    val raw = PQC.exportKey(keys.publicKey, "raw")
    check(PQC.importKey(raw, "raw", "public", "ML-KEM-768") == keys.publicKey, "raw import")

    val dir = kotlin.io.path.createTempDirectory("pqckit-kt").toFile()
    try {
        val plain = File(dir, "plain.bin").apply { writeBytes(ByteArray(200_000) { (it % 251).toByte() }) }
        PQC.encryptFile(plain, File(dir, "sealed.pqc"), keys.publicKey)
        PQC.decryptFile(File(dir, "sealed.pqc"), File(dir, "opened.bin"), keys.privateKey)
        check(File(dir, "opened.bin").readBytes().contentEquals(plain.readBytes()), "file")
    } finally {
        dir.deleteRecursively()
    }
    println("pqckit ${PQC.version}: Kotlin/JNI tests passed")
}
