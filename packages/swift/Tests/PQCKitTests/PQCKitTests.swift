import Foundation
import PQCKit
import XCTest

final class PQCKitTests: XCTestCase {
    func testEncryptDecrypt() throws {
        let keys = try PQC.generateKeyPair()
        let encrypted = try PQC.encrypt("Hello, World!", publicKey: keys.publicKey)
        XCTAssertTrue(encrypted.hasPrefix("pqct_"))
        XCTAssertEqual(try PQC.decrypt(encrypted, privateKey: keys.privateKey), "Hello, World!")
        XCTAssertFalse(keys.description.contains(keys.privateKey.dropFirst(5).prefix(16)))
        XCTAssertThrowsError(try PQC.decrypt(encrypted, privateKey: keys.privateKey, context: "other")) {
            XCTAssertEqual(($0 as? PQCError)?.code, "DECRYPTION_FAILED")
        }
        XCTAssertThrowsError(try PQC.encrypt("x", publicKey: keys.privateKey)) {
            XCTAssertEqual(($0 as? PQCError)?.code, "WRONG_KEY_TYPE")
        }
        XCTAssertThrowsError(try PQC.generateKeyPair("RSA-2048")) {
            XCTAssertEqual(($0 as? PQCError)?.code, "UNSUPPORTED_ALGORITHM")
        }
    }

    func testHybridBytesAndJSON() throws {
        let keys = try PQC.generateKeyPair("X-Wing")
        let data = Data([0, 1, 2, 255])
        XCTAssertEqual(try PQC.decryptBytes(PQC.encryptBytes(data, publicKey: keys.publicKey), privateKey: keys.privateKey), data)

        struct Order: Codable, Equatable { let id: Int; let item: String }
        let sealed = try PQC.encryptJSON(Order(id: 7, item: "book"), publicKey: keys.publicKey)
        XCTAssertEqual(try PQC.decryptJSON(Order.self, from: sealed, privateKey: keys.privateKey), Order(id: 7, item: "book"))
    }

    func testSignVerify() throws {
        for algorithm in ["ML-DSA-65", "SLH-DSA-SHA2-128s"] {
            let keys = try PQC.generateSigningKeyPair(algorithm)
            let signature = try PQC.sign("message", privateKey: keys.privateKey, context: "ctx")
            XCTAssertTrue(try PQC.verify("message", signature: signature, publicKey: keys.publicKey, context: "ctx"))
            XCTAssertFalse(try PQC.verify("message", signature: signature, publicKey: keys.publicKey))
            XCTAssertFalse(try PQC.verify("other", signature: signature, publicKey: keys.publicKey, context: "ctx"))
            XCTAssertFalse(try PQC.verify("message", signature: "!!", publicKey: keys.publicKey))
        }
    }

    func testKeyEstablishmentAndSymmetric() throws {
        let keys = try PQC.generateKeyPair("ML-KEM-1024")
        let sent = try PQC.encapsulate(keys.publicKey)
        XCTAssertEqual(try PQC.decapsulate(sent.ciphertext, privateKey: keys.privateKey), sent.sharedSecret)
        let sessionKey = try PQC.deriveKey(sent.sharedSecret, info: "session")
        XCTAssertEqual(sessionKey.count, 32)
        let sealed = try PQC.symmetricEncrypt(Data("ping".utf8), key: sessionKey)
        XCTAssertEqual(try PQC.symmetricDecrypt(sealed, key: sessionKey), Data("ping".utf8))
        XCTAssertEqual(try PQC.randomBytes(16).count, 16)
    }

    func testKeyImportExport() throws {
        let keys = try PQC.generateKeyPair()
        let info = try PQC.inspectKey(keys.privateKey)
        XCTAssertEqual(info.type, "private")
        XCTAssertEqual(info.algorithm, "ML-KEM-768")
        XCTAssertEqual(info.usage, "encryption")
        XCTAssertEqual(try PQC.getPublicKey(keys.privateKey), keys.publicKey)
        let raw = try PQC.exportKey(keys.publicKey, format: "raw")
        XCTAssertEqual(raw.count, 1184)
        XCTAssertEqual(try PQC.importKey(raw, format: "raw", type: "public", algorithm: "ML-KEM-768"), keys.publicKey)
        let binary = try PQC.exportKey(keys.privateKey, format: "bytes")
        XCTAssertEqual(try PQC.importKey(binary, format: "bytes"), keys.privateKey)
    }

    func testFiles() throws {
        let keys = try PQC.generateKeyPair()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let plain = dir.appendingPathComponent("plain.bin")
        let data = Data((0..<200_000).map { UInt8($0 % 251) })
        try data.write(to: plain)
        try PQC.encryptFile(plain, to: dir.appendingPathComponent("sealed.pqc"), publicKey: keys.publicKey)
        try PQC.decryptFile(dir.appendingPathComponent("sealed.pqc"), to: dir.appendingPathComponent("opened.bin"), privateKey: keys.privateKey)
        XCTAssertEqual(try Data(contentsOf: dir.appendingPathComponent("opened.bin")), data)
    }
}
