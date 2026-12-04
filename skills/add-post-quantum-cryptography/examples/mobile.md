# iOS, Android, and React Native

pqckit has native Swift and Kotlin bindings over the same Rust core. They are beta and built from source; the Swift package is tested on macOS and Linux and built for the iOS Simulator in CI, and the Kotlin/JNI layer is tested on the desktop JVM with Android libraries built in CI. Tell the user that on-device testing is their responsibility.

## iOS (Swift)

Setup: on a Mac, run `packages/swift/scripts/build-xcframework.sh` in the pqckit repository, then in Xcode **File > Add Package Dependencies > Add Local...** and select `packages/swift`. Add the `PQCKit` library to the app target.

```swift
import PQCKit

// Encrypt to the server's pinned public key (ship it in the app bundle or config)
let serverKey = "pqpk_..."
let ciphertext = try await Task.detached { try PQC.encrypt(payloadJSON, publicKey: serverKey) }.value

// Verify a server-signed response
let valid = try PQC.verify(body, signature: signatureHeader, publicKey: serverSigningKey)
```

Device keys: generate with `PQC.generateKeyPair()` and store the private key in the Keychain:

```swift
let keys = try PQC.generateKeyPair()
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "com.example.app.pqckit",
    kSecAttrAccount as String: "encryption-key",
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    kSecValueData as String: Data(keys.privateKey.utf8),
]
let status = SecItemAdd(query as CFDictionary, nil)
guard status == errSecSuccess else { throw KeychainError(status) }   // your error type
```

The Secure Enclave does not support post-quantum keys, so pqckit keys are software keys protected by the Keychain. Run pqckit calls off the main thread.

## Android (Kotlin)

Setup:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
cargo install cargo-ndk
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 -o /path/to/app/src/main/jniLibs \
  build -p pqckit-ffi --release --features jni
```

Copy `packages/kotlin/src/main/kotlin/io/github/pqckit/PQC.kt` into the app, keeping the package `io.github.pqckit` (JNI symbol names depend on it). With R8/ProGuard:

```
-keep class io.github.pqckit.PQCNative { *; }
-keep class io.github.pqckit.PQCException { <init>(java.lang.String, java.lang.String); }
```

```kotlin
import io.github.pqckit.PQC
import io.github.pqckit.PQCException

suspend fun encryptForServer(payload: String, serverKey: String): String =
    withContext(Dispatchers.Default) { PQC.encrypt(payload, serverKey) }

try {
    val text = PQC.decrypt(ciphertext, privateKey)
} catch (e: PQCException) {
    Log.w("pqc", "decrypt failed: ${e.code}")   // never log keys or plaintext
}
```

Android Keystore does not support post-quantum keys. Encrypt the pqckit private key with a Keystore-backed AES key (for example Jetpack Security `EncryptedFile`) before storing it.

## React Native / Expo

The npm package cannot run on Hermes (no WebAssembly). Write a native module that forwards to the Swift and Kotlin bindings, for example with the Expo Modules API:

```swift
// ios/PqcModule.swift
import ExpoModulesCore
import PQCKit

public class PqcModule: Module {
  public func definition() -> ModuleDefinition {
    Name("Pqc")
    AsyncFunction("encrypt") { (text: String, publicKey: String) in try PQC.encrypt(text, publicKey: publicKey) }
    AsyncFunction("verify") { (message: String, signature: String, publicKey: String) in
      try PQC.verify(message, signature: signature, publicKey: publicKey)
    }
  }
}
```

```kotlin
// android/src/main/java/.../PqcModule.kt
class PqcModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("Pqc")
    AsyncFunction("encrypt") { text: String, publicKey: String -> PQC.encrypt(text, publicKey) }
    AsyncFunction("verify") { message: String, signature: String, publicKey: String -> PQC.verify(message, signature, publicKey) }
  }
}
```

```ts
import { requireNativeModule } from "expo-modules-core";
const Pqc = requireNativeModule("Pqc");
const ciphertext: string = await Pqc.encrypt(JSON.stringify(payload), SERVER_PUBLIC_KEY);
```

This module is a pattern, not a published package, and has not been tested in the pqckit repository. Ciphertexts it produces decrypt with the Node.js or Python packages because the formats are identical.

## Flutter

Use `dart:ffi` (or `ffigen`) with `packages/ffi/include/pqckit.h`, building `libpqckit` per target as above without the `jni` feature. Free every output buffer with `pqc_buffer_free`. Not tested in the pqckit repository.
