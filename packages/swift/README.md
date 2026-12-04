# PQCKit for Swift (iOS, macOS, tvOS, watchOS, visionOS, Linux)

A Swift package over the pqckit C ABI (`packages/ffi`). Same API and formats as the other bindings: keys, ciphertexts, and signatures are interchangeable with JavaScript, Python, Rust, and Kotlin.

Status: **beta, built from source**. The Swift tests run on Linux and macOS. iOS builds use the same code through an XCFramework; no prebuilt binary is published yet.

```swift
import PQCKit

let keys = try PQC.generateKeyPair()                      // ML-KEM-768
let encrypted = try PQC.encrypt("Hello, World!", publicKey: keys.publicKey)
let decrypted = try PQC.decrypt(encrypted, privateKey: keys.privateKey)

let signing = try PQC.generateSigningKeyPair()            // ML-DSA-65
let signature = try PQC.sign("message", privateKey: signing.privateKey)
let valid = try PQC.verify("message", signature: signature, publicKey: signing.publicKey)
```

Errors are `PQCError` with a stable `code` (`DECRYPTION_FAILED`, `INVALID_KEY`, ...). Calls are synchronous and CPU-bound; run them off the main thread (for example in a `Task.detached` or a background queue).

## iOS and macOS apps

1. On a Mac with Xcode and [rustup](https://rustup.rs):

   ```sh
   git clone https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library
   cd Post-Quantum-Cryptography-Library/packages/swift
   scripts/build-xcframework.sh          # or PQCKIT_PLATFORMS=ios scripts/build-xcframework.sh
   ```

   This creates `PQCKitFFI.xcframework` (static libraries for iOS devices, the iOS simulator, and macOS). `Package.swift` uses it automatically when it exists.

2. In Xcode: **File > Add Package Dependencies > Add Local...** and select `packages/swift`. Add the `PQCKit` library to your app target.

The package links `Security.framework`, which the system random number generator needs. Nothing else is required. pqckit makes no network calls.

## Linux

```sh
./run-tests.sh            # builds libpqckit with cargo, then runs swift test
```

To use the package in your own Linux project, build `cargo build -p pqckit-ffi --release` and pass `-Xlinker -L<repo>/target/release` to `swift build`.
