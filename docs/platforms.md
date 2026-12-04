# Platforms

pqckit has one Rust core and a binding for each kind of runtime. This page explains how to use it on each platform and what is tested.

| Platform | Use | Tested |
| --- | --- | --- |
| Node.js 18+ | `npm install @pqckit/core` | CI: Node 18, 20, 22, 24 |
| Browsers | `npm install @pqckit/core` with any bundler | Chromium, through the React and Next.js examples |
| Next.js (App Router and Pages) | `@pqckit/core` in client and server code | `examples/nextjs` build in CI |
| Vite, webpack, Rollup, esbuild, Parcel, Turbopack | No configuration | Vite and Next.js (webpack) builds in CI |
| Web workers, service workers | `@pqckit/core` | Same build as browsers; not separately tested |
| Electron | `@pqckit/core` in the main process (Node build) or renderer (browser build) | Not separately tested |
| Tauri 2 (desktop, iOS, Android) | `@pqckit/core` in the webview and/or the `pqckit` crate in Rust | `examples/tauri` command tests in CI (desktop Linux) |
| Python 3.9+ | `pip install pqckit` | CI: Linux, macOS, Windows |
| Rust | `cargo add pqckit` | CI: Linux, macOS, Windows |
| iOS, macOS, tvOS, watchOS, visionOS | Swift package in `packages/swift` | CI: macOS tests and iOS Simulator build |
| Android | Kotlin + JNI libraries in `packages/kotlin` | CI: builds for 4 ABIs; JNI tested on the desktop JVM |
| JVM (Kotlin, Java) | `packages/kotlin` | CI: Linux |
| C, C++, Go, C#, PHP, Ruby, Dart, Zig | C ABI in `packages/ffi` | CI: C test on Linux |
| Deno, Bun | `npm:@pqckit/core` | Expected to work (standard WebAssembly and Web Crypto), not tested |
| React Native | Native module over the Swift and Kotlin bindings | Not tested; see below |
| Vercel Edge, Cloudflare Workers | Not supported yet | |

## Node.js

```js
import { PQC } from "@pqckit/core";          // ESM
const { PQC } = require("@pqckit/core");      // CommonJS
```

The Node.js build adds `encryptFile` and `decryptFile`. Operations run on the calling thread. They are fast (about 0.3 ms to encrypt a short message with ML-KEM-768, 7 ms to sign with ML-DSA-65 in WebAssembly), but for bulk work in a busy server, move them to a `worker_threads` worker.

## Browsers and bundlers

The WebAssembly module (about 120 KB gzipped on its own) is embedded in the JavaScript as base64, so there is no `.wasm` file to serve and no bundler plugin to configure. The package needs `WebAssembly` and `crypto.getRandomValues`, which every current browser has. Browsers only expose `crypto.getRandomValues` on secure origins in some contexts; serve your app over HTTPS (localhost counts).

The bundle is large compared with most JavaScript libraries (about 200 KB gzipped once embedded). Load it where it is used, for example `const { PQC } = await import("@pqckit/core")` in an event handler.

If your site has a Content Security Policy, add `'wasm-unsafe-eval'` to `script-src`. Without it the browser refuses to compile WebAssembly and pqckit fails with `UNSUPPORTED_ENVIRONMENT`.

## Next.js

- Client components, server components, route handlers, Server Actions, and `getServerSideProps` can all `import { PQC } from "@pqckit/core"`. No `next.config` changes are needed.
- Keep private keys in server-only modules (`import "server-only"`) and read them from environment variables. Never put them in `NEXT_PUBLIC_*` variables.
- Route handlers and middleware must use the Node.js runtime. The Edge runtime forbids compiling WebAssembly from bytes at runtime.

See [examples/nextjs](../examples/nextjs).

## Tauri

Two options, which can be combined:

1. **Rust side (recommended for private keys).** Add `pqckit = "0.1"` to `src-tauri/Cargo.toml` and expose commands. Keys stay out of the webview.
2. **Webview.** `npm install @pqckit/core` and use it like any browser app. Add `'wasm-unsafe-eval'` to the CSP in `tauri.conf.json`.

Both produce the same formats. This works on Tauri's desktop and mobile targets because the Rust crate and the WebAssembly build are both platform-independent. See [examples/tauri](../examples/tauri).

## iOS and other Apple platforms

Build the XCFramework once and add the local Swift package (`packages/swift`) to your Xcode project. See [packages/swift/README.md](../packages/swift/README.md). The API is synchronous; call it from a background task:

```swift
let encrypted = try await Task.detached { try PQC.encrypt(text, publicKey: serverKey) }.value
```

Store private keys in the Keychain (`kSecClassGenericPassword`, with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` or stricter). The Secure Enclave does not support post-quantum algorithms, so pqckit keys are software keys protected by the Keychain.

## Android

Build the JNI libraries with `cargo ndk` into your module's `jniLibs` and add `PQC.kt`. See [packages/kotlin/README.md](../packages/kotlin/README.md). Run operations off the main thread (`Dispatchers.Default`). Android Keystore does not support post-quantum keys; encrypt the pqckit private key with a Keystore-backed AES key (for example with Jetpack Security) before storing it.

## React Native

React Native's Hermes engine has no WebAssembly, so the npm package cannot run there; it fails with a clear `UNSUPPORTED_ENVIRONMENT` error. Use the native bindings through a native module:

1. Add the Swift package to the iOS project and the Kotlin file plus JNI libraries to the Android project, as above.
2. Write a small native module (Expo Modules API or a Turbo Module) that forwards calls. For example with Expo Modules:

   ```swift
   // ios/PqcModule.swift
   import ExpoModulesCore
   import PQCKit

   public class PqcModule: Module {
     public func definition() -> ModuleDefinition {
       Name("Pqc")
       AsyncFunction("generateKeyPair") { () -> [String: String] in
         let keys = try PQC.generateKeyPair()
         return ["publicKey": keys.publicKey, "privateKey": keys.privateKey]
       }
       AsyncFunction("encrypt") { (text: String, publicKey: String) in try PQC.encrypt(text, publicKey: publicKey) }
       AsyncFunction("decrypt") { (ciphertext: String, privateKey: String) in try PQC.decrypt(ciphertext, privateKey: privateKey) }
     }
   }
   ```

   ```kotlin
   // android/src/main/java/.../PqcModule.kt
   class PqcModule : Module() {
     override fun definition() = ModuleDefinition {
       Name("Pqc")
       AsyncFunction("generateKeyPair") { PQC.generateKeyPair().let { mapOf("publicKey" to it.publicKey, "privateKey" to it.privateKey) } }
       AsyncFunction("encrypt") { text: String, publicKey: String -> PQC.encrypt(text, publicKey) }
       AsyncFunction("decrypt") { ciphertext: String, privateKey: String -> PQC.decrypt(ciphertext, privateKey) }
     }
   }
   ```

Because the formats are identical, a React Native app can encrypt with the native module and a Node.js or Python server can decrypt. This module is a pattern, not a published package; it has not been tested in this repository.

## Flutter and Dart

Use `dart:ffi` with the C ABI (`packages/ffi/include/pqckit.h`), or generate bindings with `ffigen`. Build `libpqckit` for each target as for iOS (static library) and Android (`cargo ndk`, without the `jni` feature). Not tested in this repository.

## Go, C#, PHP, Ruby, and others

Link the C library from `packages/ffi`. Remember to free every output buffer with `pqc_buffer_free`. Dedicated packages for Go, Java, PHP, and .NET are planned.

## Edge runtimes

Vercel Edge Functions and Cloudflare Workers do not allow `WebAssembly.compile` on bytes created at runtime, which is how the package loads its embedded module. Supporting them needs a build that imports a `.wasm` file the platform compiles at deploy time. This is planned. Until then, run pqckit in a Node.js function.
