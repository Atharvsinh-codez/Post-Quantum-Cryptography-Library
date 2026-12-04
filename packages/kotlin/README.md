# pqckit for Kotlin, Android, and the JVM

`io.github.pqckit.PQC` is a Kotlin wrapper over the pqckit native library (JNI exports in `packages/ffi`, feature `jni`). The API matches the other bindings: `generateKeyPair`, `encrypt`, `decrypt`, `sign`, `verify`, `encapsulate`, `decapsulate`, file encryption, and key import/export. Errors are `PQCException` with a stable `code`.

Status: **beta, built from source**. The Kotlin code and JNI layer are tested on the desktop JVM (Linux). Android builds use the same code compiled for Android targets; no Maven/AAR artifact is published yet.

```kotlin
import io.github.pqckit.PQC

val keys = PQC.generateKeyPair()                       // ML-KEM-768
val encrypted = PQC.encrypt("Hello, World!", keys.publicKey)
val decrypted = PQC.decrypt(encrypted, keys.privateKey)

val signing = PQC.generateSigningKeyPair()             // ML-DSA-65
val signature = PQC.sign("message", signing.privateKey)
val ok = PQC.verify("message", signature, signing.publicKey)
```

The calls are synchronous and CPU-bound. On Android, run them off the main thread, for example `withContext(Dispatchers.Default) { PQC.encrypt(...) }`.

## Android

1. Install the Android NDK and [cargo-ndk](https://github.com/bbqsrc/cargo-ndk), and add the Rust targets:

   ```sh
   rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
   cargo install cargo-ndk
   ```

2. Build the native libraries into your app module's `jniLibs` directory:

   ```sh
   cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 \
     -o /path/to/app/src/main/jniLibs \
     build -p pqckit-ffi --release --features jni
   ```

   This produces `jniLibs/<abi>/libpqckit.so`.

3. Copy `src/main/kotlin/io/github/pqckit/PQC.kt` into your app (or into an Android library module). Keep the package name `io.github.pqckit`; the JNI symbol names depend on it.

4. If you use R8/ProGuard, keep the native class:

   ```
   -keep class io.github.pqckit.PQCNative { *; }
   -keep class io.github.pqckit.PQCException { <init>(java.lang.String, java.lang.String); }
   ```

## Desktop JVM

```sh
cargo build -p pqckit-ffi --release --features jni
java -Djava.library.path=target/release -cp your-app.jar ...
```

## Test

```sh
KOTLINC=/path/to/kotlinc packages/kotlin/run-tests.sh
```
