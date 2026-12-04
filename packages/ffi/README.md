# pqckit C ABI (`pqckit-ffi`)

A C interface to the pqckit core. Use it from C, C++, Swift, Go (cgo), C# (P/Invoke), PHP (FFI), Ruby, Zig, Dart, or anything else that can call C. The same crate also provides the JNI exports used by the Kotlin/Android binding (feature `jni`).

Status: **beta**. The ABI is tested on Linux (`tests/test.c`). It may change before 1.0; check `pqc_version()`.

## Build

```sh
cargo build -p pqckit-ffi --release
# target/release/libpqckit.a      static library
# target/release/libpqckit.so     shared library (.dylib on macOS, pqckit.dll on Windows)
# packages/ffi/include/pqckit.h   header
```

Link the static library with the platform's system libraries:

| Platform | Extra link flags |
| --- | --- |
| Linux | `-lpthread -ldl -lm` |
| macOS / iOS | `-framework Security -framework CoreFoundation` |
| Windows (MSVC) | `bcrypt.lib ntdll.lib userenv.lib ws2_32.lib advapi32.lib kernel32.lib` |

The exact list for your target is printed by `cargo rustc -p pqckit-ffi --release --crate-type staticlib -- --print native-static-libs`.

## Usage

```c
#include "pqckit.h"

PqcBuffer pub = {0}, priv = {0}, ct = {0}, pt = {0};
if (pqc_generate_key_pair(NULL, &pub, &priv) != PQC_OK) {
    fprintf(stderr, "%s\n", pqc_last_error());
}
const char *msg = "Hello, World!";
pqc_encrypt((const uint8_t *)msg, strlen(msg), (const char *)pub.data, NULL, 0, /*as_text*/ 1, &ct);
pqc_decrypt(ct.data, ct.len, (const char *)priv.data, NULL, 0, &pt);
/* pt.data is "Hello, World!" (pt.len bytes, followed by a NUL) */
pqc_buffer_free(&pub); pqc_buffer_free(&priv); pqc_buffer_free(&ct); pqc_buffer_free(&pt);
```

Rules:

- Every function returns a status code (`PQC_OK` is 0). `pqc_status_name()` gives the stable code name used by every binding (`DECRYPTION_FAILED`, `INVALID_KEY`, ...). `pqc_last_error()` gives a message for the calling thread. Messages never contain key material.
- Output buffers are allocated by pqckit. Free each one with `pqc_buffer_free()`, which zeroes the memory first. Do not call `free()` on them.
- Every output buffer has a NUL byte after `len`, so text outputs (keys, `pqct_` ciphertexts) can be used as C strings.
- Panics never cross the boundary; they become `PQC_ERR_INTERNAL`.
- All functions are thread-safe. They are CPU-bound and synchronous.

## Test

```sh
packages/ffi/tests/run.sh
```
