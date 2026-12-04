# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository. If you are adding pqckit to *another* project, read [context.txt](context.txt) or use the [Add-Post-Quantum-Cryptography skill](skills/add-post-quantum-cryptography/SKILL.md) instead.

## What this is

pqckit is a post-quantum cryptography library: one Rust core (`core/`) and bindings for JavaScript/TypeScript (WebAssembly), Python (PyO3), Rust, C, Swift, and Kotlin. Every binding exposes the same API and produces byte-identical formats.

## Layout

| Path | Contents |
| --- | --- |
| `core/` | `pqckit-core`: algorithms, key containers, HPKE envelope, signatures, symmetric helpers, and `bindings.rs` (the string-keyed API every binding wraps) |
| `core/tests/` | API tests, NIST ACVP vectors (`tests/vectors/*.json`), bindings tests |
| `packages/rust/` | `pqckit` crate: `PQC` facade and the `pqckit` CLI (`src/main.rs`) |
| `packages/wasm/` | wasm-bindgen exports used by the JavaScript package |
| `packages/javascript/` | npm package `@pqckit/core` (TypeScript, tsup, embedded WebAssembly) |
| `packages/python/` | PyPI package `pqckit` (PyO3 + maturin); Python wrapper in `python/pqckit/__init__.py` |
| `packages/ffi/` | C ABI (`include/pqckit.h`) and JNI exports (feature `jni`) |
| `packages/swift/` | Swift package `PQCKit` over the C ABI |
| `packages/kotlin/` | Kotlin wrapper over the JNI exports |
| `tests/interop/` | Cross-language tests (Python, JavaScript, Rust CLI) |
| `examples/` | Next.js, React, Express, FastAPI, Flask, Django, Tauri |
| `docs/` | User documentation |
| `skills/add-post-quantum-cryptography/` | Agent skill for adding pqckit to projects |

## Rules

1. **Never implement cryptographic primitives.** Algorithms come from RustCrypto and `hpke`. pqckit code composes them. Do not add hand-written ML-KEM, ML-DSA, AES, hashing, or random number code, and do not add mock or "simplified" crypto anywhere, including tests and examples.
2. **Keep formats stable.** Key (`PQK`), ciphertext (`PQC`), and symmetric (`PQS`) layouts are documented in `docs/formats.md`. Changing them requires a version bump, continued support for reading version 1, and an update to that document.
3. **Keep the API identical across bindings.** A new operation goes into `core/src/bindings.rs` first, then every binding (wasm + `packages/javascript/src/api.ts`, `packages/python`, `packages/ffi` + `pqckit.h`, JNI + Kotlin, Swift), then `docs/api.md`, the package READMEs, `llms.txt`, and the skill references.
4. **Errors carry stable codes** (`core/src/error.rs`). Do not add new codes casually, and never put keys, secrets, or plaintext in error messages, `Debug`, `toString`, or logs.
5. **Wipe secrets in Rust** with `zeroize`/`Zeroizing`. Do not copy secret buffers without wiping the copy.
6. **No unsafe code** outside `packages/ffi` (the C ABI). Every `unsafe` block there needs a reason.
7. **Document honestly.** Do not claim audits, certifications, compliance, or platform support that has not been tested. Update the maturity tables in `README.md` and `docs/platforms.md` when testing changes.

## Commands

```sh
# Rust: format, lint, test
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p pqckit-ffi --features jni --all-targets -- -D warnings
cargo test --workspace --exclude pqckit-python

# JavaScript (needs wasm32-unknown-unknown and wasm-bindgen-cli 0.2.130)
cd packages/javascript && npm ci && npm run build && npm run typecheck && npm test

# Python
cd packages/python && maturin develop && pytest tests

# C ABI, Kotlin/JNI, Swift
packages/ffi/tests/run.sh
KOTLINC=/path/to/kotlinc packages/kotlin/run-tests.sh
packages/swift/run-tests.sh

# Cross-language (after building the Python, JavaScript, and CLI packages)
tests/interop/run.sh

# Regenerate llms-full.txt after editing docs
node scripts/llms-full.mjs
```

CI (`.github/workflows/ci.yml`) runs all of these on Linux, macOS, and Windows, plus Android and iOS Simulator builds and every example.

## Pitfalls

- The release profile keeps unwinding (`panic = "unwind"`) so the C, JNI, and Python boundaries can turn panics into errors. The `wasm` profile aborts. Do not set `panic = "abort"` for native builds.
- The wasm-bindgen CLI version must equal the `wasm-bindgen` crate version pinned in `packages/wasm/Cargo.toml`.
- `cargo test --workspace` must exclude `pqckit-python` (an extension module that only links inside Python).
- WebAssembly randomness needs `getrandom_backend="wasm_js"` (`.cargo/config.toml`).
- When piping long commands, check the exit status; do not hide failures behind `| tail`.

## Commit style

Conventional commits: `feat(js): ...`, `fix(core): ...`, `docs: ...`, `ci: ...`, `test: ...`. Explain why in the body when it is not obvious.
