# Contributing to pqckit

Thank you for helping. pqckit is security software, so the bar for changes is high, but the process is simple.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Read [AGENTS.md](AGENTS.md). Its rules apply to every contributor, human or AI: no hand-written cryptographic primitives, no mock crypto, stable formats, the same API in every binding, no secrets in errors or logs, and honest documentation.
- Security vulnerabilities go to [SECURITY.md](SECURITY.md), not public issues.

## Setup

You need Rust (stable, MSRV 1.89), Node.js 18+, and Python 3.9+. For the JavaScript package also:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
```

Optional: a JDK 17+ and `kotlinc` for the Kotlin binding, Swift 5.9+ for the Swift package, Xcode for iOS, and the Android NDK with `cargo-ndk` for Android.

## Checks

Run what your change touches before opening a pull request (the full list is in [AGENTS.md](AGENTS.md#commands)):

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --exclude pqckit-python
(cd packages/javascript && npm ci && npm run build && npm run typecheck && npm test)
(cd packages/python && maturin develop && pytest tests)
tests/interop/run.sh
node scripts/llms-full.mjs     # if you changed docs
```

CI runs everything on Linux, macOS, and Windows, plus Android, iOS, and the examples.

## Pull requests

- One logical change per pull request, with tests. Bug fixes include a test that fails without the fix.
- New operations: add them to `core/src/bindings.rs`, every binding, `docs/api.md`, the package READMEs, `llms.txt`/`rlm.txt`/`context.txt`, and the skill references.
- Changes to cryptographic behavior or formats need a clear rationale, references to the relevant standard, and test vectors where they exist.
- Dependency updates of cryptographic crates need a note on what changed upstream.
- Update [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
- Use conventional commit messages (`feat(python): ...`, `fix(core): ...`, `docs: ...`).

## Releases

Maintainers: see [docs/releasing.md](docs/releasing.md).

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0.
