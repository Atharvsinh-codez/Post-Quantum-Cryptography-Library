# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking API changes; the version 1 wire formats will keep being readable.

## [Unreleased]

## [0.1.0] - 2026-12-04

Published to npm as `@pqckit/core` (npm refused the unscoped name `pqckit` as too similar to `pdfkit`). Published to PyPI as `pqckit` (abi3 wheels for Python 3.9+ on Linux x86_64/aarch64, musl x86_64, macOS x86_64/arm64, Windows x64, plus an sdist). The crates.io release is pending.

First version.

### Added

- Rust core (`pqckit-core`) with ML-KEM-768/1024 and X-Wing encryption (HPKE, RFC 9180, HKDF-SHA256, AES-256-GCM, 64 KiB authenticated chunks), ML-DSA-44/65/87 and all 12 SLH-DSA signature parameter sets, key establishment, HKDF, AES-256-GCM, and versioned key and ciphertext formats.
- NIST ACVP test vectors for ML-KEM key generation, ML-DSA key generation and verification, and SLH-DSA key generation and verification.
- Rust crate `pqckit` with the `PQC` facade and the `pqckit` CLI.
- JavaScript/TypeScript package `@pqckit/core` (WebAssembly, Node.js 18+ and browsers), including file and stream encryption, tested against `@noble/post-quantum`.
- Python package `pqckit` (PyO3, Python 3.9+).
- C ABI (`packages/ffi`), Swift package `PQCKit` for iOS and macOS, and Kotlin/JNI binding for Android and the JVM.
- Cross-language interoperability tests.
- Examples for Next.js, React, Express, FastAPI, Flask, Django, and Tauri.
- Documentation: API, algorithms, formats, platforms, security model, key management, and migration guides (RSA, ECDH, ECDSA/EdDSA, TLS).
- Agent resources: `AGENTS.md`, `llms.txt`, `llms-full.txt`, `rlm.txt`, `context.txt`, and the Add-Post-Quantum-Cryptography skill.
