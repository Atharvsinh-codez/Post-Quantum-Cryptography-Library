#!/usr/bin/env sh
# Runs the Swift tests against the native library built by cargo (Linux or macOS).
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cargo build --manifest-path "$ROOT/Cargo.toml" -p pqckit-ffi --release
LIB="$ROOT/target/release"
cd "$HERE"
if [ -d PQCKitFFI.xcframework ]; then
  ${SWIFT:-swift} test
else
  # Link the static library so the tests do not depend on a shared library search path.
  TMP="$(mktemp -d)"
  cp "$LIB/libpqckit.a" "$TMP/"
  ${SWIFT:-swift} test -Xlinker -L"$TMP"
  rm -rf "$TMP"
fi
