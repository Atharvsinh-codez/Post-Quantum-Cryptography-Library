#!/usr/bin/env bash
# Builds PQCKitFFI.xcframework (iOS device, iOS simulator, macOS; static libraries) next to
# Package.swift. Run on macOS with Xcode and rustup installed. Optional: PQCKIT_PLATFORMS="ios macos".
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PLATFORMS="${PQCKIT_PLATFORMS:-ios macos}"
OUT="$HERE/PQCKitFFI.xcframework"
WORK="$ROOT/target/xcframework"

build() {
  rustup target add "$1" >/dev/null
  cargo build --manifest-path "$ROOT/Cargo.toml" -p pqckit-ffi --release --target "$1"
}

rm -rf "$OUT" "$WORK"
mkdir -p "$WORK/headers"
cp "$ROOT/packages/ffi/include/pqckit.h" "$WORK/headers/"
cat > "$WORK/headers/module.modulemap" <<'MAP'
module CPQCKit {
    header "pqckit.h"
    export *
}
MAP

ARGS=()
for platform in $PLATFORMS; do
  case "$platform" in
    ios)
      build aarch64-apple-ios
      build aarch64-apple-ios-sim
      build x86_64-apple-ios
      mkdir -p "$WORK/ios-sim"
      lipo -create "$ROOT/target/aarch64-apple-ios-sim/release/libpqckit.a" \
        "$ROOT/target/x86_64-apple-ios/release/libpqckit.a" -output "$WORK/ios-sim/libpqckit.a"
      ARGS+=(-library "$ROOT/target/aarch64-apple-ios/release/libpqckit.a" -headers "$WORK/headers")
      ARGS+=(-library "$WORK/ios-sim/libpqckit.a" -headers "$WORK/headers")
      ;;
    macos)
      build aarch64-apple-darwin
      build x86_64-apple-darwin
      mkdir -p "$WORK/macos"
      lipo -create "$ROOT/target/aarch64-apple-darwin/release/libpqckit.a" \
        "$ROOT/target/x86_64-apple-darwin/release/libpqckit.a" -output "$WORK/macos/libpqckit.a"
      ARGS+=(-library "$WORK/macos/libpqckit.a" -headers "$WORK/headers")
      ;;
    *) echo "unknown platform: $platform" >&2; exit 1 ;;
  esac
done

xcodebuild -create-xcframework "${ARGS[@]}" -output "$OUT"
echo "Created $OUT"
