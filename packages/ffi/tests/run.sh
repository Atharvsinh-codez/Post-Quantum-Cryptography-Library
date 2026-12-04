#!/usr/bin/env sh
# Builds the static library and runs the C ABI test (and a C++ header compile check).
set -eu
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$ROOT"
cargo build -p pqckit-ffi --release
OUT="${TMPDIR:-/tmp}/pqckit-c-test"
case "$(uname -s)" in
  Darwin) LIBS="-framework Security -framework CoreFoundation" ;;
  *) LIBS="-lpthread -ldl -lm" ;;
esac
${CC:-cc} -std=c99 -Wall -Wextra -Werror -I packages/ffi/include packages/ffi/tests/test.c \
  target/release/libpqckit.a $LIBS -o "$OUT"
"$OUT"
printf '#include "pqckit.h"\nint main(void){return pqc_status_name(0)==nullptr;}\n' \
  | ${CXX:-c++} -std=c++17 -x c++ -I packages/ffi/include - -fsyntax-only
echo "C ABI tests passed"
