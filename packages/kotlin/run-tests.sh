#!/usr/bin/env sh
# Compiles the Kotlin wrapper and runs its tests on the JVM against the JNI build of the native library.
# Requires: JDK 17+, kotlinc on PATH (or KOTLINC=/path/to/kotlinc).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
cargo build -p pqckit-ffi --release --features jni
OUT="${TMPDIR:-/tmp}/pqckit-kotlin-test.jar"
${KOTLINC:-kotlinc} packages/kotlin/src/main/kotlin packages/kotlin/src/test/kotlin -include-runtime -d "$OUT" 2>/dev/null
java -Djava.library.path="$ROOT/target/release" -cp "$OUT" PQCTestKt
