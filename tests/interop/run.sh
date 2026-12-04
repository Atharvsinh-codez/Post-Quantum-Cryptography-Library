#!/usr/bin/env bash
# Cross-language interoperability: Python, JavaScript and the Rust CLI each produce keys,
# ciphertexts and signatures, and every other implementation must accept them.
#
# Prerequisites: the Python package is installed (maturin develop), the JavaScript package is
# built (npm run build), and the Rust CLI is built (cargo build --release -p pqckit).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
cli="${PQCKIT_CLI:-$repo/target/release/pqckit}"
python="${PYTHON:-python3}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

printf 'interop: Grüße 🔐' > "$work/message.txt"

"$python" "$here/interop.py" produce "$work"
node "$here/interop.mjs" produce "$work"

"$python" "$here/interop.py" consume "$work" javascript
node "$here/interop.mjs" consume "$work" python

# The Rust CLI decrypts and verifies what the other languages produced, and produces its own.
for producer in python javascript; do
  "$python" - "$work" "$producer" <<'PY'
import json, pathlib, sys
d, p = pathlib.Path(sys.argv[1]), sys.argv[2]
a = json.loads((d / f"{p}.json").read_text())
(d / f"{p}.enc.key").write_text(a["encryption"]["privateKey"])
(d / f"{p}.sig.pub").write_text(a["signing"]["publicKey"])
(d / f"{p}.sig").write_text(a["signing"]["signature"])
(d / f"{p}.txt.pqc").write_text(a["encryption"]["ciphertext"])
PY
  [ "$("$cli" decrypt --key "$work/$producer.enc.key" --in "$work/$producer.pqc")" = "interop: Grüße 🔐" ]
  [ "$("$cli" decrypt --key "$work/$producer.enc.key" --in "$work/$producer.txt.pqc" --context ctx)" = "interop: Grüße 🔐" ]
  "$cli" verify --key "$work/$producer.sig.pub" --signature "$work/$producer.sig" --in "$work/message.txt" --context ctx > /dev/null
  echo "rust cli: verified artifacts from $producer"
done

"$cli" keygen --public "$work/rust.pub" --private "$work/rust.key" 2> /dev/null
"$cli" encrypt --key "$work/rust.pub" --in "$work/message.txt" --out "$work/rust.pqc"
"$cli" keygen --algorithm signing --public "$work/rust.sig.pub" --private "$work/rust.sig.key" 2> /dev/null
"$cli" sign --key "$work/rust.sig.key" --in "$work/message.txt" --out "$work/rust.sig"
"$python" - "$work" <<'PY'
import pathlib, sys
from pqckit import PQC
d = pathlib.Path(sys.argv[1])
key = (d / "rust.key").read_text()
assert PQC.decrypt_bytes((d / "rust.pqc").read_bytes(), key).decode() == "interop: Grüße 🔐"
assert PQC.verify((d / "message.txt").read_bytes(), (d / "rust.sig").read_text().strip(), (d / "rust.sig.pub").read_text())
print("python: verified artifacts from rust cli")
PY
node --input-type=module -e "
import { readFile } from 'node:fs/promises';
import { PQC } from '$repo/packages/javascript/dist/node.js';
const d = '$work';
const key = (await readFile(d + '/rust.key', 'utf8')).trim();
if (await PQC.decrypt(await readFile(d + '/rust.pqc'), key) !== 'interop: Grüße 🔐') process.exit(1);
const ok = await PQC.verify(await readFile(d + '/message.txt'), (await readFile(d + '/rust.sig', 'utf8')).trim(), (await readFile(d + '/rust.sig.pub', 'utf8')).trim());
if (!ok) process.exit(1);
console.log('javascript: verified artifacts from rust cli');
"
echo "interoperability: all checks passed"
