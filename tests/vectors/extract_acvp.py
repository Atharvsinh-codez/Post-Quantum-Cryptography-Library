#!/usr/bin/env python3
"""Extract a small subset of the official NIST ACVP test vectors.

Source: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
(files `internalProjection.json` of the FIPS 203, FIPS 204 and FIPS 205 projects).

Usage: python3 extract_acvp.py <directory containing the downloaded files>

The downloaded files are named `<project>.json`, for example `ML-DSA-sigVer-FIPS204.json`.
"""
import json
import pathlib
import sys

SOURCE = pathlib.Path(sys.argv[1])
OUT = pathlib.Path(__file__).parent


def load(name):
    return json.loads((SOURCE / f"{name}.json").read_text())["testGroups"]


def pick_pass_and_fail(tests, limit, max_message_hex):
    """Keep a mix of passing and failing cases, preferring small messages."""
    by_size = sorted(tests, key=lambda t: len(t["message"]))
    passing = [t for t in by_size if t["testPassed"]][: limit // 2]
    failing = [t for t in by_size if not t["testPassed"] and len(t["message"]) <= max_message_hex]
    return passing + failing[: limit - len(passing)]


mlkem = []
for group in load("ML-KEM-keyGen-FIPS203"):
    if group["parameterSet"] in ("ML-KEM-768", "ML-KEM-1024"):
        for t in group["tests"][:5]:
            mlkem.append({"algorithm": group["parameterSet"], "tcId": t["tcId"],
                          "d": t["d"], "z": t["z"], "ek": t["ek"]})

mldsa_keygen = []
for group in load("ML-DSA-keyGen-FIPS204"):
    for t in group["tests"][:5]:
        mldsa_keygen.append({"algorithm": group["parameterSet"], "tcId": t["tcId"],
                             "seed": t["seed"], "pk": t["pk"]})

mldsa_sigver = []
for group in load("ML-DSA-sigVer-FIPS204"):
    if group["signatureInterface"] == "external" and group["preHash"] == "pure":
        for t in pick_pass_and_fail(group["tests"], 8, 8192):
            mldsa_sigver.append({"algorithm": group["parameterSet"], "tcId": t["tcId"],
                                 "pk": t["pk"], "message": t["message"], "context": t["context"],
                                 "signature": t["signature"], "testPassed": t["testPassed"]})

slhdsa_keygen = []
for group in load("SLH-DSA-keyGen-FIPS205"):
    for t in group["tests"][:2]:
        slhdsa_keygen.append({"algorithm": group["parameterSet"], "tcId": t["tcId"],
                              "sk": t["sk"], "pk": t["pk"]})

# The "f" parameter sets have signatures of up to 50 KB each, so only the small-signature sets
# and SLH-DSA-SHA2-128f are kept to bound the size of this repository.
SLH_SETS = {"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s", "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHA2-128f"}
slhdsa_sigver = []
for group in load("SLH-DSA-sigVer-FIPS205"):
    if (group["signatureInterface"] == "external" and group["preHash"] == "pure"
            and group["parameterSet"] in SLH_SETS):
        for t in pick_pass_and_fail(group["tests"], 2, 4096):
            slhdsa_sigver.append({"algorithm": group["parameterSet"], "tcId": t["tcId"],
                                  "pk": t["pk"], "message": t["message"], "context": t["context"],
                                  "signature": t["signature"], "testPassed": t["testPassed"]})

for name, data in [("mlkem_keygen", mlkem), ("mldsa_keygen", mldsa_keygen),
                   ("mldsa_sigver", mldsa_sigver), ("slhdsa_keygen", slhdsa_keygen),
                   ("slhdsa_sigver", slhdsa_sigver)]:
    (OUT / f"{name}.json").write_text(json.dumps(data, separators=(",", ":")) + "\n")
    passed = sum(1 for t in data if t.get("testPassed"))
    print(f"{name}: {len(data)} cases ({passed} expected to pass verification)")
