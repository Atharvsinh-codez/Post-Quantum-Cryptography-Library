//! Official NIST ACVP known-answer tests (FIPS 203, 204, 205) run through the public API.
//!
//! The vector files in `tests/vectors/` are a subset of
//! <https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>, produced by
//! `tests/vectors/extract_acvp.py`.

use pqckit_core::*;
use serde_json::Value;

fn load(name: &str) -> Vec<Value> {
    let path = format!(
        "{}/../tests/vectors/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hex::decode(case[field].as_str().unwrap()).unwrap()
}

fn algorithm(case: &Value) -> Algorithm {
    case["algorithm"].as_str().unwrap().parse().unwrap()
}

#[test]
fn ml_kem_key_generation_fips_203() {
    let cases = load("mlkem_keygen");
    assert!(!cases.is_empty());
    for case in cases {
        // pqckit stores the FIPS 203 seed `d || z` as the private key.
        let seed = [bytes(&case, "d"), bytes(&case, "z")].concat();
        let private = PrivateKey::from_raw(algorithm(&case), &seed).unwrap();
        assert_eq!(
            private.public_key().unwrap().raw_bytes(),
            bytes(&case, "ek"),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn ml_dsa_key_generation_fips_204() {
    let cases = load("mldsa_keygen");
    assert!(!cases.is_empty());
    for case in cases {
        let private = PrivateKey::from_raw(algorithm(&case), &bytes(&case, "seed")).unwrap();
        assert_eq!(
            private.public_key().unwrap().raw_bytes(),
            bytes(&case, "pk"),
            "tcId {}",
            case["tcId"]
        );
    }
}

#[test]
fn slh_dsa_key_encoding_fips_205() {
    let cases = load("slhdsa_keygen");
    assert!(!cases.is_empty());
    for case in cases {
        let private = PrivateKey::from_raw(algorithm(&case), &bytes(&case, "sk")).unwrap();
        assert_eq!(
            private.public_key().unwrap().raw_bytes(),
            bytes(&case, "pk"),
            "tcId {}",
            case["tcId"]
        );
    }
}

fn check_signature_verification(file: &str) {
    let cases = load(file);
    let mut passed = 0;
    let mut failed = 0;
    for case in cases {
        let public = PublicKey::from_raw(algorithm(&case), &bytes(&case, "pk")).unwrap();
        let expected = case["testPassed"].as_bool().unwrap();
        let actual = verify(
            &bytes(&case, "message"),
            &bytes(&case, "signature"),
            &public,
            &bytes(&case, "context"),
        )
        .unwrap();
        assert_eq!(
            actual, expected,
            "{} tcId {}",
            case["algorithm"], case["tcId"]
        );
        if expected {
            passed += 1
        } else {
            failed += 1
        }
    }
    assert!(
        passed > 0 && failed > 0,
        "{file}: need both valid and invalid cases"
    );
}

#[test]
fn ml_dsa_signature_verification_fips_204() {
    check_signature_verification("mldsa_sigver");
}

#[test]
fn slh_dsa_signature_verification_fips_205() {
    check_signature_verification("slhdsa_sigver");
}
