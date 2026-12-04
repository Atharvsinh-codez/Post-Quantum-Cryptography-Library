//! Tests for the string-keyed API used by the language bindings.

use pqckit_core::bindings::*;
use pqckit_core::encoding::ciphertext_to_text;
use pqckit_core::Error;

#[test]
fn text_api_roundtrip() {
    let (public, private) = generate_key_pair("").unwrap();
    assert_eq!(key_info(&public).unwrap().algorithm, "ML-KEM-768");
    let ciphertext = encrypt(b"hi", &public, b"ctx").unwrap();
    assert_eq!(decrypt(&ciphertext, &private, b"ctx").unwrap(), b"hi");
    let text = format!("  {}\n", ciphertext_to_text(&ciphertext));
    assert_eq!(decrypt(text.as_bytes(), &private, b"ctx").unwrap(), b"hi");

    let (verify_key, signing_key) = generate_signing_key_pair("ml-dsa-44").unwrap();
    let signature = sign(b"m", &signing_key, b"").unwrap();
    assert!(verify(b"m", &signature, &verify_key, b"").unwrap());

    let (secret, kem_ciphertext) = encapsulate(&public).unwrap();
    assert_eq!(*decapsulate(&kem_ciphertext, &private).unwrap(), *secret);
    assert_eq!(public_key_from_private(&private).unwrap(), public);
}

#[test]
fn key_generation_rejects_the_wrong_family() {
    assert!(matches!(
        generate_key_pair("ML-DSA-65"),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        generate_signing_key_pair("ML-KEM-768"),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        generate_key_pair("rsa"),
        Err(Error::UnsupportedAlgorithm(_))
    ));
    assert!(matches!(
        generate_signing_key_pair("ed25519"),
        Err(Error::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn key_info_and_formats() {
    let (public, private) = generate_key_pair("x-wing").unwrap();
    let public_info = key_info(&public).unwrap();
    let private_info = key_info(&private).unwrap();
    assert_eq!((public_info.kind, private_info.kind), ("public", "private"));
    assert_eq!(public_info.algorithm, "X-Wing");
    assert_eq!(public_info.usage, "encryption");
    assert_eq!(public_info.fingerprint, private_info.fingerprint);

    for key in [public.as_str(), private.as_str()] {
        let kind = key_info(key).unwrap().kind;
        let bytes = export_key(key, "bytes").unwrap();
        assert_eq!(*import_key(&bytes, "bytes", "", "").unwrap(), key);
        let raw = export_key(key, "raw").unwrap();
        assert_eq!(*import_key(&raw, "raw", kind, "X-Wing").unwrap(), key);
        assert_eq!(
            *import_key(format!(" {key}\n").as_bytes(), "text", "", "").unwrap(),
            key
        );
    }
    let raw = export_key(&public, "raw").unwrap();
    assert!(matches!(
        import_key(&raw, "raw", "", "X-Wing"),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        import_key(&raw, "raw", "public", "ML-KEM-768"),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        export_key(&public, "pem"),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        import_key(b"junk", "bytes", "", ""),
        Err(Error::InvalidKey(_))
    ));
}

#[test]
fn algorithm_listing_is_complete() {
    let all = algorithms();
    assert_eq!(all.len(), 18);
    assert_eq!(all.iter().filter(|a| a.is_default).count(), 2);
    assert_eq!(
        all.iter()
            .filter(|a| a.is_hybrid)
            .map(|a| a.name)
            .collect::<Vec<_>>(),
        ["X-Wing"]
    );
    let slh = all.iter().find(|a| a.name == "SLH-DSA-SHAKE-192f").unwrap();
    assert_eq!(
        (slh.standard, slh.security_category, slh.output_len),
        ("FIPS 205", 3, 35664)
    );
}
