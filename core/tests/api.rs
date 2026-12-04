//! Round-trip, misuse and tamper tests for the public API.

use pqckit_core::*;

fn kem_keys(alg: KemAlgorithm) -> KeyPair {
    generate_key_pair(alg).unwrap()
}

#[test]
fn encrypt_decrypt_roundtrip_all_kems() {
    for alg in KemAlgorithm::ALL {
        let keys = kem_keys(alg);
        for message in [&b""[..], b"Hello, World!", &[0xAB; 5000]] {
            let ciphertext = encrypt(message, &keys.public_key, b"").unwrap();
            assert_eq!(
                decrypt(&ciphertext, &keys.private_key, b"").unwrap(),
                message,
                "{alg}"
            );
        }
    }
}

#[test]
fn key_and_ciphertext_sizes_match_the_tables() {
    for alg in KemAlgorithm::ALL {
        let keys = kem_keys(alg);
        assert_eq!(keys.public_key.raw_bytes().len(), alg.public_key_len());
        assert_eq!(keys.private_key.raw_bytes().len(), alg.private_key_len());
        let enc = encapsulate(&keys.public_key).unwrap();
        assert_eq!(enc.ciphertext.len(), alg.ciphertext_len());
        assert_eq!(enc.shared_secret.len(), alg.shared_secret_len());
        // header (5) + encapsulated key + tag (16)
        let ciphertext = encrypt(b"", &keys.public_key, b"").unwrap();
        assert_eq!(ciphertext.len(), 5 + alg.ciphertext_len() + 16);
    }
    for alg in SignatureAlgorithm::ALL {
        if alg.name().ends_with('s') && alg.name().contains("256") {
            continue; // slowest key generation; covered by the vector tests
        }
        let keys = generate_signing_key_pair(alg).unwrap();
        assert_eq!(
            keys.public_key.raw_bytes().len(),
            alg.public_key_len(),
            "{alg}"
        );
        assert_eq!(
            keys.private_key.raw_bytes().len(),
            alg.private_key_len(),
            "{alg}"
        );
    }
}

#[test]
fn encryption_is_randomized() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    let a = encrypt(b"same", &keys.public_key, b"").unwrap();
    let b = encrypt(b"same", &keys.public_key, b"").unwrap();
    assert_ne!(a, b);
}

#[test]
fn chunk_boundaries_roundtrip() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    for len in [
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        2 * CHUNK_SIZE,
        3 * CHUNK_SIZE + 7,
    ] {
        let message: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let ciphertext = encrypt(&message, &keys.public_key, b"ctx").unwrap();
        assert_eq!(
            decrypt(&ciphertext, &keys.private_key, b"ctx").unwrap(),
            message,
            "len {len}"
        );
    }
}

#[test]
fn streaming_matches_one_shot_format() {
    let keys = kem_keys(KemAlgorithm::XWing);
    let message: Vec<u8> = (0..200_000).map(|i| (i % 253) as u8).collect();

    let mut encryptor = Encryptor::new(&keys.public_key, b"").unwrap();
    let mut ciphertext = Vec::new();
    for piece in message.chunks(7919) {
        ciphertext.extend(encryptor.update(piece).unwrap());
    }
    ciphertext.extend(encryptor.finish().unwrap());
    assert_eq!(
        decrypt(&ciphertext, &keys.private_key, b"").unwrap(),
        message
    );

    let one_shot = encrypt(&message, &keys.public_key, b"").unwrap();
    let mut decryptor = Decryptor::new(&keys.private_key, b"").unwrap();
    let mut plaintext = Vec::new();
    for piece in one_shot.chunks(1013) {
        plaintext.extend(decryptor.update(piece).unwrap());
    }
    plaintext.extend(decryptor.finish().unwrap());
    assert_eq!(plaintext, message);
}

#[test]
fn tampering_is_detected_everywhere() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    let message = vec![7u8; CHUNK_SIZE + 100];
    let ciphertext = encrypt(&message, &keys.public_key, b"").unwrap();
    let step = ciphertext.len() / 40;
    for position in (5..ciphertext.len())
        .step_by(step)
        .chain([ciphertext.len() - 1])
    {
        let mut modified = ciphertext.clone();
        modified[position] ^= 0x01;
        assert!(
            matches!(
                decrypt(&modified, &keys.private_key, b""),
                Err(Error::DecryptionFailed)
            ),
            "flip at {position} was not detected"
        );
    }
}

#[test]
fn truncation_and_chunk_reordering_are_detected() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    let message = vec![9u8; 2 * CHUNK_SIZE + 10];
    let ciphertext = encrypt(&message, &keys.public_key, b"").unwrap();
    let header = 5 + KemAlgorithm::DEFAULT.ciphertext_len();
    let sealed = CHUNK_SIZE + 16;

    // Drop the final chunk: the previous chunk is not marked final.
    let truncated = &ciphertext[..header + 2 * sealed];
    assert!(decrypt(truncated, &keys.private_key, b"").is_err());
    // Cut in the middle of the stream.
    assert!(decrypt(&ciphertext[..header + sealed + 50], &keys.private_key, b"").is_err());
    // Cut inside the header.
    assert!(matches!(
        decrypt(&ciphertext[..100], &keys.private_key, b""),
        Err(Error::InvalidCiphertext(_))
    ));
    // Swap the first two chunks.
    let mut swapped = ciphertext.clone();
    let (first, second) = swapped[header..header + 2 * sealed].split_at_mut(sealed);
    first.swap_with_slice(second);
    assert!(matches!(
        decrypt(&swapped, &keys.private_key, b""),
        Err(Error::DecryptionFailed)
    ));
    // Append extra bytes.
    let mut extended = ciphertext.clone();
    extended.extend_from_slice(&[0u8; 32]);
    assert!(decrypt(&extended, &keys.private_key, b"").is_err());
}

#[test]
fn wrong_key_and_wrong_context_fail() {
    let alice = kem_keys(KemAlgorithm::DEFAULT);
    let bob = kem_keys(KemAlgorithm::DEFAULT);
    let ciphertext = encrypt(b"secret", &alice.public_key, b"invoice:42").unwrap();
    assert!(matches!(
        decrypt(&ciphertext, &bob.private_key, b"invoice:42"),
        Err(Error::DecryptionFailed)
    ));
    assert!(matches!(
        decrypt(&ciphertext, &alice.private_key, b"invoice:43"),
        Err(Error::DecryptionFailed)
    ));
    assert!(matches!(
        decrypt(&ciphertext, &alice.private_key, b""),
        Err(Error::DecryptionFailed)
    ));
    assert_eq!(
        decrypt(&ciphertext, &alice.private_key, b"invoice:42").unwrap(),
        b"secret"
    );
}

#[test]
fn algorithm_mismatch_is_rejected_not_downgraded() {
    let strong = kem_keys(KemAlgorithm::MlKem1024);
    let default = kem_keys(KemAlgorithm::MlKem768);
    let ciphertext = encrypt(b"x", &strong.public_key, b"").unwrap();
    assert!(matches!(
        decrypt(&ciphertext, &default.private_key, b""),
        Err(Error::WrongKeyType { .. })
    ));
    // Rewriting the algorithm byte must not make the ciphertext decrypt.
    let mut relabelled = encrypt(b"x", &default.public_key, b"").unwrap();
    relabelled[4] = 0x10;
    assert!(decrypt(&relabelled, &default.private_key, b"").is_err());
}

#[test]
fn malformed_ciphertexts_are_rejected() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    assert!(matches!(
        decrypt(b"", &keys.private_key, b""),
        Err(Error::InvalidCiphertext(_))
    ));
    assert!(matches!(
        decrypt(b"hello world", &keys.private_key, b""),
        Err(Error::InvalidCiphertext(_))
    ));
    let mut future = encrypt(b"x", &keys.public_key, b"").unwrap();
    future[3] = 2;
    assert!(matches!(
        decrypt(&future, &keys.private_key, b""),
        Err(Error::UnsupportedVersion(2))
    ));
    let mut unknown = encrypt(b"x", &keys.public_key, b"").unwrap();
    unknown[4] = 0xEE;
    assert!(matches!(
        decrypt(&unknown, &keys.private_key, b""),
        Err(Error::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn encryption_and_signing_keys_are_not_interchangeable() {
    let enc = kem_keys(KemAlgorithm::DEFAULT);
    let sig = generate_signing_key_pair(SignatureAlgorithm::DEFAULT).unwrap();
    assert!(matches!(
        encrypt(b"x", &sig.public_key, b""),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        Decryptor::new(&sig.private_key, b""),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        sign(b"x", &enc.private_key, b""),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        verify(b"x", b"sig", &enc.public_key, b""),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        encapsulate(&sig.public_key),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        decapsulate(&[0; 1088], &sig.private_key),
        Err(Error::WrongKeyType { .. })
    ));
}

#[test]
fn sign_verify_roundtrip_fast_algorithms() {
    use SignatureAlgorithm::*;
    for alg in [
        MlDsa44,
        MlDsa65,
        MlDsa87,
        SlhDsaSha2_128f,
        SlhDsaShake128f,
        SlhDsaSha2_192f,
    ] {
        let keys = generate_signing_key_pair(alg).unwrap();
        let signature = sign(b"message", &keys.private_key, b"").unwrap();
        assert_eq!(signature.len(), alg.signature_len(), "{alg}");
        assert!(
            verify(b"message", &signature, &keys.public_key, b"").unwrap(),
            "{alg}"
        );
        assert!(
            !verify(b"messagE", &signature, &keys.public_key, b"").unwrap(),
            "{alg}"
        );
        assert!(
            !verify(b"message", &signature, &keys.public_key, b"other").unwrap(),
            "{alg}"
        );

        let mut modified = signature.clone();
        modified[10] ^= 0x40;
        assert!(
            !verify(b"message", &modified, &keys.public_key, b"").unwrap(),
            "{alg}"
        );
        assert!(
            !verify(b"message", &signature[1..], &keys.public_key, b"").unwrap(),
            "{alg}"
        );
        assert!(
            !verify(b"message", b"", &keys.public_key, b"").unwrap(),
            "{alg}"
        );

        let other = generate_signing_key_pair(alg).unwrap();
        assert!(
            !verify(b"message", &signature, &other.public_key, b"").unwrap(),
            "{alg}"
        );
    }
}

#[test]
fn sign_verify_roundtrip_small_signature_slh_dsa() {
    let keys = generate_signing_key_pair(SignatureAlgorithm::SlhDsaSha2_128s).unwrap();
    let signature = sign(b"firmware v1.2.3", &keys.private_key, b"release").unwrap();
    assert!(verify(b"firmware v1.2.3", &signature, &keys.public_key, b"release").unwrap());
    assert!(!verify(b"firmware v1.2.3", &signature, &keys.public_key, b"").unwrap());
}

#[test]
fn signing_is_hedged_and_context_is_bounded() {
    let keys = generate_signing_key_pair(SignatureAlgorithm::DEFAULT).unwrap();
    let a = sign(b"m", &keys.private_key, b"").unwrap();
    let b = sign(b"m", &keys.private_key, b"").unwrap();
    assert_ne!(a, b, "ML-DSA signatures should use fresh randomness");
    assert!(matches!(
        sign(b"m", &keys.private_key, &[0u8; 256]),
        Err(Error::InvalidInput(_))
    ));
    assert!(sign(b"m", &keys.private_key, &[0u8; 255]).is_ok());
}

#[test]
fn encapsulate_decapsulate_agree() {
    for alg in KemAlgorithm::ALL {
        let keys = kem_keys(alg);
        let sender = encapsulate(&keys.public_key).unwrap();
        let receiver = decapsulate(&sender.ciphertext, &keys.private_key).unwrap();
        assert_eq!(*sender.shared_secret, *receiver, "{alg}");

        // Implicit rejection: a modified ciphertext gives a different secret, not the same one.
        let mut modified = sender.ciphertext.clone();
        modified[0] ^= 1;
        let rejected = decapsulate(&modified, &keys.private_key).unwrap();
        assert_ne!(*sender.shared_secret, *rejected, "{alg}");

        assert!(matches!(
            decapsulate(&sender.ciphertext[1..], &keys.private_key),
            Err(Error::InvalidCiphertext(_))
        ));
    }
}

#[test]
fn key_export_import_roundtrip() {
    let pairs = [
        kem_keys(KemAlgorithm::MlKem768),
        kem_keys(KemAlgorithm::MlKem1024),
        kem_keys(KemAlgorithm::XWing),
        generate_signing_key_pair(SignatureAlgorithm::MlDsa65).unwrap(),
        generate_signing_key_pair(SignatureAlgorithm::SlhDsaSha2_128f).unwrap(),
    ];
    for pair in pairs {
        let alg = pair.public_key.algorithm();
        let public_text = pair.public_key.to_text();
        let private_text = pair.private_key.to_text();
        assert!(public_text.starts_with("pqpk_"));
        assert!(private_text.starts_with("pqsk_"));

        let public = PublicKey::from_text(&public_text).unwrap();
        let private = PrivateKey::from_text(&private_text).unwrap();
        assert_eq!(public, pair.public_key);
        assert_eq!(private.raw_bytes(), pair.private_key.raw_bytes());
        assert_eq!(private.public_key().unwrap(), pair.public_key, "{alg}");

        assert_eq!(
            PublicKey::from_bytes(&pair.public_key.to_bytes()).unwrap(),
            public
        );
        assert_eq!(
            PublicKey::from_raw(alg, pair.public_key.raw_bytes()).unwrap(),
            public
        );
        let raw = PrivateKey::from_raw(alg, pair.private_key.raw_bytes()).unwrap();
        assert_eq!(raw.public_key().unwrap(), public);
        assert_eq!(public.fingerprint().len(), 64);
    }
}

#[test]
fn invalid_keys_are_rejected() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    let public_text = keys.public_key.to_text();
    let private_text = keys.private_key.to_text();

    assert!(matches!(
        PublicKey::from_text(&private_text),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        PrivateKey::from_text(&public_text),
        Err(Error::WrongKeyType { .. })
    ));
    assert!(matches!(
        PublicKey::from_text("not a key"),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        PublicKey::from_text("pqpk_!!!"),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        PublicKey::from_text(&public_text[..public_text.len() - 8]),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        PublicKey::from_bytes(b"PQK"),
        Err(Error::InvalidKey(_))
    ));

    let mut bytes = keys.public_key.to_bytes();
    bytes[3] = 9;
    assert!(matches!(
        PublicKey::from_bytes(&bytes),
        Err(Error::UnsupportedVersion(9))
    ));
    let mut bytes = keys.public_key.to_bytes();
    bytes[5] = 0xEE;
    assert!(matches!(
        PublicKey::from_bytes(&bytes),
        Err(Error::UnsupportedAlgorithm(_))
    ));
    // Relabelling a key as another algorithm fails the length check.
    let mut bytes = keys.public_key.to_bytes();
    bytes[5] = 0x02;
    assert!(matches!(
        PublicKey::from_bytes(&bytes),
        Err(Error::InvalidKey(_))
    ));

    // FIPS 203 encapsulation-key check: coefficients must be reduced modulo q.
    let invalid = vec![0xFFu8; KemAlgorithm::MlKem768.public_key_len()];
    assert!(matches!(
        PublicKey::from_raw(Algorithm::Kem(KemAlgorithm::MlKem768), &invalid),
        Err(Error::InvalidKey(_))
    ));
}

#[test]
fn private_keys_are_not_printed() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    let debug = format!("{:?}", keys);
    assert!(debug.contains("[redacted]"));
    let secret = keys.private_key.to_text();
    assert!(!debug.contains(&secret[5..40]));
    for error in [
        PrivateKey::from_text(&secret[..secret.len() - 3])
            .unwrap_err()
            .to_string(),
        decrypt(b"PQC\x01\x01short", &keys.private_key, b"")
            .unwrap_err()
            .to_string(),
    ] {
        assert!(!error.contains(&secret[5..40]));
    }
}

#[test]
fn algorithm_names_parse() {
    for alg in KemAlgorithm::ALL {
        assert_eq!(alg.name().parse::<KemAlgorithm>().unwrap(), alg);
        assert_eq!(
            alg.name().to_lowercase().parse::<KemAlgorithm>().unwrap(),
            alg
        );
    }
    for alg in SignatureAlgorithm::ALL {
        assert_eq!(alg.name().parse::<SignatureAlgorithm>().unwrap(), alg);
        assert_eq!(
            alg.name()
                .to_lowercase()
                .replace('-', "_")
                .parse::<SignatureAlgorithm>()
                .unwrap(),
            alg
        );
    }
    assert_eq!(
        "hybrid".parse::<KemAlgorithm>().unwrap(),
        KemAlgorithm::XWing
    );
    assert!(matches!(
        "rsa-2048".parse::<Algorithm>(),
        Err(Error::UnsupportedAlgorithm(_))
    ));
    assert!(matches!(
        "ml-kem-512".parse::<KemAlgorithm>(),
        Err(Error::UnsupportedAlgorithm(_))
    ));
}

#[test]
fn symmetric_helpers() {
    let keys = kem_keys(KemAlgorithm::DEFAULT);
    let sender = encapsulate(&keys.public_key).unwrap();
    let receiver = decapsulate(&sender.ciphertext, &keys.private_key).unwrap();
    let k1 = derive_key(&sender.shared_secret, b"", b"session v1", 32).unwrap();
    let k2 = derive_key(&receiver, b"", b"session v1", 32).unwrap();
    assert_eq!(*k1, *k2);
    assert_ne!(*k1, *derive_key(&receiver, b"", b"session v2", 32).unwrap());

    let sealed = symmetric_encrypt(b"ping", &k1, b"seq=1").unwrap();
    assert_eq!(symmetric_decrypt(&sealed, &k2, b"seq=1").unwrap(), b"ping");
    assert!(matches!(
        symmetric_decrypt(&sealed, &k2, b"seq=2"),
        Err(Error::DecryptionFailed)
    ));
    let mut modified = sealed.clone();
    *modified.last_mut().unwrap() ^= 1;
    assert!(matches!(
        symmetric_decrypt(&modified, &k2, b"seq=1"),
        Err(Error::DecryptionFailed)
    ));
    assert!(matches!(
        symmetric_encrypt(b"x", &[0u8; 16], b""),
        Err(Error::InvalidKey(_))
    ));
    assert!(matches!(
        symmetric_decrypt(&sealed[..10], &k2, b""),
        Err(Error::InvalidCiphertext(_))
    ));
    assert!(matches!(
        derive_key(&[0u8; 8], b"", b"", 32),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        derive_key(&[0u8; 32], b"", b"", 0),
        Err(Error::InvalidInput(_))
    ));
    assert_eq!(random_bytes(48).unwrap().len(), 48);
    assert_ne!(random_bytes(32).unwrap(), random_bytes(32).unwrap());
}

#[test]
fn hkdf_matches_rfc_5869_test_case_1() {
    let ikm = [0x0b; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let okm = derive_key(&ikm, &salt, &info, 42).unwrap();
    assert_eq!(
        hex::encode(&*okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn file_roundtrip_and_failed_decrypt_leaves_no_output() {
    let dir = std::env::temp_dir().join(format!("pqckit-core-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let plain = dir.join("plain.bin");
    let sealed = dir.join("plain.bin.pqc");
    let opened = dir.join("opened.bin");
    let data: Vec<u8> = (0..300_000).map(|i| (i % 255) as u8).collect();
    std::fs::write(&plain, &data).unwrap();

    let keys = kem_keys(KemAlgorithm::DEFAULT);
    assert_eq!(
        io::encrypt_file(&plain, &sealed, &keys.public_key, b"").unwrap(),
        data.len() as u64
    );
    assert_eq!(
        io::decrypt_file(&sealed, &opened, &keys.private_key, b"").unwrap(),
        data.len() as u64
    );
    assert_eq!(std::fs::read(&opened).unwrap(), data);
    // Files and in-memory ciphertexts share one format.
    assert_eq!(
        decrypt(&std::fs::read(&sealed).unwrap(), &keys.private_key, b"").unwrap(),
        data
    );

    let mut bytes = std::fs::read(&sealed).unwrap();
    bytes.truncate(bytes.len() - 20);
    std::fs::write(&sealed, &bytes).unwrap();
    let rejected = dir.join("rejected.bin");
    assert!(io::decrypt_file(&sealed, &rejected, &keys.private_key, b"").is_err());
    assert!(!rejected.exists());
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        3,
        "temporary file was left behind"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
