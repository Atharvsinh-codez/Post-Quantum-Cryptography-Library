use pqckit::{Error, KemAlgorithm, SignatureAlgorithm, PQC};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[test]
fn quick_start_encryption() {
    let keys = PQC::generate_key_pair().unwrap();
    let encrypted = PQC::encrypt("Hello, World!", &keys.public_key).unwrap();
    assert!(encrypted.starts_with("pqct_"));
    assert_eq!(
        PQC::decrypt(&encrypted, &keys.private_key).unwrap(),
        "Hello, World!"
    );
    // Text and binary ciphertexts are interchangeable on input.
    let binary = PQC::encrypt_bytes([0u8, 159, 146, 150], &keys.public_key).unwrap();
    assert_eq!(
        PQC::decrypt_bytes(&binary, &keys.private_key).unwrap(),
        [0u8, 159, 146, 150]
    );
    assert_eq!(
        PQC::decrypt_bytes(encrypted.as_bytes(), &keys.private_key).unwrap(),
        b"Hello, World!"
    );
    assert!(matches!(
        PQC::decrypt(&binary, &keys.private_key),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        PQC::decrypt("pqct_AAAA", &keys.private_key),
        Err(Error::InvalidCiphertext(_))
    ));
    assert!(matches!(
        PQC::decrypt("hello", &keys.private_key),
        Err(Error::InvalidCiphertext(_))
    ));
}

#[test]
fn quick_start_signatures() {
    let keys = PQC::generate_signing_key_pair().unwrap();
    let signature = PQC::sign("message", &keys.private_key).unwrap();
    assert!(PQC::verify("message", &signature, &keys.public_key).unwrap());
    assert!(!PQC::verify("other", &signature, &keys.public_key).unwrap());
    assert!(!PQC::verify("message", "not base64 !!", &keys.public_key).unwrap());
    let raw = PQC::sign_bytes("message", &keys.private_key).unwrap();
    assert!(PQC::verify("message", &raw, &keys.public_key).unwrap());

    let hybrid = PQC::generate_key_pair_with(KemAlgorithm::XWing).unwrap();
    assert!(PQC::verify("message", &signature, &hybrid.public_key).is_err());
    let slh = PQC::generate_signing_key_pair_with(SignatureAlgorithm::SlhDsaSha2_128f).unwrap();
    let signature = PQC::sign(b"bytes", &slh.private_key).unwrap();
    assert!(PQC::verify(b"bytes", &signature, &slh.public_key).unwrap());
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Order {
    id: u32,
    items: Vec<String>,
}

#[test]
fn json_and_key_import() {
    let keys = PQC::generate_key_pair().unwrap();
    let order = Order {
        id: 7,
        items: vec!["a".into(), "b".into()],
    };
    let encrypted = PQC::encrypt_json(&order, &keys.public_key).unwrap();

    let public = PQC::import_public_key(&keys.public_key.to_text()).unwrap();
    let private = PQC::import_private_key(&keys.private_key.to_text()).unwrap();
    assert_eq!(public, keys.public_key);
    let decrypted: Order = PQC::decrypt_json(&encrypted, &private).unwrap();
    assert_eq!(decrypted, order);
    assert!(PQC::decrypt_json::<Vec<u8>, _>(&encrypted, &private).is_err());
}

#[test]
fn shared_secret() {
    let keys = PQC::generate_key_pair().unwrap();
    let sent = PQC::encapsulate(&keys.public_key).unwrap();
    let received = PQC::decapsulate(&sent.ciphertext, &keys.private_key).unwrap();
    assert_eq!(*sent.shared_secret, *received);
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqckit"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn command_line_tool() {
    let dir = std::env::temp_dir().join(format!("pqckit-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::write(path("msg.txt"), "attack at dawn").unwrap();

    assert!(cli(&[
        "keygen",
        "--public",
        &path("enc.pub"),
        "--private",
        &path("enc.key")
    ])
    .status
    .success());
    assert!(cli(&[
        "encrypt",
        "--key",
        &path("enc.pub"),
        "--in",
        &path("msg.txt"),
        "--out",
        &path("msg.pqc")
    ])
    .status
    .success());
    assert!(cli(&[
        "decrypt",
        "--key",
        &path("enc.key"),
        "--in",
        &path("msg.pqc"),
        "--out",
        &path("msg.out")
    ])
    .status
    .success());
    assert_eq!(
        std::fs::read_to_string(path("msg.out")).unwrap(),
        "attack at dawn"
    );

    assert!(cli(&[
        "encrypt",
        "--key",
        &path("enc.pub"),
        "--in",
        &path("msg.txt"),
        "--out",
        &path("msg.txt.pqc"),
        "--text",
        "--context",
        "c1"
    ])
    .status
    .success());
    assert!(std::fs::read_to_string(path("msg.txt.pqc"))
        .unwrap()
        .starts_with("pqct_"));
    let output = cli(&[
        "decrypt",
        "--key",
        &path("enc.key"),
        "--in",
        &path("msg.txt.pqc"),
        "--context",
        "c1",
    ]);
    assert_eq!(output.stdout, b"attack at dawn");
    let wrong = cli(&[
        "decrypt",
        "--key",
        &path("enc.key"),
        "--in",
        &path("msg.txt.pqc"),
    ]);
    assert!(!wrong.status.success() && wrong.stdout.is_empty());

    assert!(cli(&[
        "keygen",
        "--algorithm",
        "signing",
        "--public",
        &path("sig.pub"),
        "--private",
        &path("sig.key")
    ])
    .status
    .success());
    assert!(cli(&[
        "sign",
        "--key",
        &path("sig.key"),
        "--in",
        &path("msg.txt"),
        "--out",
        &path("msg.sig")
    ])
    .status
    .success());
    let valid = cli(&[
        "verify",
        "--key",
        &path("sig.pub"),
        "--signature",
        &path("msg.sig"),
        "--in",
        &path("msg.txt"),
    ]);
    assert_eq!(valid.status.code(), Some(0));
    std::fs::write(path("msg.txt"), "attack at dusk").unwrap();
    let invalid = cli(&[
        "verify",
        "--key",
        &path("sig.pub"),
        "--signature",
        &path("msg.sig"),
        "--in",
        &path("msg.txt"),
    ]);
    assert_eq!(invalid.status.code(), Some(1));
    // A signing key cannot be used to encrypt.
    assert_eq!(
        cli(&[
            "encrypt",
            "--key",
            &path("sig.pub"),
            "--in",
            &path("msg.txt")
        ])
        .status
        .code(),
        Some(2)
    );

    let inspect = String::from_utf8(cli(&["inspect", &path("sig.key")]).stdout).unwrap();
    assert!(inspect.contains("ML-DSA-65") && inspect.contains("private"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path("enc.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
