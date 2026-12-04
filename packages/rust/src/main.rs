//! `pqckit` command-line tool.

use pqckit::encoding::{base64url_decode, base64url_encode, ciphertext_to_text, CIPHERTEXT_PREFIX};
use pqckit::{
    Algorithm, CiphertextInput, Error, KemAlgorithm, PrivateKey, PublicKey, SignatureAlgorithm,
};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
pqckit - post-quantum cryptography from the command line

USAGE:
  pqckit keygen  --public <file> --private <file> [--algorithm <name>]
  pqckit encrypt --key <public key file> [--in <file>] [--out <file>] [--context <text>] [--text]
  pqckit decrypt --key <private key file> [--in <file>] [--out <file>] [--context <text>]
  pqckit sign    --key <private key file> [--in <file>] [--out <file>] [--context <text>]
  pqckit verify  --key <public key file> --signature <file> [--in <file>] [--context <text>]
  pqckit inspect <key file>
  pqckit algorithms

Input defaults to stdin and output to stdout. `keygen` creates an encryption key pair unless
the algorithm is a signature algorithm (default encryption: ML-KEM-768, signing: ML-DSA-65;
`--algorithm signing` selects the default signature algorithm).
`encrypt` writes the binary format unless --text is given. `verify` exits with status 1 when
the signature is invalid.";

type CliResult<T> = std::result::Result<T, String>;

struct Args {
    options: HashMap<String, String>,
    flags: Vec<String>,
    positional: Vec<String>,
}

impl Args {
    fn parse(raw: &[String]) -> CliResult<Self> {
        const FLAGS: [&str; 1] = ["text"];
        let mut args = Args {
            options: HashMap::new(),
            flags: Vec::new(),
            positional: Vec::new(),
        };
        let mut iter = raw.iter();
        while let Some(arg) = iter.next() {
            match arg.strip_prefix("--") {
                Some(name) if FLAGS.contains(&name) => args.flags.push(name.to_owned()),
                Some(name) => {
                    let value = iter.next().ok_or(format!("--{name} needs a value"))?;
                    args.options.insert(name.to_owned(), value.clone());
                }
                None => args.positional.push(arg.clone()),
            }
        }
        Ok(args)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    fn require(&self, name: &str) -> CliResult<&str> {
        self.get(name).ok_or(format!("missing --{name}"))
    }

    fn context(&self) -> &[u8] {
        self.get("context").unwrap_or("").as_bytes()
    }
}

fn err(e: Error) -> String {
    e.to_string()
}

fn read_file(path: &str) -> CliResult<Vec<u8>> {
    fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn read_input(args: &Args) -> CliResult<Vec<u8>> {
    match args.get("in") {
        Some(path) => read_file(path),
        None => {
            let mut data = Vec::new();
            std::io::stdin()
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            Ok(data)
        }
    }
}

fn write_output(args: &Args, data: &[u8]) -> CliResult<()> {
    match args.get("out") {
        Some(path) => fs::write(path, data).map_err(|e| format!("cannot write {path}: {e}")),
        None => std::io::stdout().write_all(data).map_err(|e| e.to_string()),
    }
}

fn read_key_text(path: &str) -> CliResult<String> {
    String::from_utf8(read_file(path)?).map_err(|_| format!("{path} is not a pqckit key file"))
}

fn write_private_file(path: &str, contents: &str) -> CliResult<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| file.write_all(contents.as_bytes()))
        .map_err(|e| format!("cannot write {path}: {e}"))
}

fn keygen(args: &Args) -> CliResult<()> {
    let public_path = args.require("public")?;
    let private_path = args.require("private")?;
    let algorithm = match args.get("algorithm") {
        None | Some("encryption") => Algorithm::Kem(KemAlgorithm::DEFAULT),
        Some("signing") => Algorithm::Signature(SignatureAlgorithm::DEFAULT),
        Some(name) => name.parse::<Algorithm>().map_err(err)?,
    };
    let keys = match algorithm {
        Algorithm::Kem(a) => pqckit::generate_key_pair(a),
        Algorithm::Signature(a) => pqckit::generate_signing_key_pair(a),
    }
    .map_err(err)?;
    let mut private_text = keys.private_key.to_text();
    private_text.push('\n');
    write_private_file(private_path, &private_text)?;
    fs::write(public_path, format!("{}\n", keys.public_key.to_text()))
        .map_err(|e| format!("cannot write {public_path}: {e}"))?;
    eprintln!(
        "{} key pair written ({})",
        algorithm.name(),
        algorithm.usage()
    );
    Ok(())
}

fn encrypt(args: &Args) -> CliResult<()> {
    let key = PublicKey::from_text(&read_key_text(args.require("key")?)?).map_err(err)?;
    let text = args.flags.iter().any(|f| f == "text");
    if let (Some(source), Some(destination), false) = (args.get("in"), args.get("out"), text) {
        pqckit::io::encrypt_file(source, destination, &key, args.context()).map_err(err)?;
        return Ok(());
    }
    let ciphertext = pqckit::encrypt(&read_input(args)?, &key, args.context()).map_err(err)?;
    if text {
        write_output(
            args,
            format!("{}\n", ciphertext_to_text(&ciphertext)).as_bytes(),
        )
    } else {
        write_output(args, &ciphertext)
    }
}

fn starts_with_text_prefix(path: &str) -> CliResult<bool> {
    let mut prefix = [0u8; CIPHERTEXT_PREFIX.len()];
    let mut file = fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    Ok(file.read_exact(&mut prefix).is_ok() && prefix == CIPHERTEXT_PREFIX.as_bytes())
}

fn decrypt(args: &Args) -> CliResult<()> {
    let key = PrivateKey::from_text(&read_key_text(args.require("key")?)?).map_err(err)?;
    if let (Some(source), Some(destination)) = (args.get("in"), args.get("out")) {
        if !starts_with_text_prefix(source)? {
            pqckit::io::decrypt_file(source, destination, &key, args.context()).map_err(err)?;
            return Ok(());
        }
    }
    let input = read_input(args)?;
    let trimmed = input.trim_ascii();
    let binary = if trimmed.starts_with(CIPHERTEXT_PREFIX.as_bytes()) {
        trimmed.to_binary().map_err(err)?
    } else {
        input.as_slice().into()
    };
    // The whole message is authenticated before anything is written.
    let plaintext = pqckit::decrypt(&binary, &key, args.context()).map_err(err)?;
    write_output(args, &plaintext)
}

fn sign(args: &Args) -> CliResult<()> {
    let key = PrivateKey::from_text(&read_key_text(args.require("key")?)?).map_err(err)?;
    let signature = pqckit::sign(&read_input(args)?, &key, args.context()).map_err(err)?;
    write_output(
        args,
        format!("{}\n", base64url_encode(&signature)).as_bytes(),
    )
}

fn verify(args: &Args) -> CliResult<bool> {
    let key = PublicKey::from_text(&read_key_text(args.require("key")?)?).map_err(err)?;
    let signature_path = args.require("signature")?;
    let signature = base64url_decode(&read_key_text(signature_path)?)
        .map_err(|_| format!("{signature_path} is not a base64url signature"))?;
    pqckit::verify(&read_input(args)?, &signature, &key, args.context()).map_err(err)
}

fn inspect(args: &Args) -> CliResult<()> {
    let path = args
        .positional
        .first()
        .ok_or("usage: pqckit inspect <key file>")?;
    let text = read_key_text(path)?;
    let (kind, public) = match PublicKey::from_text(&text) {
        Ok(public) => ("public", public),
        Err(_) => {
            let private = PrivateKey::from_text(&text).map_err(err)?;
            ("private", private.public_key().map_err(err)?)
        }
    };
    println!("kind:        {kind}");
    println!("algorithm:   {}", public.algorithm().name());
    println!("usage:       {}", public.algorithm().usage());
    println!("fingerprint: {}", public.fingerprint());
    Ok(())
}

fn algorithms() {
    println!("Encryption and key establishment:");
    for a in KemAlgorithm::ALL {
        let note = if a == KemAlgorithm::DEFAULT {
            " (default)"
        } else {
            ""
        };
        println!("  {}{note}", a.name());
    }
    println!("Signatures:");
    for a in SignatureAlgorithm::ALL {
        let note = if a == SignatureAlgorithm::DEFAULT {
            " (default)"
        } else {
            ""
        };
        println!("  {}{note}", a.name());
    }
}

fn run() -> CliResult<ExitCode> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = raw.first() else {
        println!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    if raw[1..].iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let args = Args::parse(&raw[1..])?;
    match command.as_str() {
        "keygen" => keygen(&args)?,
        "encrypt" => encrypt(&args)?,
        "decrypt" => decrypt(&args)?,
        "sign" => sign(&args)?,
        "verify" => {
            let valid = verify(&args)?;
            println!("{}", if valid { "valid" } else { "invalid" });
            return Ok(if valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        "inspect" => inspect(&args)?,
        "algorithms" => algorithms(),
        "version" | "--version" | "-V" => println!("pqckit {}", pqckit::VERSION),
        "help" | "--help" | "-h" => println!("{USAGE}"),
        other => return Err(format!("unknown command: {other}\n\n{USAGE}")),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}
