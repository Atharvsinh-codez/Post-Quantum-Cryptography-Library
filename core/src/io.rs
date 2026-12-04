//! Stream and file encryption with bounded memory.

use crate::envelope::{Decryptor, Encryptor};
use crate::error::Result;
use crate::keys::{PrivateKey, PublicKey};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const READ_BUFFER: usize = 64 * 1024;

/// Encrypt everything from `reader` into `writer`. Returns the number of plaintext bytes read.
pub fn encrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    recipient: &PublicKey,
    context: &[u8],
) -> Result<u64> {
    let mut encryptor = Encryptor::new(recipient, context)?;
    let mut buffer = vec![0u8; READ_BUFFER];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        writer.write_all(&encryptor.update(&buffer[..read])?)?;
    }
    writer.write_all(&encryptor.finish()?)?;
    writer.flush()?;
    Ok(total)
}

/// Decrypt everything from `reader` into `writer`. Returns the number of plaintext bytes written.
///
/// Plaintext is written as chunks authenticate. If this returns an error, discard whatever was
/// written: the stream was truncated or modified.
pub fn decrypt_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    private_key: &PrivateKey,
    context: &[u8],
) -> Result<u64> {
    let mut decryptor = Decryptor::new(private_key, context)?;
    let mut buffer = vec![0u8; READ_BUFFER];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let plain = decryptor.update(&buffer[..read])?;
        total += plain.len() as u64;
        writer.write_all(&plain)?;
    }
    let plain = decryptor.finish()?;
    total += plain.len() as u64;
    writer.write_all(&plain)?;
    writer.flush()?;
    Ok(total)
}

fn temp_path(destination: &Path) -> PathBuf {
    let mut name = destination.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".pqckit-{}.tmp", std::process::id()));
    destination.with_file_name(name)
}

/// Write through a temporary file so the destination only ever holds a complete result.
fn write_atomically<F>(destination: &Path, work: F) -> Result<u64>
where
    F: FnOnce(BufWriter<File>) -> Result<u64>,
{
    let temp = temp_path(destination);
    let result = File::create(&temp)
        .map_err(Into::into)
        .and_then(|file| work(BufWriter::new(file)))
        .and_then(|n| {
            fs::rename(&temp, destination)
                .map(|()| n)
                .map_err(Into::into)
        });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Encrypt the file at `source` into `destination`.
pub fn encrypt_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    recipient: &PublicKey,
    context: &[u8],
) -> Result<u64> {
    let reader = BufReader::new(File::open(source)?);
    write_atomically(destination.as_ref(), |writer| {
        encrypt_stream(reader, writer, recipient, context)
    })
}

/// Decrypt the file at `source` into `destination`. The destination is only created if the
/// whole file authenticates.
pub fn decrypt_file(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
    private_key: &PrivateKey,
    context: &[u8],
) -> Result<u64> {
    let reader = BufReader::new(File::open(source)?);
    write_atomically(destination.as_ref(), |writer| {
        decrypt_stream(reader, writer, private_key, context)
    })
}
