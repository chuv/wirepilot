use super::{Payload, Result, Stored};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};

const FAILED: &str = "vault_failed";
const MAGIC: &[u8; 5] = b"WPDP\x01";
const MAX_FILE: u64 = 8 * 1024 * 1024;

pub(crate) fn protect(mut plain: Vec<u8>) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len().try_into().map_err(|_| FAILED)?,
        pbData: plain.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // Current-user DPAPI. The input remains pinned for the call, and on
    // success DPAPI owns a new LocalAlloc buffer until we copy and free it.
    unsafe {
        let result = CryptProtectData(
            &input,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        );
        for byte in &mut plain {
            std::ptr::write_volatile(byte, 0);
        }
        if result == 0 || output.pbData.is_null() {
            return Err(FAILED);
        }
        let blob = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(blob)
    }
}

pub(super) fn write(dir: &Path, payload: &Payload) -> Result<Stored> {
    let protected = protect(serde_json::to_vec(payload).map_err(|_| FAILED)?)?;
    if protected.len() + MAGIC.len() > MAX_FILE as usize {
        return Err(FAILED);
    }
    let id = Uuid::new_v4().to_string();
    let path = dir.join(format!("wp-{id}.dpapi"));
    if !super::local_path(&path) {
        return Err(FAILED);
    }
    fs::create_dir_all(dir).map_err(|_| FAILED)?;
    let mut file = File::create_new(&path).map_err(|_| FAILED)?;
    if file
        .write_all(MAGIC)
        .and_then(|_| file.write_all(&protected))
        .and_then(|_| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(FAILED);
    }
    Ok(payload.describe(id))
}

fn record_path(dir: &Path, id: &str) -> Result<PathBuf> {
    let uuid = Uuid::parse_str(id).map_err(|_| FAILED)?;
    if uuid.to_string() != id || uuid.get_version_num() != 4 {
        return Err(FAILED);
    }
    let path = dir.join(format!("wp-{id}.dpapi"));
    if !super::local_path(&path) {
        return Err(FAILED);
    }
    Ok(path)
}

pub fn remove(dir: &Path, id: &str) -> Result<()> {
    let path = record_path(dir, id)?;
    let mut header = [0; MAGIC.len()];
    match File::open(&path).and_then(|mut file| file.read_exact(&mut header)) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Ok(()) if &header == MAGIC => fs::remove_file(path).map_err(|_| FAILED),
        _ => Err(FAILED),
    }
}

pub(super) fn read(dir: &Path, id: &str) -> Result<Payload> {
    let file = File::open(record_path(dir, id)?).map_err(|_| FAILED)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FAILED)?;
    if bytes.len() > MAX_FILE as usize || bytes.len() <= MAGIC.len() || !bytes.starts_with(MAGIC) {
        return Err(FAILED);
    }
    let payload: Payload = unprotect(&mut bytes[MAGIC.len()..])?;
    payload.checked()
}

pub(crate) fn unprotect<T: serde::de::DeserializeOwned>(data: &mut [u8]) -> Result<T> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into().map_err(|_| FAILED)?,
        pbData: data.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: data remains live during the call. On success DPAPI owns a
    // LocalAlloc buffer. Deserialize while it is live, then wipe and release
    // the buffer on both success and parse failure.
    unsafe {
        if CryptUnprotectData(
            &input,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        ) == 0
            || output.pbData.is_null()
        {
            return Err(FAILED);
        }
        let plain = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let parsed = serde_json::from_slice(plain);
        for byte in plain {
            std::ptr::write_volatile(byte, 0);
        }
        LocalFree(output.pbData.cast());
        parsed.map_err(|_| FAILED)
    }
}
