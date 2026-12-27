//! File contents are AES-GCM sealed by CryptoKit. The Keychain account,
//! service and authenticated data all bind the record to its ID and use.
use super::{Payload, Result, Stored};
use serde::{Serialize, de::DeserializeOwned};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

const FAILED: &str = "vault_failed";
const MAX_FILE: usize = 8 * 1024 * 1024;
const OVERHEAD: usize = 12 + 16; // Standard nonce and authentication tag.

unsafe extern "C" {
    fn wp_vault_transform(
        kind: i32,
        id: *const u8,
        input: *mut u8,
        count: usize,
        output: *mut u8,
        capacity: usize,
    ) -> i32;
    fn wp_vault_forget(kind: i32, id: *const u8) -> i32;
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
enum Kind {
    Source = 1,
    Vpn = 2,
}

#[derive(PartialEq, Eq)]
struct Record {
    id: String,
    kind: Kind,
    path: PathBuf,
}

impl Record {
    fn new(dir: &Path, id: &str, kind: Kind) -> Result<Self> {
        let uuid = Uuid::parse_str(id).map_err(|_| FAILED)?;
        if uuid.get_version_num() != 4 || uuid.to_string() != id {
            return Err(FAILED);
        }
        let prefix = match kind {
            Kind::Source => "wp",
            Kind::Vpn => "vpn",
        };
        let path = dir.join(format!("{prefix}-{id}.wpk"));
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Err(FAILED);
        }
        // The parent comes from Tauri, never from JS. Reject redirected
        // directories and non-regular records before touching Keychain.
        for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
            match part.symlink_metadata() {
                Ok(m) if part == path && m.is_file() && m.nlink() == 1 => {}
                Ok(m) if part != path && m.is_dir() => {}
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                _ => return Err(FAILED),
            }
        }
        Ok(Self {
            id: id.into(),
            kind,
            path,
        })
    }

    fn header(&self) -> [u8; 6] {
        [b'W', b'P', b'K', b'C', 1, self.kind as u8]
    }

    fn transform(&self, input: &mut [u8], output: &mut [u8]) -> Result<()> {
        // SAFETY: the canonical UUID is exactly 36 ASCII bytes. Swift uses
        // these disjoint buffers only during the call, checks their size
        // difference and emits no bytes if authentication fails.
        let success = unsafe {
            wp_vault_transform(
                self.kind as i32,
                self.id.as_ptr(),
                input.as_mut_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
            )
        };
        match success {
            1 => Ok(()),
            -2 if self.kind == Kind::Vpn => Err("oc_keychain"),
            _ => Err(FAILED),
        }
    }

    fn forget(&self) -> Result<()> {
        // SAFETY: same kind and canonical UUID as transform.
        let success = unsafe { wp_vault_forget(self.kind as i32, self.id.as_ptr()) };
        (success == 1).then_some(()).ok_or(FAILED)
    }

    fn write(dir: &Path, kind: Kind, value: &impl Serialize) -> Result<String> {
        let record = Self::new(dir, &Uuid::new_v4().to_string(), kind)?;
        let header = record.header();
        let mut plain = Plain(serde_json::to_vec(value).map_err(|_| FAILED)?);
        if plain.0.len() > MAX_FILE - header.len() - OVERHEAD {
            return Err(FAILED);
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|_| FAILED)?;
        let mut sealed = vec![0; plain.0.len() + OVERHEAD];
        record.transform(&mut plain.0, &mut sealed)?;
        drop(plain);
        let result = (|| {
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&record.path)
                .map_err(|_| FAILED)?;
            if file
                .write_all(&header)
                .and_then(|_| file.write_all(&sealed))
                .and_then(|_| file.sync_all())
                .is_err()
            {
                drop(file);
                let _ = fs::remove_file(&record.path);
                return Err(FAILED);
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = record.forget();
            return Err(FAILED);
        }
        Ok(record.id)
    }

    fn open(&self) -> Result<Option<File>> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(FAILED),
        };
        let mut header = [0; 6];
        file.read_exact(&mut header).map_err(|_| FAILED)?;
        if header != self.header() {
            return Err(FAILED);
        }
        Ok(Some(file))
    }

    fn sealed(&self) -> Result<Vec<u8>> {
        let file = self.open()?.ok_or(FAILED)?;
        let mut sealed = Vec::new();
        let limit = MAX_FILE - self.header().len();
        file.take(limit as u64 + 1)
            .read_to_end(&mut sealed)
            .map_err(|_| FAILED)?;
        if sealed.len() > limit || sealed.len() <= OVERHEAD {
            return Err(FAILED);
        }
        Ok(sealed)
    }

    fn read<T: DeserializeOwned>(&self) -> Result<T> {
        self.decrypt(&mut self.sealed()?)
    }

    fn decrypt<T: DeserializeOwned>(&self, sealed: &mut [u8]) -> Result<T> {
        let mut plain = Plain(vec![0; sealed.len() - OVERHEAD]);
        self.transform(sealed, &mut plain.0)?;
        serde_json::from_slice(&plain.0).map_err(|_| FAILED)
    }

    fn remove(&self) -> Result<()> {
        let present = self.open()?.is_some();
        self.forget()?;
        if present {
            fs::remove_file(&self.path).map_err(|_| FAILED)?;
        }
        Ok(())
    }
}

struct Plain(Vec<u8>);
impl Drop for Plain {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: unique access to this allocation before deallocation.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

pub(super) fn write(dir: &Path, payload: &Payload) -> Result<Stored> {
    Record::write(dir, Kind::Source, payload).map(|id| payload.describe(id))
}

pub(super) fn read(dir: &Path, id: &str) -> Result<Payload> {
    Record::new(dir, id, Kind::Source)?
        .read::<Payload>()?
        .checked()
}

pub fn remove(dir: &Path, id: &str) -> Result<()> {
    Record::new(dir, id, Kind::Source)?.remove()
}

pub(crate) fn write_secret(dir: &Path, value: &impl Serialize) -> Result<String> {
    Record::write(dir, Kind::Vpn, value)
}

// Recheck the file and its full authenticated ciphertext on every reconnect.
// An ID alone would miss replacement or corruption of an existing record.
#[derive(PartialEq, Eq)]
pub(crate) struct VpnRecord {
    record: Record,
    sealed: Vec<u8>,
}

impl VpnRecord {
    pub(crate) fn open(dir: &Path, id: &str) -> Result<Self> {
        let record = Record::new(dir, id, Kind::Vpn)?;
        let sealed = record.sealed()?;
        Ok(Self { record, sealed })
    }

    pub(crate) fn read<T: DeserializeOwned>(&mut self) -> Result<T> {
        self.record.decrypt(&mut self.sealed)
    }
}

#[cfg(test)]
pub(crate) fn read_secret<T: DeserializeOwned>(dir: &Path, id: &str) -> Result<T> {
    Record::new(dir, id, Kind::Vpn)?.read()
}

pub(crate) fn remove_secret(dir: &Path, id: &str) -> Result<()> {
    Record::new(dir, id, Kind::Vpn)?.remove()
}
