//! A random installation seed yields a separate pseudonym for each HTTPS origin.
use super::Result;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

const FAILED: &str = "device_id_failed";
const FILE: &str = "subscription.seed";

fn read(path: &Path) -> Result<Option<[u8; 16]>> {
    // open_file also rejects links, reparse points and non-regular files.
    let Some(mut file) = crate::local::open_file(path).map_err(|_| FAILED)? else {
        return Ok(None);
    };
    let mut seed = [0; 16];
    let mut checksum = [0; 32];
    file.read_exact(&mut seed).map_err(|_| FAILED)?;
    file.read_exact(&mut checksum).map_err(|_| FAILED)?;
    if file.read(&mut [0]).map_err(|_| FAILED)? != 0 || checksum != Sha256::digest(seed)[..] {
        return Err(FAILED);
    }
    Ok(Some(seed))
}

fn create_seed(dir: &Path, path: &Path) -> Result<[u8; 16]> {
    if !super::local_path(path) {
        return Err(FAILED);
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(target_os = "macos")]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir).map_err(|_| FAILED)?;
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(|_| FAILED)?;
    let seed = *uuid::Uuid::new_v4().as_bytes();
    // Detect accidental changes even if the file length is intact.
    file.write_all(&seed).map_err(|_| FAILED)?;
    file.write_all(&Sha256::digest(seed)).map_err(|_| FAILED)?;
    file.as_file().sync_all().map_err(|_| FAILED)?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(seed),
        Err(e) if e.error.kind() == ErrorKind::AlreadyExists => read(path)?.ok_or(FAILED),
        Err(_) => Err(FAILED),
    }
}

pub(super) fn for_subscription(dir: &Path, link: &str, create: bool) -> Result<String> {
    let origin = super::download::url(link)?.origin().ascii_serialization();
    let path = dir.join(FILE);
    let seed = match read(&path)? {
        Some(seed) => seed,
        None if create => create_seed(dir, &path)?,
        None => return Err(FAILED),
    };
    let id = Sha256::new()
        .chain_update(b"WirePilot/subscription-device/v1\0")
        .chain_update(seed)
        .chain_update(origin.as_bytes())
        .finalize();
    Ok(format!("{id:x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_id_is_stable_per_origin_and_fails_closed_on_loss_or_corruption() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        #[cfg(target_os = "macos")]
        let base = base.canonicalize().unwrap();
        let dir = base.join("sources");
        let path = dir.join(FILE);
        let get = |link, create| for_subscription(&dir, link, create);
        let link = "https://unit.test/a";
        assert!(get("http://unit.test/", true).is_err());
        assert_eq!(get(link, false), Err(FAILED));
        assert!(!dir.exists());
        let id = get(link, true).unwrap();
        assert_eq!(id.len(), 64);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let winner = read(&path).unwrap().unwrap();
        assert!(winner == create_seed(&dir, &path).unwrap());
        assert!(id == get(link, false).unwrap());
        assert!(id == get("https://UNIT.test:443/b?token=changed#title", false).unwrap());
        assert!(id != get("https://other.test/a", false).unwrap());
        assert!(id != get("https://unit.test:8443/a", false).unwrap());
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert_eq!(get(link, true), Err(FAILED));
        assert_eq!(get(link, false), Err(FAILED));
        fs::remove_file(&path).unwrap();
        assert_eq!(get(link, false), Err(FAILED));
        assert!(!path.exists());
    }
}
