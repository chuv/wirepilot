//! The UI can request an import or supply a gateway, never a key identifier.
//! Cisco pins a certificate by thumbprint. GnuTLS opens a Windows key by
//! CERT_KEY_IDENTIFIER_PROP_ID, which can be shared by renewed certificates.
use crate::{Result, cisco, imports::vault, local::local_path};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::{CRYPT_E_NOT_FOUND, GetLastError},
    Security::Cryptography::*,
};
use windows_sys::core::w;

const STORAGE: &str = "oc_storage";
const IMPORT: &str = "oc_import";
const CERTIFICATE: &str = "oc_certificate";
const AMBIGUOUS: &str = "oc_ambiguous";
const LIMIT: u64 = 8192;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub(super) host: String,
    pub(super) group: String,
    pub(super) key_id: String,
    thumbprint: String,
}

#[derive(Deserialize)]
struct Preferences {
    #[serde(rename = "DefaultHostName")]
    host: String,
    #[serde(rename = "DefaultGroup", default)]
    group: String,
    #[serde(rename = "ClientCertificateThumbprint")]
    thumbprint: String,
}

fn hex_id(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

fn parse(xml: &[u8]) -> Result<Preferences> {
    let prefs: Preferences = quick_xml::de::from_reader(xml).map_err(|_| IMPORT)?;
    if !cisco::valid_gateway(&prefs.host, &prefs.group) || !hex_id(&prefs.thumbprint) {
        return Err(IMPORT);
    }
    Ok(prefs)
}

fn preferences() -> Result<Preferences> {
    parse(&cisco::preferences_xml().map_err(|_| IMPORT)?)
}

pub(super) fn importable() -> bool {
    preferences().is_ok()
}

pub(super) fn import(dir: &Path) -> Result<()> {
    let prefs = preferences()?;
    let cert = resolve(Some(&prefs.thumbprint))?;
    save(dir, prefs.host, prefs.group, cert)
}

pub(super) fn configure(dir: &Path, host: String, group: String) -> Result<()> {
    if !cisco::valid_gateway(&host, &group) {
        return Err("oc_profile");
    }
    save(dir, host, group, resolve(None)?)
}

fn checked_path(dir: &Path) -> Result<PathBuf> {
    let path = dir.join("profile.dpapi");
    local_path(&path).then_some(path).ok_or(STORAGE)
}

pub(super) fn configured(dir: &Path) -> bool {
    checked_path(dir).is_ok_and(|path| path.is_file())
}

pub(super) fn forget(dir: &Path) -> Result<()> {
    match fs::remove_file(checked_path(dir)?) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err(STORAGE),
    }
}

fn save(dir: &Path, host: String, group: String, cert: Certificate) -> Result<()> {
    let path = checked_path(dir)?;
    let profile = Profile {
        host,
        group,
        key_id: cert.key_id,
        thumbprint: cert.thumbprint,
    };
    let data =
        vault::protect(serde_json::to_vec(&profile).map_err(|_| STORAGE)?).map_err(|_| STORAGE)?;
    // Keep the existing profile on failed replacement. Only ciphertext goes
    // to the same-directory staging file.
    fs::create_dir_all(dir).map_err(|_| STORAGE)?;
    let temp = dir.join(format!("{}.tmp", Uuid::new_v4()));
    if !local_path(&temp) {
        return Err(STORAGE);
    }
    let mut file = File::create_new(&temp).map_err(|_| STORAGE)?;
    let written = file.write_all(&data).and_then(|_| file.sync_all());
    drop(file);
    if written.and_then(|_| fs::rename(&temp, path)).is_err() {
        let _ = fs::remove_file(temp);
        return Err(STORAGE);
    }
    Ok(())
}

fn read(dir: &Path) -> Result<Profile> {
    let file = File::open(checked_path(dir)?).map_err(|err| match err.kind() {
        ErrorKind::NotFound => "oc_missing",
        _ => STORAGE,
    })?;
    let mut data = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| STORAGE)?;
    if data.is_empty() || data.len() as u64 > LIMIT {
        return Err(STORAGE);
    }
    let profile: Profile = vault::unprotect(&mut data).map_err(|_| STORAGE)?;
    if !cisco::valid_gateway(&profile.host, &profile.group)
        || !hex_id(&profile.thumbprint)
        || !hex_id(&profile.key_id)
    {
        return Err(STORAGE);
    }
    Ok(profile)
}

pub(super) fn load(dir: &Path) -> Result<Profile> {
    let profile = read(dir)?;
    let cert = resolve(Some(&profile.thumbprint))?;
    if cert.key_id != profile.key_id {
        return Err(CERTIFICATE);
    }
    Ok(profile)
}

struct Certificate {
    thumbprint: String,
    key_id: String,
    eligible: bool,
}

fn select(mut certs: Vec<Certificate>, wanted: Option<&str>) -> Result<Certificate> {
    let mut matching = certs.iter().enumerate().filter(|(_, c)| {
        c.eligible && wanted.is_none_or(|id| id.eq_ignore_ascii_case(&c.thumbprint))
    });
    let (index, chosen) = matching.next().ok_or(CERTIFICATE)?;
    // GnuTLS searches the whole store by key ID, even certificates that
    // Windows would reject here for expiry, usage or lack of a private key.
    if matching.next().is_some() || certs.iter().filter(|c| c.key_id == chosen.key_id).count() != 1
    {
        return Err(AMBIGUOUS);
    }
    Ok(certs.swap_remove(index))
}

fn resolve(wanted: Option<&str>) -> Result<Certificate> {
    // SAFETY: the provider expects a terminated UTF-16 store name. Use only
    // the existing store for this user, with read-only access.
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER
                | CERT_STORE_OPEN_EXISTING_FLAG
                | CERT_STORE_READONLY_FLAG,
            w!("MY").cast(),
        )
    };
    if store.is_null() {
        return Err(CERTIFICATE);
    }
    let mut certs = Vec::new();
    let mut cursor = null_mut();
    // SAFETY: each call releases the previous context, including the final
    // null result. Never leave the loop while owning a context.
    let end = loop {
        cursor = unsafe { CertEnumCertificatesInStore(store, cursor) };
        if cursor.is_null() {
            break unsafe { GetLastError() };
        }
        let cert = unsafe { &*cursor };
        if let (Some(key_id), Some(thumbprint)) = (
            property(cert, CERT_KEY_IDENTIFIER_PROP_ID),
            property(cert, CERT_SHA1_HASH_PROP_ID),
        ) {
            let eligible = wanted.is_none_or(|id| id.eq_ignore_ascii_case(&thumbprint))
                && client_auth(cert)
                && has_private_key(cert);
            certs.push(Certificate {
                thumbprint,
                key_id,
                eligible,
            });
        }
    };
    // SAFETY: store was opened here and no certificate handles remain live.
    unsafe { CertCloseStore(store, 0) };
    if end != CRYPT_E_NOT_FOUND as u32 {
        return Err(CERTIFICATE);
    }
    select(certs, wanted)
}

fn property(cert: &CERT_CONTEXT, id: u32) -> Option<String> {
    let mut bytes = [0u8; 20];
    let mut size = bytes.len() as u32;
    // SAFETY: the destination capacity is passed in bytes. We accept only
    // the 20-byte identifiers supported by this client.
    let ok = unsafe {
        CertGetCertificateContextProperty(cert, id, bytes.as_mut_ptr().cast(), &mut size)
    };
    if ok == 0 || size != bytes.len() as u32 {
        return None;
    }
    Some(hex(&bytes))
}

fn hex(bytes: &[u8; 20]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(40);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("writing to a String");
    }
    text
}

fn client_auth(cert: &CERT_CONTEXT) -> bool {
    let mut usage = [0u8; 2];
    let mut oids = [null_mut::<u8>(); 1024];
    let mut size = size_of_val(&oids) as u32;
    let mut count = 0;
    // SAFETY: the context is live throughout. CertGetValidUsages writes
    // aligned pointers and their terminated OID strings into the same buffer.
    // Require explicit client authentication, not an unrestricted certificate.
    unsafe {
        !cert.pCertInfo.is_null()
            && CertVerifyTimeValidity(null(), cert.pCertInfo) == 0
            && (CertGetIntendedKeyUsage(
                cert.dwCertEncodingType,
                cert.pCertInfo,
                usage.as_mut_ptr(),
                2,
            ) == 0
                || usage[0] & CERT_DIGITAL_SIGNATURE_KEY_USAGE as u8 != 0)
            && CertGetValidUsages(
                1,
                &(cert as *const _),
                &mut count,
                oids.as_mut_ptr(),
                &mut size,
            ) != 0
            && count > 0
            && count as usize <= oids.len()
            && oids[..count as usize].iter().any(|&p| {
                !p.is_null()
                    && CStr::from_ptr(p.cast()) == CStr::from_ptr(szOID_PKIX_KP_CLIENT_AUTH.cast())
            })
    }
}

fn has_private_key(cert: &CERT_CONTEXT) -> bool {
    let flags = CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG
        | CRYPT_ACQUIRE_SILENT_FLAG
        | CRYPT_ACQUIRE_NO_HEALING
        | CRYPT_ACQUIRE_COMPARE_KEY_FLAG;
    let (mut handle, mut spec, mut owned) = (0, 0, 0);
    // SAFETY: verify the key without export, signing, UI or repairing the
    // store. Only caller-owned handles must be released, using their own API.
    unsafe {
        if CryptAcquireCertificatePrivateKey(
            cert,
            flags,
            null(),
            &mut handle,
            &mut spec,
            &mut owned,
        ) == 0
        {
            return false;
        }
        if owned != 0 {
            if spec == CERT_NCRYPT_KEY_SPEC {
                NCryptFreeObject(handle);
            } else {
                CryptReleaseContext(handle, 0);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(id: u8, key: u8, eligible: bool) -> Certificate {
        Certificate {
            thumbprint: hex(&[id; 20]),
            key_id: hex(&[key; 20]),
            eligible,
        }
    }

    #[test]
    fn import_requires_exact_certificate_and_safe_argv() {
        let prefs = |host: &str, group: &str, id: &str| {
            format!(
                "<Preferences><DefaultHostName>{host}</DefaultHostName>\
                <DefaultGroup>{group}</DefaultGroup><ClientCertificateThumbprint>{id}\
                </ClientCertificateThumbprint><Other>skip</Other></Preferences>"
            )
        };
        let id = hex(&[0xBE; 20]).to_uppercase();
        let valid = prefs("vpn.example.test", "Team_1", &id);
        assert_eq!(parse(valid.as_bytes()).unwrap().thumbprint, id);
        assert!(parse(prefs("vpn.example.test", "", &id).as_bytes()).is_ok());
        for bad in [
            prefs("https://vpn.test", "Team", &id),
            prefs("vpn.test:443", "Team", &id),
            prefs("vpn.test", "Team&#13;--extra", &id),
            prefs("vpn.test", "Team", ""),
            prefs("vpn.test", "Team", &"G".repeat(40)),
            valid.replace("<Other>", "<DefaultGroup>A</DefaultGroup><Other>"),
        ] {
            assert_eq!(parse(bad.as_bytes()).err(), Some(IMPORT));
        }
    }

    #[test]
    fn imports_pin_the_leaf_but_gnutls_needs_a_unique_key() {
        let id = hex(&[0xab; 20]).to_uppercase();
        let first = || cert(0xab, 2, true);
        let second = || cert(3, 4, true);
        assert_eq!(select(vec![first(), second()], None).err(), Some(AMBIGUOUS));
        assert_eq!(select(vec![second()], Some(&id)).err(), Some(CERTIFICATE));
        let chosen = select(vec![second(), first()], Some(&id)).unwrap();
        assert_eq!(chosen.key_id, "02".repeat(20));
        assert_ne!(chosen.thumbprint, chosen.key_id);
        assert_eq!(
            select(vec![cert(0xab, 2, false)], Some(&id)).err(),
            Some(CERTIFICATE)
        );
        // Even an expired or keyless old certificate can be the first match
        // for the same key ID in GnuTLS.
        let collision = vec![first(), cert(3, 2, false)];
        assert_eq!(select(collision, Some(&id)).err(), Some(AMBIGUOUS));
        assert!(select(vec![first(), cert(3, 4, false)], None).is_ok());
    }

    #[test]
    fn encrypted_profile_replacement_and_removal_are_independent_of_cisco() {
        let dir = std::env::temp_dir().join(format!("wirepilot-oc-{}", Uuid::new_v4()));
        assert_eq!(read(&dir).err(), Some("oc_missing"));
        let host = "synthetic-gateway.example.test";
        save(&dir, host.into(), "team".into(), cert(1, 2, true)).unwrap();
        assert!(configured(&dir));
        let file = checked_path(&dir).unwrap();
        let bytes = fs::read(&file).unwrap();
        assert!(!bytes.windows(host.len()).any(|w| w == host.as_bytes()));
        assert_eq!(read(&dir).unwrap().host, host);
        save(&dir, host.into(), String::new(), cert(3, 4, true)).unwrap();
        let replacement = read(&dir).unwrap();
        assert_eq!(replacement.thumbprint, "03".repeat(20));
        assert_eq!(replacement.key_id, "04".repeat(20));
        assert!(replacement.group.is_empty());
        fs::write(file, b"wrong envelope").unwrap();
        assert_eq!(read(&dir).err(), Some(STORAGE));
        forget(&dir).unwrap();
        assert!(!configured(&dir));
        forget(&dir).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
