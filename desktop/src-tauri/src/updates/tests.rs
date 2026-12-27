use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

const WIN: &[u8] = b"MZ synthetic";
const MAC: &[u8] = b"xar! synthetic";
fn manifest() -> Value {
    let file =
        |bytes: &[u8]| json!({"size":bytes.len(),"sha256":format!("{:x}",Sha256::digest(bytes))});
    json!({"schema":1,"product":"dev.wirepilot.desktop","version":"0.10.1","windows":file(WIN),"macos":file(MAC)})
}

fn signed(doc: Value) -> (Vec<u8>, String) {
    // A one-test identity, unrelated to the repository signing key.
    let mut seed = [0; 32];
    for chunk in seed.as_chunks_mut::<16>().0 {
        chunk.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    let key = SigningKey::from_bytes(&seed);
    let public = key.verifying_key().to_bytes();
    let payload = serde_json::to_vec(&doc).unwrap();
    let envelope = json!({
        "signature":STANDARD.encode(key.sign(&payload).to_bytes()),
        "public_key":STANDARD.encode(public),
        "payload":STANDARD.encode(payload)
    });
    (
        serde_json::to_vec(&envelope).unwrap(),
        format!("{:x}", Sha256::digest(public)),
    )
}

#[test]
fn accepts_newer_numeric_stable_only() {
    assert!(digest_ok(PIN.trim()));
    let (bytes, pin) = signed(manifest());
    let release = verify_manifest(&bytes, &pin, "0.9.9").unwrap().unwrap();
    assert_eq!(
        release.url(),
        if cfg!(windows) {
            "https://github.com/chuv/wirepilot/releases/download/v0.10.1/WirePilot-0.10.1-windows-x64.exe"
        } else {
            "https://github.com/chuv/wirepilot/releases/download/v0.10.1/WirePilot-0.10.1-macos-arm64.pkg"
        }
    );
    assert_eq!(verify_manifest(&bytes, &pin, "0.10.1"), Ok(None));
    assert_eq!(verify_manifest(&bytes, &pin, "1.0.0"), Ok(None));
    for v in [
        "1.0",
        "1.2.3.4",
        "1.2.3-beta",
        "v1.2.3",
        "1.2.3+build",
        "1.2.03",
        "1.2.+3",
        "1.2.3/other",
        "1.2.3\n",
    ] {
        assert_eq!(version_parts(v), Err(INVALID));
    }
}

#[test]
fn rejects_bad_signature_wrong_signer_and_bad_payloads() {
    let (bytes, pin) = signed(manifest());
    let check = |bytes: &[u8], pin: &str| verify_manifest(bytes, pin, "0.0.1");
    assert_eq!(check(&bytes, PIN.trim()), Err(INVALID));
    assert_eq!(
        check(&vec![0; MANIFEST_LIMIT as usize + 1], &pin),
        Err(INVALID)
    );
    for field in ["signature", "payload", "public_key"] {
        let mut data: Value = serde_json::from_slice(&bytes).unwrap();
        let mut binary = STANDARD.decode(data[field].as_str().unwrap()).unwrap();
        binary[0] ^= 1;
        data[field] = json!(STANDARD.encode(binary));
        assert_eq!(
            check(&serde_json::to_vec(&data).unwrap(), &pin),
            Err(INVALID)
        );
    }
    for (field, val) in [
        ("schema", json!(2)),
        ("product", json!("other")),
        ("version", json!("1.0.0/evil")),
        ("url", json!("file:///anything")),
    ] {
        let mut doc = manifest();
        doc[field] = val;
        let (body, pin) = signed(doc);
        assert_eq!(check(&body, &pin), Err(INVALID));
    }
    for (field, val) in [
        ("size", json!(0)),
        ("size", json!(INSTALLER_LIMIT + 1)),
        ("sha256", json!("abcdef")),
    ] {
        let mut doc = manifest();
        doc["windows"][field] = val;
        let (body, pin) = signed(doc);
        assert_eq!(check(&body, &pin), Err(INVALID));
    }
}

#[test]
fn check_file_again_after_download_and_reset_bad_cache() {
    let (bytes, pin) = signed(manifest());
    let selected = verify_manifest(&bytes, &pin, "0.9.9").unwrap();
    let mut state = State::default();
    let offer = state.select(selected.clone()).unwrap().unwrap();
    assert_eq!(state.require("0.1.0"), Err(STALE));
    let good = if cfg!(windows) { WIN } else { MAC };
    let other = if cfg!(windows) { MAC } else { WIN };
    assert_eq!(offer.size, good.len() as u64);
    let item = state.require(&offer.version).unwrap().clone();
    assert_eq!(item.verify(other), Err(INVALID));
    assert_eq!(item.verify(&good[1..]), Err(INVALID));
    assert_eq!(item.verify([good, b"x"].concat().as_slice()), Err(INVALID));
    let stage = tempfile::tempdir().unwrap();
    let path = stage.path().join(item.filename());
    std::fs::write(&path, good).unwrap();
    state.ready = Some(stage);
    state.select(selected).unwrap();
    state.checked_file(&offer.version).unwrap();
    std::fs::write(&path, vec![0; good.len()]).unwrap();
    assert_eq!(state.checked_file(&offer.version).unwrap_err(), INVALID);
    assert!(state.ready.is_none());
    state.ready = Some(tempfile::tempdir().unwrap());
    assert_eq!(state.checked_file(&offer.version).unwrap_err(), INVALID);
    assert!(state.ready.is_none());
    let mut changed = item;
    changed.artifact.size += 1;
    assert_eq!(state.select(Some(changed)).err(), Some(INVALID));
    assert_eq!(state.require(&offer.version), Err(STALE));
}

// Exercises the actual CI signing CLI and the native verifier together. No
// release, shell, network, OS installer or persistent private key is involved.
#[test]
fn node_signer_and_native_verifier_interoperate() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("desktop/src-tauri")).unwrap();
    for file in [
        "desktop/package.json",
        "desktop/package-lock.json",
        "desktop/src-tauri/Cargo.toml",
        "desktop/src-tauri/Cargo.lock",
        "desktop/src-tauri/tauri.conf.json",
    ] {
        std::fs::copy(repo.join(file), root.join(file)).unwrap();
    }
    let version = env!("CARGO_PKG_VERSION");
    for (ext, body) in [("windows-x64.exe", WIN), ("macos-arm64.pkg", MAC)] {
        std::fs::write(root.join(format!("WirePilot-{version}-{ext}")), body).unwrap();
    }
    let script = r#"
      const {generateKeyPairSync,createHash}=require('node:crypto')
      const {privateKey, publicKey}=generateKeyPairSync('ed25519')
      const raw=Buffer.from(publicKey.export({format:'jwk'}).x,'base64url')
      require('node:fs').writeFileSync('desktop/update-signing.sha256',createHash('sha256').update(raw).digest('hex'))
      process.env.WIREPILOT_UPDATE_PRIVATE_KEY=privateKey.export({type:'pkcs8',format:'der'}).toString('base64')
      import(require('node:url').pathToFileURL(process.argv[1]).href).catch(()=>process.exit(1))
    "#;
    // node -e passes the script path as argv[1], just like a CLI entry point.
    let status = Command::new("node")
        .current_dir(root)
        .arg("-e")
        .arg(script)
        .arg(repo.join("tools/release.mjs"))
        .arg("sign")
        .arg(format!("v{version}"))
        .arg(".")
        .env_remove("WIREPILOT_UPDATE_PRIVATE_KEY")
        .status()
        .unwrap();
    assert!(status.success());
    let bytes = std::fs::read(root.join("update.json")).unwrap();
    let pin = std::fs::read_to_string(root.join("desktop/update-signing.sha256")).unwrap();
    let release = verify_manifest(&bytes, &pin, "0.0.0").unwrap().unwrap();
    assert_eq!(release.version, version);
    assert_eq!(
        release.verify(if cfg!(windows) { WIN } else { MAC }),
        Ok(())
    );
}
