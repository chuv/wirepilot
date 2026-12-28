//! Read a WireGuard export in memory. Paths are never passed to the OS.
//! Configs become independent server choices, never a set of system tunnels.
use super::{MAX_DOCUMENT, Metadata, Payload, Result, SkipReasons, formats, wireguard};
use std::io::{Cursor, Read};
use zip::ZipArchive;

const INVALID: &str = "invalid_archive";

pub(super) fn configs(data: &[u8]) -> Result<Payload> {
    if data.len() > MAX_DOCUMENT {
        return Err(INVALID);
    }
    let mut zip = ZipArchive::new(Cursor::new(data)).map_err(|_| INVALID)?;
    if zip.len() > 128 || zip.has_overlapping_files().map_err(|_| INVALID)? {
        return Err(INVALID);
    }
    let mut available = MAX_DOCUMENT;
    let mut nodes = Vec::new();
    let mut skipped = SkipReasons::default();
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|_| INVALID)?;
        let path = entry.enclosed_name().ok_or(INVALID)?;
        if entry.is_symlink() || entry.encrypted() {
            return Err(INVALID);
        }
        if !entry.is_file()
            || !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
        {
            continue;
        }
        let limit = available.min(128 * 1024);
        if entry.size() > limit as u64 {
            return Err(INVALID);
        }
        let mut text = String::new();
        entry
            .take(limit as u64 + 1)
            .read_to_string(&mut text)
            .map_err(|_| INVALID)?;
        if text.len() > limit {
            return Err(INVALID);
        }
        available -= text.len();
        // An archive is a batch of INI profiles. Do not follow links or
        // recursively decode compressed containers found in its entries.
        let ini = formats::trim(&text)
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with(['#', ';']));
        if !ini.is_some_and(|v| {
            v.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("[Interface]")
        }) {
            skipped.invalid += 1;
            continue;
        }
        match wireguard::document(&text) {
            Some(Ok(mut payload)) => {
                let node = payload.nodes.pop().ok_or(INVALID)?;
                if nodes.contains(&node) {
                    skipped.duplicates += 1;
                } else {
                    nodes.push(node);
                }
            }
            Some(Err("wireguard_option" | "wireguard_peer")) => skipped.unsupported += 1,
            _ => skipped.invalid += 1,
        }
    }
    if nodes.is_empty() {
        return Err(INVALID);
    }
    let name = if nodes.iter().all(|n| n.get("amnezia").is_some()) {
        "AmneziaWG"
    } else {
        "WireGuard"
    };
    let raw = if nodes.len() == 1 {
        Some(wireguard::raw_config(&nodes[0])?)
    } else {
        None
    };
    let total = skipped.total();
    Ok(Payload {
        kind: "config".into(),
        nodes,
        raw,
        metadata: Metadata {
            title: Some(name.into()),
            skipped: (total > 0).then_some(total),
            skip_reasons: (total > 0).then_some(skipped),
            ..Default::default()
        },
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::io::Write;
    fn pack(files: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(data.as_bytes()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }
    #[test]
    fn bounded_zip_keeps_distinct_choices_without_leaking_names_or_reading_paths() {
        let first = format!(
            "[Interface]\nAddress=10.4.0.2/32\nPrivateKey={}\n[Peer]\nPublicKey={}\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0",
            STANDARD.encode([1; 32]),
            STANDARD.encode([2; 32])
        );
        let second = first
            .replace("51820", "51821")
            .replace("[Peer]", "Jc=2\nJmin=4\nJmax=10\n[Peer]");
        let packed = pack(&[
            ("secret.conf", &first),
            ("folder/second.CONF", &second),
            ("other.conf", &first),
            ("unknown.conf", "invalid"),
            ("readme.txt", "ignored"),
        ]);
        let payload = configs(&packed).unwrap();
        assert_eq!(payload.nodes.len(), 2);
        assert_eq!(payload.metadata.skipped, Some(2));
        let reasons = payload.metadata.skip_reasons.unwrap();
        assert_eq!((reasons.duplicates, reasons.invalid), (1, 1));
        let shown = serde_json::to_string(&payload.describe("id".into())).unwrap();
        assert!(
            !shown.contains("secret") && !shown.contains("192.0.2.") && shown.contains("AmneziaWG")
        );
        let text = formats::export(&payload).unwrap();
        assert!(formats::document(&text).unwrap().nodes == payload.nodes);
        for bad in [
            pack(&[("../outside.conf", &first)]),
            pack(&[("big.conf", &"x".repeat(150_000))]),
            pack(&[("file.conf", "https://unit.test/feed")]),
            vec![0; 64],
        ] {
            assert!(configs(&bad).is_err());
        }
    }
}
