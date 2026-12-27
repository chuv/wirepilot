// Render a minimal, format-independent preview. A skipped row retains its place
// so the editor can explain why subsequent fallbacks need a manual review.
use super::{Client, Import, Result};
use serde::Serialize;

pub(super) const INVALID: &str = "invalid_rules";
pub(super) const MAX_ROWS: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Protocol {
    Tcp,
    Udp,
    Both,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Row {
    Rule {
        apps: String,
        enabled: bool,
        protocol: Protocol,
        direct: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        partial: Option<&'static str>,
    },
    Skipped {
        skip: &'static str,
        harmless: bool,
    },
}

pub(super) fn skip(code: &'static str) -> Row {
    Row::Skipped {
        skip: code,
        harmless: matches!(code, "default" | "loopback"),
    }
}

pub(super) fn selectors(
    apps: &str,
    enabled: bool,
    protocol: Protocol,
    direct: bool,
    xml: bool,
    mac: bool,
) -> Row {
    // Match the exact path/name subset handled by parseRules.ts. Never hand a
    // raw Applications value to JS, even when it contains mixed input.
    let mut paths = Vec::new();
    let mut partial = None;
    for (index, token) in apps.split(|c| c == ';' || (!xml && c == ',')).enumerate() {
        if index >= MAX_ROWS {
            return skip("wildcard");
        }
        let text = token.trim();
        if text.is_empty() {
            continue;
        }
        let path = text
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(text);
        // A delimiter inside a quoted path cannot start an independent
        // selector. ProxyBridge on Mac takes quotes literally.
        if path.contains('"') || (mac && !xml && path != text) {
            return skip("wildcard");
        }
        let bundle = mac && !xml && path.ends_with(".app/*") && path.starts_with('/');
        if !bundle
            && (path.contains(['*', '?'])
                || (mac && path.starts_with('/') && path.ends_with(".app")))
        {
            partial = Some("wildcard");
            continue;
        }
        if mac {
            // Do not probe a path from an imported profile. Resolve names and
            // bundle identifiers only against a local catalogue at preview time.
            let plain = if bundle {
                &path[..path.len() - 2]
            } else {
                path
            };
            if plain.len() > 1023
                || plain.contains(['*', '?', ',', ';', '\\', '"', ':', '=', '|'])
                || plain.chars().any(char::is_control)
                || plain.trim() != plain
                || plain
                    .strip_prefix('/')
                    .unwrap_or(plain)
                    .split('/')
                    .any(|p| p.is_empty() || matches!(p, "." | ".."))
                || (!plain.starts_with('/')
                    && (plain.contains('/') || plain.to_ascii_lowercase().ends_with(".exe")))
            {
                return skip("wildcard");
            }
            paths.push(plain);
            continue;
        }
        let body = if let Some((drive, body)) = path.split_once(":\\") {
            if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
                return skip("wildcard");
            }
            body
        } else if path.contains('\\') {
            return skip("wildcard");
        } else {
            path
        };
        if path.encode_utf16().count() > 259
            || !body.to_ascii_lowercase().ends_with(".exe")
            || !body
                .chars()
                .all(|c| c.is_alphabetic() || c.is_ascii_digit() || " +()._\\-".contains(c))
            || body
                .split('\\')
                .any(|p| p.is_empty() || p.ends_with([' ', '.']))
        {
            return skip("wildcard");
        }
        paths.push(path)
    }
    if paths.is_empty() {
        return skip("wildcard");
    }
    Row::Rule {
        apps: paths.join(";"),
        enabled,
        protocol,
        direct,
        partial,
    }
}

pub(super) fn parse(client: Client, bytes: &[u8], mac: bool) -> Result<Import> {
    let utf16;
    let text = if let Some(body) = bytes.strip_prefix(&[0xff, 0xfe]) {
        if !body.len().is_multiple_of(2) {
            return Err(INVALID);
        }
        let units: Vec<_> = body
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        utf16 = String::from_utf16(&units).map_err(|_| INVALID)?;
        utf16.as_str()
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| INVALID)?
            .trim_start_matches('\u{feff}')
    }
    .trim();
    let rows = match client {
        Client::ProxyBridge => super::bridge::parse(text, mac)?,
        Client::Proxifier => super::proxifier::parse(text, mac)?,
    };
    let mut total = 0;
    for row in &rows {
        total += match row {
            Row::Rule { apps, .. } => apps.split(';').count(),
            Row::Skipped { .. } => 1,
        };
        if total > MAX_ROWS {
            return Err(INVALID);
        }
    }
    Ok(Import { client, rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_masks_require_review_and_only_explicit_mac_bundles_cover_helpers() {
        for (mac, apps, expected) in [
            (false, "editor.exe; Helper*.exe", "editor.exe"),
            (true, "org.example.Main; Helper*", "org.example.Main"),
        ] {
            assert!(matches!(selectors(apps,true,Protocol::Tcp,false,true,mac),
                Row::Rule{apps,partial:Some("wildcard"),..} if apps==expected));
        }
        for bad in [
            "/Applications/App.app",
            "\"/Applications/App.app/*\"",
            "/Applications/*.app/*",
        ] {
            assert!(matches!(
                selectors(bad, true, Protocol::Tcp, false, false, true),
                Row::Skipped { .. }
            ));
        }
    }
}
