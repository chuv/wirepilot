//! An explicit paste, file or clipboard read produces an offline preview.
//! The one-shot handle pins the exact selection, even if the clipboard changes.
use super::{INVALID, MAX_DOCUMENT, MAX_LINK, Payload, Result, Stored, clipboard, formats};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io::Cursor, sync::Mutex, time::Instant};

struct Preview {
    id: String,
    created: Instant,
    payload: Payload,
}

static PREVIEW: Mutex<Option<Preview>> = Mutex::new(None);

pub fn inspect(text: Option<String>, png: Option<String>) -> Result<Stored> {
    let text = match (text, png) {
        (None, None) => clipboard::one_link()?,
        (Some(text), None) => text,
        (None, Some(data)) if data.len() <= MAX_DOCUMENT.div_ceil(3) * 4 => {
            qr_text(&STANDARD.decode(data).map_err(|_| "invalid_qr")?)?
        }
        _ => return Err(INVALID),
    };
    preview(Payload::input_with(&text, for_review)?)
}

// Only an explicit preview may offer a separate plaintext review. A scan
// of an installed profile still uses the normal protected parser.
fn for_review(text: &str) -> Result<Payload> {
    match Payload::parse(text) {
        Ok(payload) => Ok(payload),
        Err(error @ (super::UNSUPPORTED | INVALID)) => {
            let raw = formats::trim(text);
            if raw.contains(['\n', '\r'])
                && raw.split(['\n', '\r']).any(|line| {
                    line.trim_start()
                        .get(..8)
                        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
                })
            {
                return Err("separate_subscriptions");
            }
            let mut plain = formats::plain_document(text).map_err(|_| error)?;
            if super::single_vless(raw) {
                plain.kind = "vless".into();
                plain.link = Some(raw.into());
            }
            Ok(plain)
        }
        Err(error) => Err(error),
    }
}

pub fn inspect_zip(data: String) -> Result<Stored> {
    if data.len() > MAX_DOCUMENT.div_ceil(3) * 4 {
        return Err("invalid_archive");
    }
    let bytes = STANDARD.decode(data).map_err(|_| "invalid_archive")?;
    preview(super::archive::configs(&bytes)?)
}

pub(super) fn preview(payload: Payload) -> Result<Stored> {
    let id = format!("preview:{}", uuid::Uuid::new_v4());
    let stored = payload.describe(id.clone());
    *PREVIEW.lock().map_err(|_| INVALID)? = Some(Preview {
        id,
        created: Instant::now(),
        payload,
    });
    Ok(stored)
}

pub(super) fn take(id: &str) -> Result<Payload> {
    let mut slot = PREVIEW.lock().map_err(|_| INVALID)?;
    slot.take_if(|p| p.id == id)
        .filter(|p| p.created.elapsed().as_secs() < 600)
        .map(|p| p.payload)
        .ok_or("source_missing")
}

pub fn discard(id: &str) {
    let _ = take(id);
}

pub(super) fn qr_text(bytes: &[u8]) -> Result<String> {
    const ERROR: &str = "invalid_qr";
    if bytes.len() > MAX_DOCUMENT {
        return Err(ERROR);
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    decoder.set_limits(png::Limits {
        bytes: 32 * 1024 * 1024,
    });
    let mut reader = decoder.read_info().map_err(|_| ERROR)?;
    let info = reader.info();
    if info.width > 2048 || info.height > 2048 || info.animation_control.is_some() {
        return Err(ERROR);
    }
    let mut data = vec![0; reader.output_buffer_size().ok_or(ERROR)?];
    let frame = reader.next_frame(&mut data).map_err(|_| ERROR)?;
    let count = frame.color_type.samples();
    let gray: Vec<_> = data[..frame.buffer_size()]
        .chunks_exact(count)
        .map(|p| {
            let luma = if count < 3 {
                p[0] as u32
            } else {
                (299 * p[0] as u32 + 587 * p[1] as u32 + 114 * p[2] as u32) / 1000
            };
            let alpha = if count == 2 || count == 4 {
                p[count - 1] as u32
            } else {
                255
            };
            (255 - (255 - luma) * alpha / 255) as u8
        })
        .collect();
    let mut scanner = quircs::Quirc::default();
    let mut codes = scanner.identify(frame.width as usize, frame.height as usize, &gray);
    let code = codes.next().ok_or(ERROR)?.map_err(|_| ERROR)?;
    if codes.next().is_some() {
        return Err(ERROR);
    }
    String::from_utf8(code.decode().map_err(|_| ERROR)?.payload).map_err(|_| ERROR)
}

// Decode only the envelope. A literal URI retains its own escapes, plus
// signs and query order. Never pass the result through another envelope.
fn inner_uri(value: &str) -> Result<String> {
    let inner = if value.contains("://") {
        value.to_owned()
    } else {
        super::share::unescape(value)?
    };
    if inner.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(inner)
}

fn remote_profile(input: &str) -> Result<Payload> {
    let (outer, _) = input.split_once('#').unwrap_or((input, ""));
    let (_, query) = outer.split_once('?').ok_or(INVALID)?;
    let mut url = None;
    let mut name = None;
    for pair in query.split('&').filter(|v| !v.is_empty()) {
        let (key, value) = pair.split_once('=').ok_or(INVALID)?;
        match key {
            "url" if url.is_none() => url = Some(inner_uri(value)?),
            "name" if name.is_none() => {
                name = Some(super::share::unescape(&value.replace('+', " "))?)
            }
            _ => return Err(INVALID),
        }
    }
    let url = url.ok_or(INVALID)?;
    if !url.to_ascii_lowercase().starts_with("https://") {
        return Err(INVALID);
    }
    let mut payload = Payload::parse(&url)?;
    payload.metadata.title = name
        .as_deref()
        .and_then(super::labels::title)
        .or_else(|| super::labels::title(&super::link_label(input)))
        .or(payload.metadata.title);
    Ok(payload)
}

impl Payload {
    pub(super) fn input(text: &str) -> Result<Self> {
        Self::input_with(text, Self::parse)
    }

    fn input_with(text: &str, parse: impl FnOnce(&str) -> Result<Self>) -> Result<Self> {
        if text.len() > MAX_DOCUMENT || text.contains('\0') {
            return Err(INVALID);
        }
        let input = formats::trim(text);
        if input
            .lines()
            .take(32)
            .any(|s| matches!(s.trim(), "client" | "dev tun"))
        {
            return Err("vpn_profile");
        }
        if input.len() > MAX_LINK || input.contains(['\r', '\n']) {
            return parse(text);
        }
        let lower = input.to_ascii_lowercase();
        if ["happ://crypt", "incy://crypt", "v2raytun://crypt"]
            .iter()
            .any(|p| lower.starts_with(p))
        {
            return Err("protected_link");
        }
        if lower.starts_with("ssconf://") {
            return Self::parse(&format!("https://{}", &input["ssconf://".len()..]));
        }
        if [
            "clash://install-config?",
            "hiddify://install-sub?",
            "hiddify://install-config?",
            "v2ray://install-config?",
            "sing-box://import-remote-profile?",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
        {
            return remote_profile(input);
        }
        for prefix in [
            "happ://add/",
            "incy://add/",
            "incy://import/",
            "v2raytun://import/",
            "hiddify://import/",
        ] {
            if !lower.starts_with(prefix) {
                continue;
            }
            let inner = inner_uri(&input[prefix.len()..])?;
            if !inner.contains("://") {
                if prefix == "incy://import/" {
                    // This form carries a Base64 WireGuard client config.
                    // A Base64 URL must never initiate a download.
                    return super::wireguard::encoded_client(&inner);
                }
                return Err(INVALID);
            }
            return parse(&inner);
        }
        parse(text)
    }
}
