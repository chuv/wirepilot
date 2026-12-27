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
    let payload = match Payload::input(&text) {
        Ok(payload) => payload,
        Err(error @ (super::UNSUPPORTED | INVALID)) => {
            let raw = formats::trim(&text);
            if raw.contains(['\n', '\r'])
                && raw.split(['\n', '\r']).any(|line| {
                    line.trim_start()
                        .get(..8)
                        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
                })
            {
                return Err("separate_subscriptions");
            }
            let mut plain = formats::plain_document(&text).map_err(|_| error)?;
            if super::single_vless(raw) {
                plain.kind = "vless".into();
                plain.link = Some(raw.into());
            }
            plain
        }
        Err(error) => return Err(error),
    };
    preview(payload)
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

impl Payload {
    pub(super) fn input(text: &str) -> Result<Self> {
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
            return Self::parse(text);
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
        if lower.starts_with("clash://install-config?") {
            let outer = url::Url::parse(input).map_err(|_| INVALID)?;
            let mut url = None;
            let mut name = None;
            for (key, value) in outer.query_pairs() {
                match key.as_ref() {
                    "url" if url.is_none() => url = Some(value),
                    "name" => name = super::labels::title(&value),
                    _ => return Err(INVALID),
                }
            }
            let url = url.ok_or(INVALID)?;
            if !url.to_ascii_lowercase().starts_with("https://") {
                return Err(INVALID);
            }
            let mut payload = Self::parse(&url)?;
            payload.metadata.title = name.or(payload.metadata.title);
            return Ok(payload);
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
            let value = &input[prefix.len()..];
            // A plain nested URI keeps all of its escapes and query order.
            let decoded;
            let inner = if value.contains("://") {
                value
            } else {
                decoded = percent_encoding::percent_decode_str(value)
                    .decode_utf8()
                    .map_err(|_| INVALID)?;
                &decoded
            };
            if !inner.contains("://") || inner.chars().any(char::is_control) {
                return Err(INVALID);
            }
            return Self::parse(inner);
        }
        Self::parse(text)
    }
}
