//! Certificate-only AnyConnect aggregate authentication. Rust owns the
//! bounded XML conversation. Apple handles TLS and the selected private key.
//! Neither raw messages nor the resulting session are Tauri commands.
use crate::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use quick_xml::{Reader, events::Event};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

const FAILED: &str = "oc_failed";
const TRUST: &str = "oc_trust";
const INTERACTION: &str = "oc_interaction";
const MAX_REPLY: usize = 256 * 1024;
// OpenConnect 9.21 reads at most 4096 bytes including the webvpn= prefix.
const MAX_COOKIE: usize = 4096 - "webvpn=".len();
type Report = fn(&'static str, &'static str);

#[derive(Deserialize)]
struct Message {
    #[serde(rename = "@type", default)]
    kind: String,
    #[serde(rename = "session-token")]
    token: Option<String>,
    auth: Option<Auth>,
}

#[derive(Deserialize)]
struct Auth {
    #[serde(rename = "@id", default)]
    id: String,
    form: Option<Form>,
}

#[derive(Deserialize)]
struct Form {
    #[serde(rename = "@action", default)]
    action: String,
    #[serde(rename = "@method", default)]
    method: String,
    select: Option<Select>,
}

#[derive(Deserialize)]
struct Select {
    #[serde(rename = "@name")]
    name: String,
    #[serde(rename = "option", default)]
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    #[serde(rename = "@value")]
    value: Option<String>,
    #[serde(rename = "@noaaa", default)]
    no_aaa: String,
    #[serde(rename = "$text", default)]
    label: String,
}

enum Step {
    RetryCertificate,
    Group(String, String),
    Complete(Option<String>),
}

fn request(gateway: &str, group: &str, opaque: Option<&str>) -> Result<String> {
    if !super::cli::valid_gateway(gateway, group) {
        return Err("oc_profile");
    }
    let (kind, fields) = match opaque {
        None => (
            "init",
            format!("<group-access>https://{gateway}/</group-access>"),
        ),
        Some(fragment) => ("auth-reply", format!("{fragment}<auth/>")),
    };
    let selection = if group.is_empty() {
        String::new()
    } else {
        format!("<group-select>{group}</group-select>")
    };
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="{kind}" aggregate-auth-version="2"><version who="vpn">v9.21</version><device-id>mac-intel</device-id><capabilities/>{fields}{selection}</config-auth>"#
    ))
}

fn inspect(gateway: &str, group: &str, body: &[u8], report: Report) -> Result<Step> {
    let reject = |detail| {
        report("xml", detail);
        FAILED
    };
    let prompt = |detail| {
        report("xml", detail);
        INTERACTION
    };
    if body.len() > MAX_REPLY {
        return Err(reject("oversize"));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| reject("encoding"))?
        .trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    let mut depth = 0usize;
    let mut root = false;
    let mut cert = false;
    let mut authenticated = false;
    let mut fields = false;
    let mut opaque = None;
    let mut start = None;
    let mut remaining = 8192usize;
    loop {
        remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| reject("too_many_nodes"))?;
        let pos = reader.buffer_position() as usize;
        match reader.read_event().map_err(|_| reject("syntax"))? {
            Event::Start(tag) => {
                if depth == 0 {
                    if root || tag.name().as_ref() != b"config-auth" {
                        return Err(reject("wrong_root"));
                    }
                    root = true;
                }
                match tag.name().as_ref() {
                    b"opaque" if depth == 1 => {
                        if opaque.is_some() {
                            return Err(reject("duplicate_opaque"));
                        }
                        start = Some(pos);
                    }
                    b"client-cert-request" if depth == 1 => cert = true,
                    b"cert-authenticated" if depth == 1 => {
                        authenticated = true;
                        report("xml", "cert_accepted");
                    }
                    b"error" => {
                        let error = reader
                            .read_text(tag.name())
                            .map_err(|_| reject("error_tag"))?;
                        if error
                            .trim()
                            .eq_ignore_ascii_case("Certificate Validation Failure")
                        {
                            report("xml", "cert_rejected");
                            return Err("oc_certificate");
                        }
                        return Err(reject("gateway_error"));
                    }
                    b"multiple-client-cert-request" => return Err(prompt("multiple_cert")),
                    b"host-scan" | b"csd" | b"multiple-cert" | b"sso-v2-login" | b"sso-login"
                    | b"secondary-auth" => return Err(prompt("interactive_method")),
                    b"input" => {
                        let field = tag
                            .try_get_attribute("type")
                            .map_err(|_| reject("input"))?
                            .ok_or_else(|| prompt("input_kind"))?;
                        match field.value.as_ref() {
                            b"hidden" | b"submit" => {}
                            b"text" | b"password" => fields = true,
                            _ => return Err(prompt("input_kind")),
                        }
                    }
                    _ => {}
                }
                depth += 1;
                if depth > 24 {
                    return Err(reject("depth"));
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or_else(|| reject("syntax"))?;
                if depth == 1
                    && let Some(from) = start.take()
                {
                    opaque = Some(&text[from..reader.buffer_position() as usize]);
                }
            }
            Event::DocType(_) => return Err(reject("doctype")),
            Event::PI(_) => return Err(reject("instruction")),
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 || !root {
        return Err(reject("incomplete"));
    }
    let msg: Message = quick_xml::de::from_str(text).map_err(|_| reject("schema"))?;
    if cert && !authenticated {
        return if msg.token.is_none() && msg.kind != "complete" {
            report("xml", "cert_requested");
            Ok(Step::RetryCertificate)
        } else {
            Err(reject("unexpected_cert"))
        };
    }
    let auth = msg.auth.ok_or_else(|| reject("no_auth"))?;
    if msg.kind == "complete" && auth.id == "success" && auth.form.is_none() && !fields {
        report("xml", "complete");
        return Ok(Step::Complete(msg.token));
    }
    if msg.kind != "auth-request" || msg.token.is_some() || auth.id != "main" {
        return Err(prompt("unexpected_form"));
    }
    let form = auth.form.ok_or_else(|| prompt("no_form"))?;
    let select = form
        .select
        .ok_or_else(|| prompt(if fields { "credentials" } else { "no_select" }))?;
    if select.name != "group_list"
        || group.is_empty()
        || select.choices.len() > 256
        || (!form.method.is_empty() && !form.method.eq_ignore_ascii_case("post"))
    {
        return Err(prompt("unsupported_select"));
    }
    let mut matches = select
        .choices
        .iter()
        .filter(|o| o.value.as_deref() == Some(group) || o.label == group);
    let choice = matches.next().ok_or_else(|| prompt("group_missing"))?;
    let selected = choice.value.as_deref().unwrap_or(&choice.label);
    if matches.next().is_some() || selected.is_empty() {
        return Err(prompt("group_unresolved"));
    }
    // Secure Client can expose shared username/password fields even when
    // a specific group has explicitly disabled AAA. Never send these fields.
    if fields && choice.no_aaa != "1" {
        return Err(prompt("credentials"));
    }
    let origin = Url::parse(&format!("https://{gateway}/")).map_err(|_| reject("origin"))?;
    let action = origin.join(&form.action).map_err(|_| reject("action"))?;
    if action.origin() != origin.origin()
        || !action.username().is_empty()
        || action.password().is_some()
        || action.fragment().is_some()
        || action.as_str().len() > 2048
        || action.path().starts_with("//")
    {
        report("xml", "foreign_action");
        return Err(TRUST);
    }
    let path = action[url::Position::BeforePath..].to_string();
    report("xml", "group_selected");
    Ok(Step::Group(
        path,
        request(gateway, selected, Some(opaque.unwrap_or("")))?,
    ))
}

fn cookie(xml: Option<&str>, header: Option<&str>) -> Result<String> {
    if matches!((xml, header), (Some(a), Some(b)) if a != b) {
        return Err(FAILED);
    }
    let token = xml.or(header).ok_or(FAILED)?;
    if token.is_empty()
        || token.len() > MAX_COOKIE
        || !token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"\\,;".contains(&b))
    {
        return Err(FAILED);
    }
    Ok(format!("webvpn={token}"))
}

// Only used after SecTrust evaluation. Hash the exact DER-encoded
// SubjectPublicKeyInfo (including its algorithm), not raw key bytes.
fn der<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8]> {
    let source = *input;
    if source.first() != Some(&tag) {
        return Err(TRUST);
    }
    let len = *source.get(1).ok_or(TRUST)?;
    let (start, size) = if len < 128 {
        (2, usize::from(len))
    } else {
        let count = usize::from(len & 127);
        if !(1..=3).contains(&count) || source.get(2) == Some(&0) {
            return Err(TRUST);
        }
        let bytes = source.get(2..2 + count).ok_or(TRUST)?;
        let size = bytes.iter().fold(0usize, |n, b| n * 256 + usize::from(*b));
        if size < 128 {
            return Err(TRUST);
        }
        (2 + count, size)
    };
    let field = source.get(start..start + size).ok_or(TRUST)?;
    *input = &source[start + size..];
    Ok(field)
}

fn public_key_pin(mut leaf: &[u8]) -> Result<String> {
    let mut certificate = der(&mut leaf, 0x30)?;
    if !leaf.is_empty() {
        return Err(TRUST);
    }
    let mut tbs = der(&mut certificate, 0x30)?;
    if tbs.first() == Some(&0xa0) {
        der(&mut tbs, 0xa0)?;
    } // optional version
    der(&mut tbs, 0x02)?; // serial
    for _ in 0..4 {
        der(&mut tbs, 0x30)?;
    } // algorithm, issuer, validity, subject
    let start = tbs;
    let mut key = der(&mut tbs, 0x30)?;
    der(&mut key, 0x30)?;
    if der(&mut key, 0x03)?.len() < 2 || !key.is_empty() {
        return Err(TRUST);
    }
    let hash = Sha256::digest(&start[..start.len() - tbs.len()]);
    Ok(format!("pin-sha256:{}", STANDARD.encode(hash)))
}

// Only fixed categories cross into the user-visible log. Keep transport
// failures separate from trust and client identity failures.
fn checked(n: i32, capacity: usize, report: Report) -> Result<usize> {
    let (stage, detail, code) = match n {
        n if n > 0 && n as usize <= capacity => return Ok(n as usize),
        -2 => ("tls", "trust", TRUST),
        -3 => ("client", "not_used", "oc_certificate"),
        -4 => ("http", "challenge", INTERACTION),
        -5 => ("transport", "timeout", "oc_gateway_timeout"),
        -6 => ("transport", "dns", "oc_dns"),
        -7 => ("transport", "connect", "oc_tcp"),
        -8 => ("transport", "connection_lost", "oc_reset"),
        -9 => ("tls", "handshake", "oc_tls"),
        -10 => ("tls", "client_rejected", "oc_certificate"),
        -11 => ("tls", "client_required", "oc_certificate"),
        -12 => ("tls", "client_before_trust", "oc_certificate"),
        -13 => ("tls", "client_repeated", "oc_certificate"),
        -14 => ("tls", "leaf_changed", TRUST),
        -15 => ("tls", "origin", TRUST),
        -16 => ("http", "redirect", TRUST),
        -17 => ("http", "oversize", FAILED),
        -18 => ("tls", "missing_leaf", TRUST),
        -19 => ("http", "empty", FAILED),
        -20 => ("cookie", "ambiguous", FAILED),
        -21 => ("cookie", "oversize", FAILED),
        -22 => ("http", "unexpected_status", FAILED),
        -23 => ("http", "invalid_response", FAILED),
        -24 => ("transport", "cancelled", FAILED),
        -25 => ("tls", "certificate_time", "oc_cert_time"),
        -400 => ("http", "bad_request", FAILED),
        -401 => ("http", "unauthorized", FAILED),
        -403 => ("http", "forbidden", FAILED),
        -404 => ("http", "not_found", FAILED),
        -429 => ("http", "rate_limited", FAILED),
        -500 => ("http", "server_error", FAILED),
        _ => ("transport", "failed", FAILED),
    };
    report(stage, detail);
    Err(code)
}

#[cfg(target_os = "macos")]
pub(crate) use native::{authenticate, identities, pick_identity};

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::ffi::{CString, c_char, c_void};

    const CERT: &str = "oc_certificate";

    unsafe extern "C" {
        fn wp_oc_identities(out: *mut u8, capacity: usize) -> i32;
        fn wp_oc_pick_identity(titles: *const u8, count: usize, russian: i32) -> i32;
        fn wp_oc_login(host: *const c_char, id: *const c_char) -> *mut c_void;
        fn wp_oc_post(
            handle: *mut c_void,
            path: *const c_char,
            body: *const u8,
            count: usize,
            out: *mut u8,
            capacity: usize,
            flags: *mut u32,
        ) -> i32;
        fn wp_oc_result(
            handle: *mut c_void,
            leaf: *mut u8,
            capacity: usize,
            token: *mut u8,
            limit: usize,
        ) -> i32;
        fn wp_oc_close(handle: *mut c_void);
    }

    struct Login(*mut c_void, Report);

    impl Drop for Login {
        fn drop(&mut self) {
            // SAFETY: exactly balances wp_oc_login's retained Swift object.
            unsafe { wp_oc_close(self.0) };
        }
    }

    pub(crate) fn identities() -> Result<Vec<(String, String)>> {
        let mut bytes = vec![0; MAX_REPLY];
        // SAFETY: Swift copies at most capacity bytes in this call.
        let n = unsafe { wp_oc_identities(bytes.as_mut_ptr(), bytes.len()) };
        let n = checked(n, bytes.len(), |_, _| {}).map_err(|_| CERT)?;
        serde_json::from_slice(&bytes[..n]).map_err(|_| CERT)
    }

    pub(crate) fn pick_identity(titles: &[String]) -> Result<usize> {
        let bytes = serde_json::to_vec(titles).map_err(|_| CERT)?;
        let russian = i32::from(crate::locale::current() == crate::locale::Language::Ru);
        // SAFETY: Swift decodes the whole slice synchronously before opening
        // AppKit. No borrowed pointers escape. Menu item zero is a placeholder.
        match unsafe { wp_oc_pick_identity(bytes.as_ptr(), bytes.len(), russian) } {
            0 => Err("oc_cancelled"),
            n if n > 0 && n as usize <= titles.len() => Ok(n as usize - 1),
            _ => Err(CERT),
        }
    }

    impl Login {
        fn complete(&self, token: Option<String>) -> Result<(String, String)> {
            let mut cert = vec![0; 65536];
            let mut header = vec![0; MAX_COOKIE + 1];
            // SAFETY: Swift checks both capacities and leaves a terminating
            // zero in header. No pointers survive the synchronous call.
            let n = unsafe {
                wp_oc_result(
                    self.0,
                    cert.as_mut_ptr(),
                    cert.len(),
                    header.as_mut_ptr(),
                    header.len(),
                )
            };
            let report = self.1;
            let n = checked(n, cert.len(), report)?;
            let pin = public_key_pin(&cert[..n]).inspect_err(|_| report("pin", "invalid_spki"))?;
            report("pin", "ready");
            let length = header.iter().position(|v| *v == 0).ok_or(FAILED)?;
            let value = std::str::from_utf8(&header[..length]).map_err(|_| FAILED)?;
            let origin = match (token.as_deref(), value) {
                (Some(_), "") => "xml_only",
                (None, "") => "missing",
                (None, _) => "http_only",
                (Some(t), v) if t == v => "both",
                _ => "conflict",
            };
            report("cookie", origin);
            let result = cookie(token.as_deref(), (!value.is_empty()).then_some(value));
            header.fill(0);
            report(
                "cookie",
                if result.is_ok() {
                    "accepted"
                } else {
                    "refused"
                },
            );
            Ok((result?, pin))
        }

        fn run(&self, gateway: &str, group: &str, init: String) -> Result<(String, String)> {
            let mut path = String::from("/");
            let mut body = init;
            let mut output = vec![0; MAX_REPLY];
            let mut retried = false;
            let mut replied = false;
            let report = self.1;
            for _ in 0..3 {
                report(
                    "post",
                    if replied {
                        "group"
                    } else if retried {
                        "cert_retry"
                    } else {
                        "init"
                    },
                );
                let action = CString::new(path.as_str()).map_err(|_| FAILED)?;
                let mut flags = 0;
                // SAFETY: the live handle is used sequentially. Swift copies
                // the body before starting work and never retains the buffers.
                let n = unsafe {
                    wp_oc_post(
                        self.0,
                        action.as_ptr(),
                        body.as_ptr(),
                        body.len(),
                        output.as_mut_ptr(),
                        output.len(),
                        &mut flags,
                    )
                };
                report(
                    "server",
                    if flags & 1 != 0 {
                        "trusted"
                    } else {
                        "unconfirmed"
                    },
                );
                report(
                    "client",
                    match flags & 6 {
                        6 => "provided",
                        2 => "requested",
                        _ => "not_requested",
                    },
                );
                let n = checked(n, output.len(), report)?;
                report("http", "ok");
                let step = inspect(gateway, group, &output[..n], report);
                output[..n].fill(0);
                match step? {
                    Step::Complete(token) => return self.complete(token),
                    Step::RetryCertificate if !retried && !replied => retried = true,
                    Step::Group(action, reply) if !replied => {
                        path = action;
                        body = reply;
                        replied = true;
                    }
                    _ => {
                        report("xml", "repeated_challenge");
                        return Err(INTERACTION);
                    }
                }
            }
            Err(FAILED)
        }
    }

    fn login(gateway: &str, group: &str, id: &str, report: Report) -> Result<(String, String)> {
        let body = request(gateway, group, None)?;
        let host = CString::new(gateway).map_err(|_| FAILED)?;
        let id = CString::new(id).map_err(|_| CERT)?;
        // SAFETY: all input buffers live through the synchronous identity
        // selection. Swift returns a retained object or null on error.
        let handle = unsafe { wp_oc_login(host.as_ptr(), id.as_ptr()) };
        if handle.is_null() {
            report("identity", "unavailable");
            return Err(CERT);
        }
        let login = Login(handle, report);
        report("identity", "ready");
        login.run(gateway, group, body)
    }

    pub(crate) fn authenticate(gateway: &str, group: &str, id: &str) -> Result<(String, String)> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CERT);
        }
        login(gateway, group, &id.to_ascii_lowercase(), |_, _| {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(gateway: &str, group: &str, body: &[u8]) -> Result<Step> {
        inspect(gateway, group, body, |_, _| {})
    }

    const HOST: &str = "vpn.example.test";
    const GROUP: &str = r#"<config-auth client="vpn" type="auth-request">
        <opaque><tunnel-group>example</tunnel-group></opaque>
        <auth id="main"><form action="/auth" method="post">
        <select name="group_list"><option value="A">Alpha</option><option value="B">Beta</option></select>
        <input type="submit" name="Login"/></form></auth></config-auth>"#;

    #[test]
    fn a_single_named_group_is_bound_to_the_initial_host() {
        let init = request(HOST, "Beta", None).unwrap();
        assert!(init.contains("<group-access>https://vpn.example.test/</group-access>"));
        assert!(init.contains("<device-id>mac-intel</device-id><capabilities/>"));
        assert!(init.contains("<group-select>Beta</group-select>"));
        assert!(request("https://vpn.example.test", "", None).is_err());
        assert!(request(HOST, "bad<group>", None).is_err());
        let Step::Group(action, reply) = answer(HOST, "Beta", GROUP.as_bytes()).unwrap() else {
            panic!()
        };
        assert_eq!(action, "/auth");
        assert!(reply.contains("<opaque><tunnel-group>example</tunnel-group></opaque>"));
        assert!(reply.contains("<group-select>B</group-select>"));
        for action in [
            "https://other.example.test/",
            "//other.example.test/",
            "http://vpn.example.test/",
            "https://user@vpn.example.test/",
        ] {
            assert_eq!(
                answer(
                    HOST,
                    "B",
                    GROUP.replace("/auth\"", &format!("{action}\"")).as_bytes()
                )
                .err(),
                Some(TRUST)
            );
        }
        assert!(answer(HOST, "Default", GROUP.as_bytes()).is_err());
        assert!(answer(HOST, "Beta", GROUP.replace("Alpha", "Beta").as_bytes()).is_err());
    }

    #[test]
    fn shared_credentials_fields_require_an_explicit_noaaa_group() {
        let form = GROUP
            .replace("type=\"submit\"", "type=\"password\"")
            .replace("value=\"B\"", "noaaa=\"1\"");
        let Step::Group(_, request) = answer(HOST, "Beta", form.as_bytes()).unwrap() else {
            panic!()
        };
        assert!(request.contains("<group-select>Beta</group-select>"));
        assert!(!request.contains("password"));
        assert_eq!(
            answer(HOST, "Alpha", form.as_bytes()).err(),
            Some(INTERACTION)
        );
    }

    #[test]
    fn diagnostic_codes_are_projected_before_the_test_callback() {
        assert_eq!(checked(2, 2, |_, _| panic!()), Ok(2));
        for (code, status) in [
            (-2, TRUST),
            (-5, "oc_gateway_timeout"),
            (-6, "oc_dns"),
            (-7, "oc_tcp"),
            (-8, "oc_reset"),
            (-9, "oc_tls"),
            (-25, "oc_cert_time"),
        ] {
            assert_eq!(checked(code, 0, |_, _| {}), Err(status));
        }
        assert_eq!(
            checked(-10, 0, |stage, detail| {
                assert_eq!((stage, detail), ("tls", "client_rejected"))
            }),
            Err("oc_certificate")
        );
        assert_eq!(
            checked(-111222, 0, |stage, detail| {
                assert_eq!((stage, detail), ("transport", "failed"))
            }),
            Err(FAILED)
        );
        let rejected = b"<config-auth><auth id=\"failure\"><error>private information</error></auth></config-auth>";
        assert_eq!(
            inspect(HOST, "", rejected, |stage, detail| {
                assert_eq!((stage, detail), ("xml", "gateway_error"))
            })
            .err(),
            Some(FAILED)
        );
    }

    #[test]
    fn only_a_confirmed_success_yields_one_cookie() {
        let cert = br#"<config-auth type="auth-request"><client-cert-request/></config-auth>"#;
        assert!(matches!(answer(HOST, "", cert), Ok(Step::RetryCertificate)));
        let complete = br#"<config-auth type="complete"><session-token>synthetic==</session-token><auth id="success"/></config-auth>"#;
        let Step::Complete(token) = answer(HOST, "", complete).unwrap() else {
            panic!()
        };
        assert_eq!(
            cookie(token.as_deref(), None).unwrap(),
            "webvpn=synthetic=="
        );
        assert_eq!(cookie(None, Some("ok")).unwrap(), "webvpn=ok");
        assert!(cookie(Some("one"), Some("different")).is_err());
        assert!(cookie(None, None).is_err());
        for value in ["", "a;more=x", "x\r\nheader:", "a b", "a,b", "two\""] {
            assert!(cookie(Some(value), None).is_err());
        }
        assert!(cookie(Some(&"a".repeat(MAX_COOKIE + 1)), None).is_err());
    }

    #[test]
    fn interactive_challenges_and_unsafe_xml_are_refused() {
        for malformed in [
            GROUP.replace("submit", "password"),
            GROUP.replace("submit", "text"),
            GROUP.replace("<opaque>", "<host-scan/><opaque>"),
            GROUP.replace("<opaque>", "<sso-login/><opaque>"),
            GROUP.replace("<opaque>", "<opaque/><opaque>"),
            GROUP.replace("<opaque>", "<error>sample</error><opaque>"),
            format!("<!DOCTYPE config-auth>{GROUP}"),
            format!("{GROUP}{GROUP}"),
            format!("<config-auth>{}</config-auth>", "<x>".repeat(30)),
            "x".repeat(MAX_REPLY + 1),
        ] {
            assert!(answer(HOST, "Beta", malformed.as_bytes()).is_err());
        }
    }

    #[test]
    fn pin_hashes_the_complete_subject_public_key_info() {
        fn sequence(body: &[u8]) -> Vec<u8> {
            [vec![0x30, body.len() as u8], body.to_vec()].concat()
        }
        let spki = sequence(&[0x30, 0x00, 0x03, 0x03, 0, 1, 2]);
        let mut tbs = vec![
            0xa0, 3, 2, 1, 2, 2, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0,
        ];
        tbs.extend_from_slice(&spki);
        tbs.extend_from_slice(&[0xa3, 0]);
        let cert = sequence(&sequence(&tbs));
        let expected = format!("pin-sha256:{}", STANDARD.encode(Sha256::digest(&spki)));
        assert_eq!(public_key_pin(&cert).unwrap(), expected);
        for n in 0..cert.len() {
            assert_eq!(public_key_pin(&cert[..n]), Err(TRUST));
        }
        assert_eq!(public_key_pin(&[0x30, 0x80]), Err(TRUST));
    }
}
