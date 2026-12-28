//! Single offline path for subscriptions, pasted text, the editor and Hiddify.
//! URLs found inside documents never trigger nested downloads.
use super::{
    INVALID, MAX_DOCUMENT, Metadata, Payload, Result, SkipReasons, UNSUPPORTED, clash, labels,
    share,
};
use base64::{Engine, engine::general_purpose};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::HashSet;
use wirepilot::Profile;

const MAX_NODES: usize = 2048;
pub(super) fn trim(text: &str) -> &str {
    text.trim().trim_start_matches('\u{feff}').trim()
}

pub(super) fn decode(text: &str) -> Option<String> {
    let compact: Vec<_> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    [
        general_purpose::STANDARD,
        general_purpose::STANDARD_NO_PAD,
        general_purpose::URL_SAFE,
        general_purpose::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|e| e.decode(&compact).ok())
    .and_then(|v| String::from_utf8(v).ok())
}

pub(super) fn decoded_document(text: &str) -> Option<String> {
    let text = trim(text);
    let body = skip_comments(text);
    if body.starts_with(['{', '[']) || body.starts_with("/*") {
        return None;
    }
    // ray2sing accepts subscriptions with one independently encoded entry
    // per line, even mixed with plain links. A wrapped Base64 stream must
    // still be decoded as a whole unless the lines are complete entries.
    if body.contains(['\n', '\r'])
        && let Some(expanded) = decoded_lines(text)
    {
        return Some(expanded);
    }
    if body.contains([':', '{', '[']) {
        return None;
    }
    let content = decode(body)?;
    let prefix = &text[..text.len() - body.len()];
    let expanded = decoded_lines(&content);
    Some(format!(
        "{prefix}{}",
        expanded.as_deref().unwrap_or(&content)
    ))
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().flat_map(|line| line.split('\r'))
}

fn decoded_lines(text: &str) -> Option<String> {
    let mut expanded = String::new();
    let mut changed = false;
    for (n, line) in lines(text).enumerate() {
        if n > 0 {
            expanded.push('\n');
        }
        let item = trim(line);
        if item.is_empty() || comment(item).is_some() || item.contains("://") {
            expanded.push_str(line);
            continue;
        }
        let decoded = decode(item)?;
        if !skip_comments(trim(&decoded))
            .split(['\n', '\r'])
            .next()?
            .contains("://")
        {
            return None;
        }
        changed = true;
        expanded.push_str(&decoded);
    }
    changed.then_some(expanded)
}

fn comment(line: &str) -> Option<&str> {
    line.strip_prefix('#').or_else(|| line.strip_prefix("//"))
}

fn skip_comments(mut text: &str) -> &str {
    while comment(text).is_some()
        && let Some((_, tail)) = text.split_once(['\n', '\r'])
    {
        text = tail.trim_start();
    }
    text
}

// sing-box accepts commented JSON. Blank out comments only outside strings
// and reject duplicate object keys before Value can discard a constraint.
// serde_json still validates the complete document, including all escapes.
pub(super) fn json_value(text: &str) -> Result<Value> {
    let mut bytes = text.as_bytes().to_vec();
    let mut objects = Vec::<HashSet<String>>::new();
    let mut last_string = None;
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        i += 1;
        match bytes[start] {
            b'"' => {
                loop {
                    let byte = *bytes.get(i).ok_or(INVALID)?;
                    i += 1;
                    match byte {
                        b'\\' => i += 1,
                        b'"' => break,
                        _ => {}
                    }
                }
                last_string = Some(start..i);
            }
            b'/' if bytes.get(i) == Some(&b'/') => {
                i += bytes[i..]
                    .iter()
                    .position(|b| matches!(b, b'\r' | b'\n'))
                    .unwrap_or(bytes.len() - i);
                bytes[start..i].fill(b' ');
            }
            b'/' if bytes.get(i) == Some(&b'*') => {
                i += 1;
                i += bytes[i..]
                    .windows(2)
                    .position(|w| w == b"*/")
                    .ok_or(INVALID)?
                    + 2;
                bytes[start..i].fill(b' ');
            }
            b'{' => {
                if objects.len() >= 128 {
                    return Err(INVALID);
                }
                objects.push(HashSet::new());
            }
            b'}' => {
                objects.pop().ok_or(INVALID)?;
            }
            b':' => {
                let key = serde_json::from_slice(&bytes[last_string.take().ok_or(INVALID)?])
                    .map_err(|_| INVALID)?;
                if !objects.last_mut().ok_or(INVALID)?.insert(key) {
                    return Err(INVALID);
                }
            }
            _ => {}
        }
    }
    serde_json::from_slice(&bytes).map_err(|_| INVALID)
}

impl Metadata {
    pub(super) fn apply_headers(&mut self, headers: Self) {
        self.title = headers.title.or(self.title.take());
        self.interval_hours = headers.interval_hours.or(self.interval_hours);
        self.hide_url = headers.hide_url.or(self.hide_url);
        // HTTP Subscription-Userinfo takes precedence as a single header.
        // Zero/absent limits must not revive stale values from the body.
        if headers.has_usage {
            self.upload = headers.upload;
            self.download = headers.download;
            self.total = headers.total;
            self.expire = headers.expire;
        }
    }

    pub(super) fn fill_from(&mut self, other: Self) {
        self.title = self.title.take().or(other.title);
        self.upload = self.upload.or(other.upload);
        self.download = self.download.or(other.download);
        self.total = self.total.or(other.total);
        self.expire = self.expire.or(other.expire);
        self.interval_hours = self.interval_hours.or(other.interval_hours);
        self.hide_url = self.hide_url.or(other.hide_url);
        self.refreshed_at = self.refreshed_at.or(other.refreshed_at);
    }

    pub(super) fn counter(&mut self, key: &str, value: &str) {
        let value = value.trim();
        // Hiddify/Drift dates include a space before the offset. HTTP
        // subscription-userinfo and older SQLite rows use Unix timestamps.
        if key.eq_ignore_ascii_case("expire") && value.contains('T') && value.len() <= 64 {
            self.expire = time::OffsetDateTime::parse(
                &value.replace(" +", "+").replace(" -", "-"),
                &time::format_description::well_known::Rfc3339,
            )
            .ok()
            .and_then(|d| u64::try_from(d.unix_timestamp()).ok())
            .filter(|n| *n > 0);
            return;
        }
        let Some(n) = value
            .parse::<u64>()
            .ok()
            .filter(|n| *n <= 9_007_199_254_740_991)
        else {
            return;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => self.upload = Some(n),
            "download" => self.download = Some(n),
            "total" => self.total = (n > 0).then_some(n),
            "expire" => {
                let seconds = if n >= 1_000_000_000_000 { n / 1000 } else { n };
                self.expire = (1..=253_402_300_799).contains(&seconds).then_some(seconds);
            }
            _ => (),
        }
    }

    pub(super) fn header(&mut self, line: &str) {
        let Some((key, value)) = line.split_once(':') else {
            return;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "profile-update-interval" => {
                if let Ok(hours @ 1..) = value.parse::<u16>() {
                    self.interval_hours = Some(hours);
                }
            }
            "hide-url" => match value.to_ascii_lowercase().as_str() {
                "1" | "true" => self.hide_url = Some(true),
                "0" | "false" => self.hide_url = Some(false),
                _ => (),
            },
            "subscription-userinfo" => {
                self.has_usage = true;
                for field in value.split(';') {
                    if let Some((name, n)) = field.split_once('=') {
                        self.counter(name, n)
                    }
                }
            }
            "profile-title" if value.len() <= 1024 => {
                self.title = if value
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("base64:"))
                {
                    decode(&value[7..]).as_deref().and_then(labels::title)
                } else {
                    labels::title(value)
                };
            }
            _ => (),
        }
    }
}

pub(super) fn protocol(node: &Value) -> &'static str {
    if node["type"] == "vless_plain" {
        return "VLESS · no TLS";
    }
    if node["type"] == "wireguard" {
        return if node.get("amnezia").is_some() {
            "AmneziaWG"
        } else {
            "WireGuard"
        };
    }
    if node["type"] == "vless" || node["tls"]["reality"]["enabled"] == true {
        return "VLESS + REALITY";
    }
    match node["outbound"]["type"].as_str() {
        Some("vless") if node["transport"]["type"] == "xhttp" => "VLESS + XHTTP",
        Some("vless") => "VLESS + TLS",
        Some("trojan") => "Trojan",
        Some("vmess") => "VMess",
        Some("shadowsocks") => "Shadowsocks",
        Some("hysteria2") => "Hysteria2",
        Some("tuic") => "TUIC",
        _ => "",
    }
}

fn disabled(value: &Value) -> bool {
    value == &json!({"enabled":false})
}

fn transport_options(transport: &mut Value) -> Option<()> {
    let fields = transport.as_object_mut()?;
    let kind = fields.get("type")?.as_str()?;
    let upgrade = kind == "httpupgrade";
    if kind == "grpc" && fields.get("permit_without_stream") == Some(&Value::Bool(false)) {
        fields.remove("permit_without_stream");
    } else if (upgrade || kind == "ws")
        && let Some(headers) = fields.remove("headers")
    {
        // HTTPHeader is Listable in sing-box. A single Host is representable,
        // but extra names or multiple values must never be silently discarded.
        let headers = headers.as_object()?;
        if headers.len() != 1 || fields.contains_key("host") {
            return None;
        }
        let (key, host) = headers.iter().next()?;
        if !key.eq_ignore_ascii_case("host") {
            return None;
        }
        let host = match host {
            Value::Array(values) if values.len() == 1 => values[0].as_str()?,
            v => v.as_str()?,
        };
        if upgrade {
            fields.insert("host".into(), json!(host));
        } else {
            fields.insert("headers".into(), json!({"Host":host}));
        }
    }
    Some(())
}

// Accept one peer from a sing-box endpoint or legacy outbound. No system
// device, routing marks, custom dialer, reserved bytes or multi-peer policy.
fn wireguard_outbound(mut map: serde_json::Map<String, Value>) -> Option<Value> {
    let modern = map.contains_key("address");
    for key in ["system", "system_interface"] {
        if map.remove(key).is_some_and(|v| v != false) {
            return None;
        }
    }
    if modern {
        let local = map.remove("address")?;
        if map.insert("local_address".into(), local).is_some() {
            return None;
        }
    }
    if let Some(peers) = map.remove("peers") {
        let [peer] = peers.as_array()?.as_slice() else {
            return None;
        };
        let mut peer = peer.as_object()?.clone();
        for (src, dst) in [
            (if modern { "address" } else { "server" }, "server"),
            (if modern { "port" } else { "server_port" }, "server_port"),
            ("public_key", "peer_public_key"),
            ("pre_shared_key", "pre_shared_key"),
            ("allowed_ips", "allowed_ips"),
            (
                "persistent_keepalive_interval",
                "persistent_keepalive_interval",
            ),
        ] {
            if let Some(v) = peer.remove(src)
                && map.insert(dst.into(), v).is_some()
            {
                return None;
            }
        }
        if !peer.is_empty() || !map.contains_key("allowed_ips") {
            return None;
        }
    } else if modern {
        return None;
    } else {
        // A legacy sing-box outbound with no peer list defaults to both
        // address families. Explicit route lists are never expanded.
        map.entry("allowed_ips")
            .or_insert(json!(["0.0.0.0/0", "::/0"]));
    }
    map.entry("mtu").or_insert(json!(1420));
    map.entry("dns").or_insert(json!([]));
    map.entry("persistent_keepalive_interval")
        .or_insert(json!(0));
    for field in ["local_address", "allowed_ips", "dns"] {
        let item = map.get_mut(field)?;
        if item.is_string() {
            *item = Value::Array(vec![item.take()]);
        }
    }
    let node = Value::Object(map);
    Profile::valid_provider(&node).then_some(node)
}

// The strict, typed renderer also validates these shapes when the manager
// loads them. Drop only provably inert options, never active constraints.
pub(super) fn project(out: &Value) -> Option<Value> {
    let mut method = out.as_object()?.clone();
    if method.remove("tag").is_some_and(|v| !v.is_string()) || method.values().any(Value::is_null) {
        return None;
    }
    if method.get("type")? == "wireguard" {
        return wireguard_outbound(method);
    }
    if method.get("multiplex").is_some_and(disabled) {
        method.remove("multiplex");
    }
    let inactive: &[&str] = match method.get("type")?.as_str()? {
        "tuic" => &["zero_rtt_handshake", "udp_over_stream"],
        "vmess" => &["global_padding"],
        _ => &[],
    };
    for key in inactive {
        if method.get(*key) == Some(&Value::Bool(false)) {
            method.remove(*key);
        }
    }
    let mut node = json!({"type":"node","server":method.remove("server")?, "server_port":method.remove("server_port")?});
    for key in ["network", "tls", "transport"] {
        if let Some(value) = method.remove(key) {
            node[key] = value;
        }
    }
    node["outbound"] = Value::Object(method);
    if let Some(networks) = node["network"].as_array() {
        match networks.as_slice() {
            [only] if only == "tcp" => node["network"] = json!("tcp"),
            [a, b] if (a == "tcp" && b == "udp") || (a == "udp" && b == "tcp") => {
                node.as_object_mut()?.remove("network");
            }
            _ => return None,
        }
    }
    if let Some(transport) = node.get_mut("transport") {
        transport_options(transport)?;
    }
    if disabled(&node["tls"]) {
        node.as_object_mut()?.remove("tls");
    }
    if let Some(tls) = node.get_mut("tls").and_then(Value::as_object_mut) {
        if tls.values().any(Value::is_null) {
            return None;
        }
        if let Some(value) = tls.get_mut("certificate") {
            let pem = match value {
                Value::String(pem) => pem.to_owned(),
                Value::Array(lines) => lines
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()?
                    .join("\n"),
                _ => return None,
            };
            *value = Value::String(pem.replace("\r\n", "\n"));
        }
        // sing-box Listable accepts a single string as well as an array.
        // Hiddify uses the scalar form for Hysteria2 ("h3").
        if let Some(value) = tls.get_mut("alpn")
            && value.is_string()
        {
            *value = Value::Array(vec![value.take()]);
        }
        for key in ["insecure", "disable_sni"] {
            if tls.get(key) == Some(&Value::Bool(false)) {
                tls.remove(key);
            }
        }
        for key in ["ech", "utls", "reality"] {
            if tls.get(key).is_some_and(disabled) {
                tls.remove(key);
            }
        }
    }
    if !Profile::valid_provider(&node) {
        return None;
    }
    // Preserve the v0.5 identity of plain TCP+REALITY records so that
    // selections survive a refresh. Don't erase an explicit network limit.
    let tls = &node["tls"];
    let method = &node["outbound"];
    if method["type"] == "vless"
        && tls["reality"]["enabled"] == true
        && matches!(
            node.get("network").map(Value::as_str),
            None | Some(Some(""))
        )
        && node.get("transport").is_none()
        && tls.get("alpn").is_none()
        && method.get("packet_encoding").is_none_or(|v| v == "xudp")
    {
        let legacy = json!({
            "type":"vless", "server":node["server"], "server_port":node["server_port"],
            "uuid":method["uuid"], "server_name":tls["server_name"],
            "fingerprint":tls["utls"]["fingerprint"].as_str().unwrap_or("chrome"),
            "public_key":tls["reality"]["public_key"],
            "short_id":tls["reality"]["short_id"].as_str().unwrap_or(""),
            "flow":method["flow"].as_str().unwrap_or(""),
        });
        return wirepilot::validate_vless(legacy.clone()).then_some(legacy);
    }
    Some(node)
}

/// Reconstruct only the single permitted outbound for pre-editor records.
pub(super) fn export(payload: &Payload) -> Result<String> {
    if payload.nodes.is_empty() {
        return Err("missing_nodes");
    }
    let mut rows = Vec::new();
    for (i, node) in payload.nodes.iter().enumerate() {
        let profile: Profile = serde_json::from_value(node.clone()).map_err(|_| INVALID)?;
        let mut config: Value =
            serde_json::from_slice(&profile.config(12334)?).map_err(|_| INVALID)?;
        let mut out = config["outbounds"][0].take();
        if node["type"] == "wireguard" {
            // Generated fallback DNS belongs to runtime only.
            out["dns"] = node["dns"].clone();
        }
        let fields = out.as_object_mut().ok_or(INVALID)?;
        fields.remove("tag");
        // Generated by WirePilot for bootstrap only, never provider input.
        fields.remove("domain_resolver");
        if node["network"] != "tcp" {
            fields.remove("network");
        }
        if let Some(tag) = payload.tags.get(i) {
            out["tag"] = json!(tag);
        }
        rows.push(out);
    }
    serde_json::to_string_pretty(&json!({"outbounds":rows})).map_err(|_| INVALID)
}

pub(super) const CHAIN: &str = "unsupported_chain";
pub(super) const REALITY_OPTIONS: &str = "unsupported_reality_options";
pub(super) const PORT_RANGE: &str = "unsupported_port_range";

// Check the source before projecting any rows, including hidden and
// unsupported ones. Dropping an exit while accepting its dialer would change
// the egress on both first import and refresh. Never execute provider routes.
pub(super) fn check_routes(item: &Value) -> Result<()> {
    let active = |v: &Value| !v.is_null() && v != "";
    let chained = |row: &Value| {
        active(&row["proxySettings"])
            || active(&row["streamSettings"]["sockopt"]["dialerProxy"])
            || active(&row["detour"])
            || active(&row["dialer-proxy"])
            || row["type"] == "relay"
    };
    let routing = &item["routing"];
    if chained(item)
        || routing["balancers"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
        || routing["rules"]
            .as_array()
            .is_some_and(|rules| rules.iter().any(|rule| active(&rule["balancerTag"])))
    {
        return Err(CHAIN);
    }
    for rows in [
        item.as_array(),
        item["outbounds"].as_array(),
        item["endpoints"].as_array(),
        item["proxies"].as_array(),
        item["proxy-groups"].as_array(),
    ]
    .into_iter()
    .flatten()
    {
        if rows.iter().any(chained) {
            return Err(CHAIN);
        }
    }
    // Hiddify caches include optional groups alongside individual nodes.
    // A group assigned to a route, however, cannot be replaced by one member.
    let balances: HashSet<_> = item["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["type"] == "balancer")
        .filter_map(|row| row["tag"].as_str())
        .collect();
    if !balances.is_empty() {
        let assigned = |v: &Value| v.as_str().is_some_and(|tag| balances.contains(tag));
        let route = &item["route"];
        if assigned(&route["final"])
            || route["rules"]
                .as_array()
                .is_some_and(|rules| rules.iter().any(|rule| assigned(&rule["outbound"])))
        {
            return Err(CHAIN);
        }
    }
    Ok(())
}

fn provider_notice(text: &str) -> bool {
    // Some panels use an unusable, nil account to display an error. Never
    // expose the fragment or rely on its text to authorize device binding.
    text.split_once("://").is_some_and(|(scheme, tail)| {
        scheme.eq_ignore_ascii_case("vless")
            && tail.starts_with("00000000-0000-0000-0000-000000000000@")
            && tail.contains('#')
    })
}

impl SkipReasons {
    pub(super) fn total(&self) -> usize {
        self.duplicates + self.notices + self.unsupported + self.invalid
    }
}

struct Reader {
    payload: Payload,
    skipped: SkipReasons,
    hint: Option<&'static str>,
    links: HashSet<Value>,
    // Also limit cumulative expansion when a subscription contains compressed keys.
    wrapped: usize,
}
impl Reader {
    fn new(text: &str) -> Self {
        let mut payload = Payload {
            kind: "config".into(),
            ..Payload::default()
        };
        for line in lines(text).take(32) {
            if let Some(comment) = comment(line.trim()) {
                payload.metadata.header(comment);
            }
        }
        Self {
            payload,
            skipped: SkipReasons::default(),
            hint: None,
            links: HashSet::new(),
            wrapped: 0,
        }
    }

    fn finish(mut self, raw: &str, retain: bool) -> Result<Payload> {
        let total = self.skipped.total();
        if self.payload.nodes.is_empty() {
            if total > 0 && self.skipped.notices == total {
                return Err("provider_notice");
            }
            if total > 0 && self.skipped.invalid == total {
                return Err(INVALID);
            }
            return Err(self.hint.unwrap_or(UNSUPPORTED));
        }
        if total > 0 {
            self.payload.metadata.skipped = Some(total);
            self.payload.metadata.skip_reasons = Some(self.skipped);
        }
        // A management envelope may also contain credentials unrelated to the
        // selected clients. Retain only projected client records in that case.
        if retain
            && self.wrapped == 0
            && !self.payload.nodes.iter().any(|n| n["type"] == "wireguard")
        {
            self.payload.raw = Some(raw.into());
        }
        Ok(self.payload)
    }

    // Labels and aliases are retained in the encrypted original. Compare the
    // full projected node, as even identical host:port pairs may use different
    // credentials, transports or TLS. Structured caches keep their own order.
    fn unique(&mut self, row: (Value, String)) -> Result<()> {
        if self.links.insert(row.0.clone()) {
            self.push(Some(row))
        } else {
            self.skipped.duplicates += 1;
            self.limit()
        }
    }

    fn link(&mut self, text: &str) -> Result<()> {
        if provider_notice(text) {
            self.skipped.notices += 1;
            return self.limit();
        }
        if let Some((scheme, _)) = text.split_once("://")
            && matches!(
                scheme.to_ascii_lowercase().as_str(),
                "vpn" | "amneziawg" | "awg" | "wg" | "wireguard"
            )
        {
            self.wrapped += 1;
            if self.wrapped > 64 {
                return Err(INVALID);
            }
            match super::wireguard::document(text) {
                Some(Ok(group)) => {
                    self.skipped.unsupported += group.metadata.skipped.unwrap_or_default();
                    for (i, node) in group.nodes.into_iter().enumerate() {
                        let tag = group.tags.get(i).cloned().unwrap_or_default();
                        self.unique((node, tag))?;
                    }
                }
                Some(Err(CHAIN)) => return Err(CHAIN),
                Some(Err("wireguard_invalid")) => self.skipped.invalid += 1,
                _ => self.skipped.unsupported += 1,
            }
            return self.limit();
        }
        match share::node(text) {
            Ok(row) => self.unique(row),
            Err(reason @ (REALITY_OPTIONS | PORT_RANGE)) => {
                self.hint.get_or_insert(reason);
                self.push(None)
            }
            Err(INVALID) => {
                self.skipped.invalid += 1;
                self.limit()
            }
            Err(_) => self.push(None),
        }
    }

    fn limit(&self) -> Result<()> {
        if self.payload.nodes.len() + self.skipped.total() > MAX_NODES {
            return Err(INVALID);
        }
        Ok(())
    }

    fn push(&mut self, row: Option<(Value, String)>) -> Result<()> {
        if let Some((node, tag)) = row {
            self.payload.nodes.push(node);
            self.payload.tags.push(tag);
        } else {
            self.skipped.unsupported += 1;
        }
        self.limit()
    }

    fn json(&mut self, item: &Value, depth: usize) -> Result<()> {
        if depth > 4 {
            return Err(INVALID);
        }
        check_routes(item)?;
        if item["tag"].as_str().is_some_and(|s| s.contains("§hide§"))
            || matches!(
                item["type"].as_str(),
                Some("selector" | "urltest" | "balancer" | "dns" | "block" | "direct")
            )
        {
            return Ok(());
        }
        if let Some(protocol) = item["protocol"].as_str() {
            if matches!(protocol, "freedom" | "blackhole" | "dns") {
                return Ok(());
            }
            let row = super::xray::project(item);
            if row.is_none() && item["streamSettings"]["security"] == "reality" {
                let options = &item["streamSettings"]["realitySettings"];
                if options["spiderX"]
                    .as_str()
                    .is_some_and(|s| !matches!(s, "" | "/"))
                    || options["mldsa65Verify"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty())
                {
                    self.hint.get_or_insert(REALITY_OPTIONS);
                }
            }
            return self.push(row);
        }
        // A typed outbound with its own member list is a group, not a
        // subscription. Never reinterpret its tags as loose share links.
        if item.get("type").is_some()
            && (item.get("outbounds").is_some()
                || item.get("proxies").is_some()
                || item.get("endpoints").is_some())
        {
            return self.push(None);
        }
        let items = item.as_array().or_else(|| item["outbounds"].as_array());
        let endpoints = item["endpoints"].as_array();
        if items.is_some() || endpoints.is_some() {
            let first = self.payload.tags.len();
            for out in items.into_iter().flatten() {
                self.json(out, depth + 1)?;
            }
            for endpoint in endpoints.into_iter().flatten() {
                if endpoint["type"] == "wireguard" && endpoint.get("peers").is_some() {
                    self.json(endpoint, depth + 1)?;
                } else {
                    self.push(None)?;
                }
            }
            if self.payload.tags.len() == first + 1
                && let Some(label) = item["remarks"].as_str()
                && matches!(self.payload.tags[first].as_str(), "" | "proxy" | "out")
            {
                self.payload.tags[first] = label.into();
            }
            return Ok(());
        }
        if let Some(providers) = item["proxy-providers"].as_object()
            && !providers.is_empty()
        {
            if item["proxies"].as_array().is_none_or(Vec::is_empty) {
                return Err("external_providers");
            }
            self.skipped.unsupported += providers.len();
            self.limit()?;
        }
        if let Some(proxies) = item["proxies"].as_array() {
            for row in proxies {
                self.push(clash::project(row))?;
            }
            return Ok(());
        }
        if let Some(link) = item.as_str() {
            return self.link(link);
        }
        // The JSON variant of an Outline dynamic access key omits the
        // outbound type. Never infer it for a plugin or an unknown extension.
        if item.as_object().is_some_and(|o| {
            o.len() == 4
                && ["server", "server_port", "method", "password"]
                    .iter()
                    .all(|k| o.contains_key(*k))
        }) {
            let mut out = item.clone();
            out["type"] = json!("shadowsocks");
            return self.push(project(&out).map(|node| (node, String::new())));
        }
        self.push(project(item).map(|node| (node, item["tag"].as_str().unwrap_or_default().into())))
    }
}

fn contains_management_data(item: &Value) -> bool {
    match item {
        Value::Array(values) => values.iter().any(contains_management_data),
        Value::Object(map) => map.iter().any(|(key, value)| {
            matches!(
                key.as_str(),
                "containers" | "auth_data" | "server_priv_key" | "api_key" | "last_config"
            ) || contains_management_data(value)
        }),
        _ => false,
    }
}

fn document_text(raw: &str) -> Result<Cow<'_, str>> {
    if raw.len() > MAX_DOCUMENT || raw.contains('\0') {
        return Err(INVALID);
    }
    let text = decoded_document(raw).map_or(Cow::Borrowed(raw), Cow::Owned);
    if trim(&text).is_empty() || text.contains('\0') {
        return Err(INVALID);
    }
    Ok(text)
}

fn link_lines(text: &str) -> impl Iterator<Item = &str> {
    lines(text)
        .map(str::trim)
        .filter(|s| !s.is_empty() && comment(s).is_none())
}

// Keep this independent of document(): every non-comment line must be an
// explicit plaintext VLESS link. Never skip a protected or external source.
pub(super) fn plain_document(raw: &str) -> Result<Payload> {
    let decoded = document_text(raw)?;
    let text = trim(&decoded);
    let mut reader = Reader::new(text);
    for line in link_lines(text) {
        reader.unique(share::plain_node(line)?)?;
    }
    reader.finish(raw, true)
}

pub(super) fn document(raw: &str) -> Result<Payload> {
    let decoded = document_text(raw)?;
    let text = trim(&decoded);
    if let Some(result) = super::wireguard::document(text) {
        return result;
    }
    let mut reader = Reader::new(text);
    let text = skip_comments(text);
    let mut retain = true;
    if text.starts_with('<') {
        // A landing page may itself contain share examples on separate lines.
        return Err(UNSUPPORTED);
    } else if text.starts_with(['{', '[']) || text.starts_with("/*") {
        let value = json_value(text)?;
        retain = !contains_management_data(&value);
        reader.json(&value, 0)?;
    } else if lines(text).any(|line| {
        let line = line.trim_start();
        line.starts_with("proxies:") || line.starts_with("proxy-providers:")
    }) {
        reader.json(&clash::parse(text)?, 0)?;
    } else {
        for line in link_lines(text) {
            reader.link(line)?;
        }
    }
    reader.finish(raw, retain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    const PLAIN: &str = "vless://00000000-0000-4000-8000-000000000001@192.0.2.15:8080?type=tcp&encryption=none&security=none";
    const LINK: &str = "trojan://synthetic@node.example.test:443";

    #[test]
    fn unsupported_server_options_use_fixed_hints_without_echoing_values() {
        for (link, code) in [
            (
                "trojan://synthetic@node.example.test?security=reality&spx=%2Fprivate",
                REALITY_OPTIONS,
            ),
            (
                "hy2://synthetic@node.example.test?mport=4000-4020",
                PORT_RANGE,
            ),
        ] {
            assert_eq!(
                document(&STANDARD.encode(format!("{link}\n{link}"))).err(),
                Some(code)
            );
            let mixed = document(&format!("{link}\n{LINK}")).unwrap();
            assert_eq!(mixed.nodes.len(), 1);
            assert_eq!(mixed.metadata.skip_reasons.unwrap().unsupported, 1);
        }
    }

    #[test]
    fn link_diagnostics_are_redacted_and_preserve_the_old_vault_schema() {
        let notice = PLAIN.replace("4000-8000-000000000001", "0000-0000-000000000000");
        let messages = format!("{notice}#message\n{notice}#second\n{notice}#third");
        for raw in [messages.clone(), STANDARD.encode(&messages)] {
            assert_eq!(document(&raw).err(), Some("provider_notice"));
        }
        let body = format!("{LINK}\n{LINK}#alias\n{messages}\n{LINK}?unknown=private\nbad");
        let payload = document(&STANDARD.encode(body)).unwrap();
        let expected = json!({"duplicates":1,"notices":3,"unsupported":1,"invalid":1});
        let preview = serde_json::to_value(payload.describe("preview".into())).unwrap();
        assert_eq!(
            preview,
            json!({
                "id":"preview", "kind":"config", "servers":1, "skipped":6,
                "skip_reasons": expected
            })
        );
        let (source, cloned) =
            super::super::installed::source("Test", "row", 1, false, payload).unwrap();
        assert_eq!(
            serde_json::to_value(source).unwrap()["skip_reasons"],
            expected
        );
        assert_eq!(
            serde_json::to_value(&cloned).unwrap()["metadata"],
            json!({"skipped":6})
        );
        let clean = cloned.replaced(LINK).unwrap();
        assert!(clean.metadata.skip_reasons.is_none() && clean.metadata.skipped.is_none());
    }

    #[test]
    fn chains_and_balancers_never_import_or_replace_a_provider_with_one_hop() {
        let old = Payload::parse("https://example.test/record")
            .unwrap()
            .replaced(LINK)
            .unwrap();
        let first = json!({"tag":"first","type":"trojan","server":"node.example.test",
            "server_port":443,"password":"synthetic","tls":{"enabled":true}});
        let xray = json!({"tag":"first","protocol":"shadowsocks","settings":{
            "address":"node.example.test","port":443,"method":"aes-128-gcm","password":"synthetic"}});
        for row in [&first, &xray] {
            assert_eq!(document(&row.to_string()).unwrap().nodes.len(), 1);
        }
        let mut exit = first.clone();
        exit["detour"] = json!("first");
        exit["tag"] = json!("exit");
        let mut chain = xray.clone();
        chain["tag"] = json!("exit");
        chain["proxySettings"] = json!({"tag":"first"});
        let native = json!({"outbounds":[chain,xray]});
        let amnezia = json!({"containers":[{"container":"amnezia-xray",
            "xray":{"last_config":native.to_string()}}]});
        for value in [
            json!({"outbounds":[exit,first],"route":{"final":"exit"}}),
            json!([first,{"tag":"§hide§","detour":"first"}]),
            json!({"outbounds":[first],"endpoints":[{"type":"wireguard","detour":"first"}]}),
            json!({"outbounds":[xray,{"streamSettings":{"sockopt":{"dialerProxy":"first"}}}]}),
            json!({"outbounds":[xray],"routing":{"balancers":[{"tag":"auto","selector":["first"]}]}}),
            json!({"outbounds":[xray],"routing":{"rules":[{"balancerTag":"auto"}]}}),
            native,
            amnezia,
        ] {
            let raw = value.to_string();
            assert_eq!(Payload::input(&raw).err(), Some(CHAIN));
            assert_eq!(old.replaced(&STANDARD.encode(&raw)).err(), Some(CHAIN));
            let failed = old.fetched(std::path::Path::new("."), false, |_, _| {
                Ok((raw, Metadata::default()))
            });
            assert_eq!(failed.err(), Some(CHAIN));
            assert_eq!(old.nodes.len(), 1);
        }
    }

    #[test]
    fn optional_hiddify_groups_do_not_block_independent_nodes() {
        let mut profile = json!({"outbounds":[
            {"type":"balancer","tag":"auto","outbounds":["first"]},
            {"tag":"first","type":"trojan","server":"node.example.test",
             "server_port":443,"password":"synthetic","tls":{"enabled":true}}
        ]});
        for route in [json!({}), json!({"final":"first"})] {
            profile["route"] = route;
            assert_eq!(document(&profile.to_string()).unwrap().nodes.len(), 1);
        }
        for route in [
            json!({"final":"auto"}),
            json!({"rules":[{"outbound":"auto"}]}),
        ] {
            profile["route"] = route;
            assert_eq!(document(&profile.to_string()).err(), Some(CHAIN));
        }
    }

    #[test]
    fn clash_proxy_chains_cannot_lose_an_entry_or_exit() {
        let yaml = "proxies:\n  - {name: first, type: trojan, server: node.example.test, port: 443, password: synthetic}";
        assert_eq!(document(yaml).unwrap().nodes.len(), 1);
        for tail in [
            "  - {name: exit, type: trojan, dialer-proxy: first}",
            "proxy-groups:\n  - {name: hop, type: relay, proxies: [first, exit]}",
        ] {
            assert_eq!(document(&format!("{yaml}\n{tail}")).err(), Some(CHAIN));
        }
    }

    #[test]
    fn plain_vless_is_separate_from_default_imports() {
        let link = format!("{PLAIN}#Test%20name");
        assert!(share::node(&link).is_err());
        assert!(document(&link).is_err());
        let payload = plain_document(&link).unwrap();
        assert_eq!(payload.kind, "config");
        assert!(payload.link.is_none());
        assert_eq!(payload.raw.as_deref(), Some(link.as_str()));
        assert_eq!(payload.tags, ["Test name"]);
        assert_eq!(
            payload.nodes,
            [json!({
                "type":"vless_plain", "server":"192.0.2.15", "server_port":8080,
                "uuid":"00000000-0000-4000-8000-000000000001"
            })]
        );
        assert_eq!(protocol(&payload.nodes[0]), "VLESS · no TLS");
        assert!(document(&payload.nodes[0].to_string()).is_err());
    }

    #[test]
    fn plain_lists_preserve_metadata_order_and_distinct_accounts() {
        let other = format!("{PLAIN}#B")
            .replace("000001@", "000002@")
            .replace("type=tcp", "type=raw&flow=");
        let body =
            format!("#profile-title: Example VPN\r\n{PLAIN}#A\n// comment\n{PLAIN}#Alias\n{other}");
        for raw in [
            body.clone(),
            STANDARD.encode(&body),
            URL_SAFE_NO_PAD.encode(&body),
            body.replace(&other, &STANDARD.encode(&other)),
        ] {
            assert!(document(&raw).is_err());
            let payload = plain_document(&raw).unwrap();
            assert_eq!(payload.raw.as_deref(), Some(raw.as_str()));
            assert_eq!(payload.tags, ["A", "B"]);
            assert_eq!(payload.nodes.len(), 2);
            assert_eq!(payload.metadata.skipped, Some(1));
            assert_eq!(payload.metadata.skip_reasons.unwrap().duplicates, 1);
            assert_eq!(payload.metadata.title.as_deref(), Some("Example VPN"));
        }
    }

    #[test]
    fn plain_import_requires_explicit_transport_and_valid_endpoint() {
        for (old, new) in [
            ("vless://", "svless://"),
            (":8080", ""),
            (":8080", ":0"),
            (":8080", ":65536"),
            ("192.0.2.15", "127.0.0.1"),
            ("000001@", "bad@"),
            ("type=tcp&", ""),
            ("type=tcp", "type=ws"),
            ("encryption=none&", ""),
            ("encryption=none", "encryption=auto"),
            ("&security=none", ""),
            ("security=none", "security=tls"),
            ("security=none", "security=reality"),
        ] {
            assert!(plain_document(&PLAIN.replace(old, new)).is_err());
        }
        for option in [
            "flow=xtls-rprx-vision",
            "allowInsecure=1",
            "sni=example.test",
            "security=none",
            "TYPE=raw",
            "unknown=",
        ] {
            assert!(plain_document(&format!("{PLAIN}&{option}")).is_err());
        }
    }

    #[test]
    fn plain_lists_reject_mixed_protocols_and_invalid_entries_as_a_whole() {
        for other in [
            "https://example.test/sub/demo",
            "hy2://test@192.0.2.5",
            "trojan://synthetic@192.0.2.4:443",
            "unrecognized",
            &PLAIN.replace("security=none", "security=tls"),
            &STANDARD.encode("https://example.test/sub/demo"),
        ] {
            let body = format!("{PLAIN}\n{other}");
            assert!(plain_document(&body).is_err());
            assert!(plain_document(&STANDARD.encode(body)).is_err());
        }
        assert!(plain_document("# empty\n// comment").is_err());
        assert!(plain_document(&format!("{PLAIN}\0")).is_err());
        assert!(
            plain_document(&format!("{PLAIN}#{}", "x".repeat(super::super::MAX_LINK))).is_err()
        );
        assert!(plain_document(&format!("{PLAIN}\n").repeat(MAX_NODES + 1)).is_err());
        assert!(plain_document(&format!("{PLAIN}\n#{}", "x".repeat(MAX_DOCUMENT))).is_err());
    }
}
