//! Project client profiles only. Never retain the Amnezia management envelope,
//! comments, commands or the original share link, even in the encrypted editor.
use super::{MAX_DOCUMENT, Metadata, Payload, Result, formats, labels, xray};
use base64::{Engine, engine::general_purpose};
use flate2::{Decompress, FlushDecompress, Status};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
};
use wirepilot::Profile;

const INVALID: &str = "wireguard_invalid";
const OPTION: &str = "wireguard_option";
const PEER: &str = "wireguard_peer";
const EXPORT: &str = "amnezia_export";
const AWG: &[&str] = &[
    "Jc",
    "Jmin",
    "Jmax",
    "S1",
    "S2",
    "S3",
    "S4",
    "H1",
    "H2",
    "H3",
    "H4",
    "I1",
    "I2",
    "I3",
    "I4",
    "I5",
    "HeaderProtectionKey",
    "ContentPaddingAddition",
    "RekeyAfterTime",
    "RekeyTimeout",
    "RejectAfterTime",
    "KeepaliveTimeout",
    "MaxHandshakeAttempts",
    "RandomTrailers",
    "DisableCookies",
];
type Fields = BTreeMap<String, String>;

fn lines(text: &str) -> impl Iterator<Item = &str> {
    formats::trim(text)
        .split(['\r', '\n'])
        .map(|s| s.split('#').next().unwrap_or("").trim())
        .filter(|s| !s.is_empty() && !s.starts_with(';'))
}

fn fields(text: &str) -> Result<Fields> {
    let mut fields = Fields::new();
    let mut lines = lines(text);
    if !lines
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("[Interface]"))
    {
        return Err(INVALID);
    }
    let mut peer = false;
    for line in lines {
        if line.eq_ignore_ascii_case("[Peer]") {
            if peer {
                return Err(PEER);
            }
            peer = true;
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(INVALID)?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        // Only these three wg-quick fields may repeat. Never forward a
        // command, route-table directive or an unknown transport option.
        match (peer, key.as_str()) {
            (false, "address" | "dns") | (true, "allowedips") => {
                let list = fields.entry(key).or_default();
                if value.is_empty() {
                    return Err(INVALID);
                }
                if !list.is_empty() {
                    list.push(',');
                }
                list.push_str(value);
                continue;
            }
            (false, "privatekey" | "mtu")
            | (true, "publickey" | "presharedkey" | "endpoint" | "persistentkeepalive") => {}
            (false, "listenport") if value == "0" => continue,
            (false, "saveconfig") if value.eq_ignore_ascii_case("false") => continue,
            (false, _) if AWG.iter().any(|name| name.eq_ignore_ascii_case(&key)) => {
                if value.is_empty() && key.starts_with('i') {
                    continue;
                }
            }
            _ => return Err(OPTION),
        }
        if value.is_empty() || fields.insert(key, value.into()).is_some() {
            return Err(INVALID);
        }
    }
    if !peer {
        return Err(PEER);
    }
    Ok(fields)
}

fn cidrs(value: &str) -> Result<Vec<String>> {
    if value.split(',').count() > 512 {
        return Err(INVALID);
    }
    value
        .split(',')
        .map(|s| {
            let s = s.trim();
            let (ip, mask) = s.split_once('/').map_or((s, None), |(ip, n)| (ip, Some(n)));
            let ip: IpAddr = ip.parse().map_err(|_| INVALID)?;
            let width = if ip.is_ipv4() { 32 } else { 128 };
            let n = mask
                .map(str::parse::<u8>)
                .transpose()
                .map_err(|_| INVALID)?
                .unwrap_or(width);
            if n > width {
                return Err(INVALID);
            }
            Ok(format!("{ip}/{n}"))
        })
        .collect()
}

fn number(s: &str) -> Result<u16> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID);
    }
    s.parse().map_err(|_| INVALID)
}

fn node(fields: &Fields, dns_pair: [&str; 2]) -> Result<Value> {
    let required = |key: &str| fields.get(key).map(String::as_str).ok_or(INVALID);
    let (host, port) = required("endpoint")?.rsplit_once(':').ok_or(INVALID)?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().map_err(|_| INVALID)?.to_string()
    } else if host.contains(':') {
        return Err(INVALID);
    } else {
        host.to_owned()
    };
    let mut dns = Vec::new();
    let names = fields
        .get("dns")
        .map(String::as_str)
        .unwrap_or("$PRIMARY_DNS,$SECONDARY_DNS");
    // Amnezia exports use placeholders. Resolve them only in DNS slots,
    // never interpolate untrusted strings into a profile.
    for (i, name) in names.split(',').map(str::trim).enumerate() {
        if i >= 8 {
            return Err(INVALID);
        }
        let address = match name {
            "$PRIMARY_DNS" => dns_pair[0],
            "$SECONDARY_DNS" => dns_pair[1],
            "" => return Err(INVALID),
            other => other,
        };
        if !address.is_empty() {
            dns.push(address.parse::<IpAddr>().map_err(|_| OPTION)?.to_string());
        }
    }
    if fields.contains_key("dns") && dns.is_empty() {
        return Err(INVALID);
    }
    let mut awg = serde_json::Map::new();
    for name in AWG {
        let key = name.to_ascii_lowercase();
        if let Some(value) = fields.get(&key) {
            let value = if matches!(*name, "RandomTrailers" | "DisableCookies") {
                match value.to_ascii_lowercase().as_str() {
                    "true" | "on" | "1" => "on",
                    "false" | "off" | "0" => "off",
                    _ => return Err(INVALID),
                }
            } else {
                value.as_str()
            };
            awg.insert(key, json!(value));
        }
    }
    let mtu = fields
        .get("mtu")
        .map(|v| number(v))
        .transpose()?
        .unwrap_or(if awg.is_empty() { 1420 } else { 1280 });
    let keepalive = match fields.get("persistentkeepalive") {
        None => 0,
        Some(s) if s.eq_ignore_ascii_case("off") => 0,
        Some(s) if s.contains('-') => {
            awg.insert("persistentkeepalive".into(), json!(s));
            0
        }
        Some(s) => number(s)?,
    };
    let mut node = json!({
        "type":"wireguard", "server":host,"server_port":number(port)?,
        "private_key":required("privatekey")?, "peer_public_key":required("publickey")?,
        "local_address":cidrs(required("address")?)?,
        "allowed_ips":cidrs(required("allowedips")?)?, "dns":dns,
        "mtu":mtu, "persistent_keepalive_interval":keepalive,
    });
    if let Some(key) = fields.get("presharedkey") {
        node["pre_shared_key"] = json!(key);
    }
    if !awg.is_empty() {
        node["amnezia"] = Value::Object(awg);
    }
    if !Profile::valid_provider(&node) {
        return Err(INVALID);
    }
    Ok(node)
}

pub(super) fn raw_config(node: &Value) -> Result<String> {
    if node["type"] != "wireguard" || !Profile::valid_provider(node) {
        return Err(INVALID);
    }
    let string = |key: &str| node[key].as_str().ok_or(INVALID);
    let list = |key: &str| -> Result<String> {
        Ok(node[key]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .map(|s| s.as_str().ok_or(INVALID))
            .collect::<Result<Vec<_>>>()?
            .join(", "))
    };
    let mut lines = vec![
        "[Interface]".to_owned(),
        format!("PrivateKey = {}", string("private_key")?),
        format!("Address = {}", list("local_address")?),
        format!("MTU = {}", node["mtu"]),
    ];
    let dns = list("dns")?;
    if !dns.is_empty() {
        lines.push(format!("DNS = {dns}"));
    }
    for name in AWG {
        if let Some(value) = node["amnezia"][name.to_ascii_lowercase()].as_str() {
            lines.push(format!("{name} = {value}"));
        }
    }
    lines.push("\n[Peer]".to_owned());
    lines.push(format!("PublicKey = {}", string("peer_public_key")?));
    if let Some(psk) = node["pre_shared_key"].as_str() {
        lines.push(format!("PresharedKey = {psk}"));
    }
    let host = string("server")?;
    let endpoint = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    };
    lines.push(format!("Endpoint = {endpoint}:{}", node["server_port"]));
    lines.push(format!("AllowedIPs = {}", list("allowed_ips")?));
    let keepalive = node["amnezia"]["persistentkeepalive"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| node["persistent_keepalive_interval"].to_string());
    lines.push(format!("PersistentKeepalive = {keepalive}"));
    Ok(lines.join("\n") + "\n")
}

fn payload(nodes: Vec<Value>, title: Option<String>, skipped: usize) -> Result<Payload> {
    let raw = match nodes.as_slice() {
        [node] if node["type"] == "wireguard" => Some(raw_config(node)?),
        _ => None,
    };
    Ok(Payload {
        kind: "config".into(),
        nodes,
        raw,
        metadata: Metadata {
            title,
            skipped: (skipped > 0).then_some(skipped),
            ..Metadata::default()
        },
        ..Payload::default()
    })
}

fn standalone(text: &str) -> Result<Payload> {
    let node = node(&fields(text)?, ["", ""])?;
    let title = if node.get("amnezia").is_some() {
        "AmneziaWG"
    } else {
        "WireGuard"
    };
    payload(vec![node], Some(title.into()), 0)
}

pub(super) fn encoded_client(encoded: &str) -> Result<Payload> {
    let text = formats::decode(encoded).ok_or(INVALID)?;
    if text.contains('\0') {
        return Err(INVALID);
    }
    standalone(&text)
}

// Qt qCompress writes a big-endian size followed by exactly one zlib stream.
// Check the declared and actual length, checksum, stream end and trailing bytes.
fn unpack(bytes: &[u8]) -> Result<String> {
    let (size, data) = bytes.split_at_checked(4).ok_or(EXPORT)?;
    let size = u32::from_be_bytes(size.try_into().map_err(|_| EXPORT)?) as usize;
    if !(1..=MAX_DOCUMENT).contains(&size) {
        return Err(EXPORT);
    }
    let mut output = vec![0; size + 1];
    let mut decoder = Decompress::new(true);
    let status = decoder
        .decompress(data, &mut output, FlushDecompress::Finish)
        .map_err(|_| EXPORT)?;
    if status != Status::StreamEnd
        || decoder.total_out() != size as u64
        || decoder.total_in() != data.len() as u64
    {
        return Err(EXPORT);
    }
    output.truncate(size);
    String::from_utf8(output).map_err(|_| EXPORT)
}

fn object(value: &Value) -> Result<Value> {
    let value = match value {
        Value::String(s) => formats::json_value(s).map_err(|_| EXPORT)?,
        v => v.clone(),
    };
    if !value.is_object() {
        return Err(EXPORT);
    }
    Ok(value)
}

fn scalar(value: &Value) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.trim().to_owned()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(v) => Ok(if *v { "on" } else { "off" }.into()),
        _ => Err(INVALID),
    }
}

fn wireguard_client(settings: &Value, client: &Value, awg: bool, dns: [&str; 2]) -> Result<Value> {
    if let Some(proto) = settings.get("transport_proto")
        && !scalar(proto)?.eq_ignore_ascii_case("udp")
    {
        return Err(OPTION);
    }
    let mut fields = match client.get("config") {
        Some(Value::String(s)) if !s.is_empty() => fields(s)?,
        None | Some(Value::String(_)) if client.get("client_priv_key").is_some() => Fields::new(),
        _ => return Err(EXPORT),
    };
    // Some releases store MTU and other options only in last_config.
    // Do not mix in the server's own keys or administrator credentials.
    for (name, field) in [
        ("client_priv_key", "privatekey"),
        ("server_pub_key", "publickey"),
        ("psk_key", "presharedkey"),
        ("mtu", "mtu"),
        ("persistent_keep_alive", "persistentkeepalive"),
    ] {
        if let Some(value) = client.get(name) {
            let value = scalar(value)?;
            if !value.is_empty()
                && fields
                    .insert(field.into(), value.clone())
                    .is_some_and(|s| s != value)
            {
                return Err(INVALID);
            }
        }
    }
    if !fields.contains_key("address") {
        fields.insert(
            "address".into(),
            client["client_ip"].as_str().ok_or(INVALID)?.into(),
        );
    }
    if !fields.contains_key("endpoint") {
        // A routed export must supply its actual client endpoint. The
        // original server address alone could bypass a configured relay.
        if [settings, client].iter().any(|source| {
            source.get("cascade_endpoint").is_some_and(|v| v != "")
                || source.get("cascade_port").is_some_and(|v| v != "")
        }) {
            return Err(OPTION);
        }
        let host = client["hostName"].as_str().ok_or(INVALID)?;
        let host = if host.parse::<Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.into()
        };
        fields.insert(
            "endpoint".into(),
            format!("{host}:{}", scalar(&client["port"])?),
        );
    }
    if let Some(ips) = client.get("allowed_ips") {
        let value = match ips {
            Value::String(s) => s.clone(),
            Value::Array(values) => values
                .iter()
                .map(|s| s.as_str().ok_or(INVALID))
                .collect::<Result<Vec<_>>>()?
                .join(","),
            _ => return Err(INVALID),
        };
        if let Some(previous) = fields.get("allowedips") {
            if cidrs(previous)? != cidrs(&value)? {
                return Err(INVALID);
            }
        } else {
            fields.insert("allowedips".into(), value);
        }
    }
    for source in [settings, client] {
        if let Some(version) = source.get("protocol_version")
            && !matches!(
                scalar(version)?.as_str(),
                "" | "1" | "1.0" | "1.5" | "2" | "2.0" | "3" | "3.0" | "3.1"
            )
        {
            return Err(OPTION);
        }
        for name in ["additional_client_config", "send_payload"] {
            if source.get(name).is_some_and(|v| v != "") {
                return Err(OPTION);
            }
        }
    }
    for name in AWG {
        if let Some(v) = client
            .get(*name)
            .or_else(|| settings.get(*name).filter(|_| awg))
        {
            let value = scalar(v)?;
            if !value.is_empty() {
                let key = name.to_ascii_lowercase();
                if client.get(*name).is_some() && fields.get(&key).is_some_and(|s| s != &value) {
                    return Err(INVALID);
                }
                fields.entry(key).or_insert(value);
            }
        }
    }
    let profile = node(&fields, dns)?;
    if (awg || client["isObfuscationEnabled"] == true) && profile.get("amnezia").is_none() {
        return Err(OPTION);
    }
    Ok(profile)
}

fn container(row: &Value, dns: [&str; 2]) -> Result<(Vec<Value>, usize)> {
    let name = match row["container"].as_str() {
        Some("amnezia-wireguard") => "wireguard",
        Some("amnezia-awg" | "amnezia-awg2") => "awg",
        Some("amnezia-xray") => "xray",
        Some("amnezia-ssxray") => "ssxray",
        _ => return Err(EXPORT),
    };
    let settings = &row[name];
    let client = object(&settings["last_config"])?;
    if matches!(name, "wireguard" | "awg") {
        return Ok((
            vec![wireguard_client(settings, &client, name == "awg", dns)?],
            0,
        ));
    }
    // Xray's last_config can be the native client JSON or wrap it in config.
    // Only project permitted outbounds. Never recurse into another export.
    let native = match client.get("config") {
        Some(v) => object(v)?,
        None => client,
    };
    let mut nodes = Vec::new();
    let mut skipped = 0;
    formats::check_routes(&native)?;
    let outbounds = native["outbounds"].as_array().ok_or(EXPORT)?;
    if outbounds.len() > 2048 {
        return Err(EXPORT);
    }
    for out in outbounds {
        if matches!(
            out["protocol"].as_str(),
            Some("dns" | "blackhole" | "freedom")
        ) {
            continue;
        }
        if let Some((node, _)) = xray::project(out) {
            nodes.push(node);
        } else {
            skipped += 1;
        }
    }
    if nodes.is_empty() {
        return Err(EXPORT);
    }
    Ok((nodes, skipped))
}

fn amnezia(root: Value) -> Result<Payload> {
    let rows = root["containers"].as_array().ok_or(EXPORT)?;
    if rows.len() > 128
        || root.get("api_key").is_some()
        || root.get("auth_data").is_some()
        || root.get("send_payload").is_some()
        || root
            .get("format_version")
            .is_some_and(|v| v != 1 && v != "1")
    {
        return Err(EXPORT);
    }
    let dns = [
        root["dns1"].as_str().unwrap_or(""),
        root["dns2"].as_str().unwrap_or(""),
    ];
    let mut rows: Vec<_> = rows.iter().collect();
    rows.sort_by_key(|row| row["container"] != root["defaultContainer"]);
    let mut nodes = Vec::new();
    let mut skipped = 0;
    let mut error = EXPORT;
    for row in rows {
        match container(row, dns) {
            Ok((mut found, missing)) => {
                nodes.append(&mut found);
                skipped += missing;
            }
            Err(formats::CHAIN) => return Err(formats::CHAIN),
            Err(reason) => {
                if reason != EXPORT {
                    error = reason;
                }
                skipped += 1;
            }
        }
        if nodes.len() + skipped > 2048 {
            return Err(EXPORT);
        }
    }
    if nodes.is_empty() {
        return Err(error);
    }
    let title = root["description"]
        .as_str()
        .and_then(labels::title)
        .unwrap_or_else(|| "AmneziaVPN".into());
    payload(nodes, Some(title), skipped)
}

fn vpn(encoded: &str) -> Result<Payload> {
    let bytes = [
        general_purpose::URL_SAFE_NO_PAD,
        general_purpose::URL_SAFE,
        general_purpose::STANDARD_NO_PAD,
        general_purpose::STANDARD,
    ]
    .into_iter()
    .find_map(|e| e.decode(encoded).ok())
    .ok_or(EXPORT)?;
    let text = if bytes.first() == Some(&b'{') {
        String::from_utf8(bytes).map_err(|_| EXPORT)?
    } else {
        unpack(&bytes)?
    };
    amnezia(formats::json_value(&text).map_err(|_| EXPORT)?)
}

pub(super) fn document(text: &str) -> Option<Result<Payload>> {
    let text = formats::trim(text);
    if text.len() > MAX_DOCUMENT || text.contains('\0') {
        return Some(Err(INVALID));
    }
    let mut records = lines(text);
    let first = records.next()?;
    if first.eq_ignore_ascii_case("[Interface]") || first.eq_ignore_ascii_case("[Peer]") {
        return Some(standalone(text));
    }
    if text.starts_with('{')
        && ["containers", "auth_data", "api_key", "defaultContainer"]
            .iter()
            .any(|key| text.contains(key))
    {
        let value = formats::json_value(text).ok()?;
        if ["containers", "auth_data", "api_key", "defaultContainer"]
            .iter()
            .any(|key| value.get(*key).is_some())
        {
            return Some(amnezia(value));
        }
    }
    let (scheme, encoded) = first.split_once("://")?;
    // Let the subscription parser consider every line in a mixed feed.
    if records.next().is_some() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("vpn") {
        return Some(vpn(encoded));
    }
    if ["amneziawg", "awg", "wireguard", "wg"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return Some(encoded_client(encoded));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    fn key(byte: u8) -> String {
        general_purpose::STANDARD.encode([byte; 32])
    }

    fn conf(extra: &str) -> String {
        format!(
            "\u{feff}# discard-this-comment\r\n[Interface]\r\nPrivateKey = {}\r\n\
            Address=10.77.0.2/32\n{extra}\n[Peer]\nPublicKey={}\nPresharedKey={}\n\
            Endpoint=192.0.2.77:51820\nAllowedIPs=10.77.0.1/32\nPersistentKeepalive=25\n",
            key(1),
            key(2),
            key(3)
        )
    }

    fn pack(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(
            (bytes.len() as u32).to_be_bytes().to_vec(),
            Compression::default(),
        );
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn uri(root: &Value) -> String {
        format!(
            "vpn://{}",
            general_purpose::URL_SAFE_NO_PAD.encode(pack(root.to_string().as_bytes()))
        )
    }

    #[test]
    fn client_conf_roundtrips_dual_stack_routes_and_optional_dns() {
        let text = conf("Address = 2001:db8::4\nMTU=1380\nDNS=10.77.0.1, 2001:db8::1")
            .replace("192.0.2.77", "[2001:db8::77]")
            + "AllowedIPs=2001:db8::1, 192.0.2.0/24\n";
        let parsed = Payload::input(&text).unwrap();
        let row = &parsed.nodes[0];
        assert_eq!(row["server"], "2001:db8::77");
        assert_eq!(
            row["local_address"],
            json!(["10.77.0.2/32", "2001:db8::4/128"])
        );
        assert_eq!(
            row["allowed_ips"],
            json!(["10.77.0.1/32", "2001:db8::1/128", "192.0.2.0/24"])
        );
        assert_eq!(row["dns"], json!(["10.77.0.1", "2001:db8::1"]));
        assert_eq!(row["persistent_keepalive_interval"], 25);
        assert_eq!(row["mtu"], 1380);
        let raw = parsed.raw.as_deref().unwrap();
        assert!(!raw.contains("discard-this-comment"));
        assert_eq!(Payload::input(raw).unwrap().nodes, parsed.nodes);
        let plain = conf("")
            .replace("PersistentKeepalive=25", "PersistentKeepalive=off")
            .replace(&format!("PresharedKey={}", key(3)), "");
        let row = &Payload::input(&plain).unwrap().nodes[0];
        assert_eq!(row["dns"], json!([]));
        assert_eq!(row["persistent_keepalive_interval"], 0);
        assert!(row.get("pre_shared_key").is_none());
    }

    #[test]
    fn awg_links_and_current_extensions_preserve_all_client_fields() {
        for options in [
            "Jc=4\nJmin=40\nJmax=70\nS1=47\nS2=78\nH1=101223300",
            "I1=<r 8>\nI2=\nI5=<t>",
            "H1=100-199\nH2=200-299\nS3=12\nS4=8\nI3=<b 0xaaff><r 8>",
        ] {
            let native = conf(options);
            let encoded = general_purpose::URL_SAFE_NO_PAD.encode(&native);
            let text = format!("amneziawg://{encoded}#ignored");
            let parsed = Payload::input(&text).unwrap();
            assert!(parsed.nodes[0]["amnezia"].is_object());
            for prefix in ["awg://", "incy://import/"] {
                let alias = Payload::input(&format!("{prefix}{encoded}")).unwrap();
                assert_eq!(alias.nodes, parsed.nodes);
                assert_eq!(alias.raw, parsed.raw);
            }
            assert_eq!(
                Payload::input(parsed.raw.as_deref().unwrap())
                    .unwrap()
                    .nodes,
                parsed.nodes
            );
            assert!(document(&format!("{text}\n{text}")).is_none());
        }
        let options = format!(
            "HeaderProtectionKey={}\nS1=16\nS2=16\nS3=16\nS4=16\n\
            ContentPaddingAddition=8-24\nRekeyAfterTime=119-120\nRekeyTimeout=5-6\n\
            RejectAfterTime=179-180\nKeepaliveTimeout=10-11\nMaxHandshakeAttempts=17-18\n\
            RandomTrailers=on\nDisableCookies=off",
            key(4)
        );
        let parsed =
            Payload::input(&conf(&options).replace("Keepalive=25", "Keepalive=24-26")).unwrap();
        let row = &parsed.nodes[0];
        assert_eq!(row["amnezia"]["persistentkeepalive"], "24-26");
        assert_eq!(row["persistent_keepalive_interval"], 0);
        assert_eq!(row["amnezia"]["headerprotectionkey"], key(4));
        assert_eq!(row["amnezia"]["disablecookies"], "off");
        assert_eq!(
            Payload::input(parsed.raw.as_deref().unwrap())
                .unwrap()
                .nodes,
            parsed.nodes
        );
    }

    #[test]
    fn rejects_commands_ambiguous_routes_and_invalid_peers() {
        for value in [
            "PostUp=untrusted",
            "PreDown=untrusted",
            "Table=off",
            "ListenPort=51820",
            "FwMark=5",
            "Include=other.conf",
            "FutureExtension=1",
            "DNS=search.test",
        ] {
            assert_eq!(Payload::input(&conf(value)).err(), Some(OPTION));
        }
        assert_eq!(Payload::input(&(conf("") + "[Peer]\n")).err(), Some(PEER));
        for bad in [
            conf("MTU=1280\nmtu=1281"),
            conf("PrivateKey=bad"),
            conf("Jc=128"),
            conf("").replace("192.0.2.77", "127.0.0.1"),
            conf("").replace("10.77.0.1/32", "10.77.0.1/36"),
            conf("").replace("192.0.2.77", "2001:db8::77"),
            conf("").replace("AllowedIPs=10.77.0.1/32", ""),
            conf("").replace("Endpoint=", "Endpoint=bad@"),
            conf("").replace(&key(1), &key(0)),
        ] {
            assert!(Payload::input(&bad).is_err());
        }
    }

    #[test]
    fn qt_length_header_must_match_one_whole_stream() {
        let packed = pack(b"client");
        assert_eq!(unpack(&packed).unwrap(), "client");
        for n in [0u32, 1, 7, MAX_DOCUMENT as u32 + 1, u32::MAX] {
            let mut bad = packed.clone();
            bad[..4].copy_from_slice(&n.to_be_bytes());
            assert!(unpack(&bad).is_err());
        }
        for n in 0..packed.len() {
            assert!(unpack(&packed[..n]).is_err());
        }
        let mut corrupt = packed.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(unpack(&corrupt).is_err());
        assert!(unpack(&[packed.clone(), packed].concat()).is_err());
    }

    #[test]
    fn client_only_projection_strips_server_credentials_and_resolves_amnezia_dns() {
        let client = json!({
            "config":conf("DNS=$PRIMARY_DNS, $SECONDARY_DNS"),"port":51820,
            "client_ip":"10.77.0.2","client_priv_key":key(1),"server_pub_key":key(2),
            "psk_key":key(3),"allowed_ips":["10.77.0.1/32"],"mtu":1380,
            "client_pub_key":"discard-client-id"
        });
        let root = json!({
            "description":"Test profile","defaultContainer":"amnezia-wireguard",
            "dns1":"10.77.0.1","dns2":"192.0.2.53",
            "userName":"discard-admin","password":"discard-password",
            "containers":[{"container":"amnezia-wireguard","wireguard":{
                "transport_proto":"udp","server_priv_key":"discard-ssh","last_config":client.to_string()
            }}]
        });
        for text in [root.to_string(), uri(&root)] {
            let p = Payload::input(&text).unwrap();
            assert_eq!(p.metadata.title.as_deref(), Some("Test profile"));
            assert_eq!(p.nodes[0]["dns"], json!(["10.77.0.1", "192.0.2.53"]));
            assert_eq!(p.nodes[0]["allowed_ips"], json!(["10.77.0.1/32"]));
            assert_eq!(p.nodes[0]["mtu"], 1380);
            assert!(!serde_json::to_string(&p).unwrap().contains("discard-"));
            assert_eq!(
                Payload::input(p.raw.as_deref().unwrap()).unwrap().nodes,
                p.nodes
            );
            assert!(p.link.is_none());
        }
        let mut bad = root;
        bad["containers"][0]["wireguard"]["last_config"] = client;
        bad["containers"][0]["wireguard"]["last_config"]["allowed_ips"] = json!(["0.0.0.0/0"]);
        assert!(Payload::input(&uri(&bad)).is_err());
    }

    #[test]
    fn multi_container_exports_prioritize_the_default_and_roundtrip_without_the_envelope() {
        let xray = json!({
            "inbounds":[{"tag":"discard-inbound"}],
            "outbounds":[
                {"protocol":"shadowsocks","settings":{"servers":[{"address":"192.0.2.55",
                    "port":443,"method":"aes-128-gcm","password":"synthetic"}]}},
                {"protocol":"freedom"}
            ]
        });
        for last in [json!({"config":xray.to_string()}), xray] {
            let root = json!({"defaultContainer":"amnezia-xray","containers":[
                {"container":"amnezia-awg2","awg":{"last_config":{
                    "client_ip":"10.77.0.2","client_priv_key":key(1),"server_pub_key":key(2),
                    "allowed_ips":["10.77.0.1"],"hostName":"vpn.example.test","port":"443",
                    "Jc":4,"Jmax":"70","H1":"100-101","S3":12,"S4":"12","I1":"<r 8>"
                },"protocol_version":"2"}},
                {"container":"amnezia-openvpn","openvpn":{"last_config":"discard-unsupported"}},
                {"container":"amnezia-xray","xray":{"last_config":last.to_string()}}
            ]});
            let p = Payload::input(&uri(&root)).unwrap();
            assert_eq!(p.metadata.skipped, Some(1));
            assert_eq!(p.nodes.len(), 2);
            assert_eq!(p.nodes[0]["outbound"]["type"], "shadowsocks");
            assert_eq!(p.nodes[1]["amnezia"]["jc"], "4");
            assert!(p.raw.is_none());
            assert!(!serde_json::to_string(&p).unwrap().contains("discard-"));
            assert_eq!(
                Payload::input(&formats::export(&p).unwrap()).unwrap().nodes,
                p.nodes
            );
        }
    }

    #[test]
    fn rejects_full_access_keys_and_unsupported_or_recursive_exports() {
        for root in [
            json!({"containers":[{"container":"amnezia-wireguard","wireguard":{"server_priv_key":"ignored"}}],
                "userName":"admin","password":"ignored"}),
            json!({"containers":[],"api_key":"ignored"}),
            json!({"auth_data":{}}),
            json!({"containers":[{"container":"amnezia-xray","xray":{"last_config":{"config":"vpn://invalid"}}}]}),
            json!({"containers":[{"container":"amnezia-awg","awg":{"protocol_version":"99",
                "last_config":{"config":conf("I1=<t>")}}}]}),
        ] {
            assert!(Payload::input(&uri(&root)).is_err());
        }
    }

    #[test]
    fn mixed_feeds_keep_both_clients_without_retaining_a_management_key() {
        let admin = uri(
            &json!({"userName":"discard-admin","password":"discard-password",
            "containers":[{"container":"amnezia-wireguard","wireguard":{"server_priv_key":"discard-key"}}]}),
        );
        let client = uri(&json!({"containers":[{"container":"amnezia-wireguard",
            "wireguard":{"last_config":{"config":conf("")}}}]}));
        let awg = general_purpose::URL_SAFE_NO_PAD.encode(conf("I1=<t>"));
        let mixed = format!("{admin}\n{client}\namneziawg://{awg}");
        for text in [mixed.clone(), general_purpose::STANDARD.encode(mixed)] {
            let p = Payload::input(&text).unwrap();
            assert_eq!(p.nodes.len(), 2);
            assert_eq!(p.metadata.skipped, Some(1));
            assert!(p.raw.is_none() && p.link.is_none());
            assert!(!serde_json::to_string(&p).unwrap().contains(&admin));
            assert_eq!(
                Payload::input(&formats::export(&p).unwrap()).unwrap().nodes,
                p.nodes
            );
        }
    }
}
