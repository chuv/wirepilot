//! Proxifier XML profiles share the rule format across Windows and macOS.
//! A profile can include proxy credentials. Deserialize only its own RuleList.
use super::{
    Result,
    projection::{INVALID, MAX_ROWS, Protocol, Row, selectors, skip},
};
use quick_xml::{Reader, events::Event};
use serde::Deserialize;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Text {
    #[serde(rename = "$text", default)]
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    #[serde(rename = "@type")]
    kind: String,
    #[serde(rename = "$text", default)]
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Rule {
    #[serde(rename = "@enabled")]
    enabled: String,
    #[serde(default)]
    applications: Text,
    #[serde(default)]
    targets: Text,
    #[serde(default)]
    ports: Text,
    #[serde(rename = "Name")]
    _name: Option<Text>,
    action: Action,
}

fn rule(xml: &str, last: bool, mac: bool) -> Row {
    let Ok(r) = quick_xml::de::from_str::<Rule>(xml) else {
        // Includes network interface conditions and duplicate fields.
        return skip("invalid");
    };
    let enabled = match r.enabled.as_str() {
        "true" => true,
        "false" => false,
        _ => return skip("invalid"),
    };
    let direct = match r.action.kind.as_str() {
        "Direct" if r.action.id.is_empty() => true,
        "Proxy" if !r.action.id.is_empty() && r.action.id.bytes().all(|b| b.is_ascii_digit()) => {
            false
        }
        _ => return skip("action"),
    };
    let apps = r.applications.text.trim();
    let targets = r.targets.text.trim();
    if !matches!(r.ports.text.trim(), "" | "*") {
        return skip("target");
    }
    if !matches!(targets, "" | "*") {
        if apps.is_empty()
            && direct
            && targets.to_ascii_lowercase().split(';').all(|s| {
                matches!(
                    s.trim(),
                    "localhost" | "127.0.0.1" | "::1" | "%computername%"
                )
            })
        {
            return skip("loopback");
        }
        return skip("target");
    }
    if apps.is_empty() && last {
        return skip("default");
    }
    // Both clients proxify TCP. Profile-wide UDP blocking options are not
    // selectors and must never turn a TCP rule into a UDP route.
    selectors(apps, enabled, Protocol::Tcp, direct, true, mac)
}

pub(super) fn parse(text: &str, mac: bool) -> Result<Vec<Row>> {
    let platform: &[u8] = if mac { b"MacOSX" } else { b"Windows" };
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    let (mut depth, mut root, mut list, mut inside) = (0u32, false, false, false);
    let mut start = None;
    let mut rows = Vec::new();
    loop {
        let offset = reader.buffer_position() as usize;
        match reader.read_event().map_err(|_| INVALID)? {
            Event::Start(tag) => {
                // Serde maps prefixed names to their local names. Don't let an
                // unrelated XML namespace supply a selector or condition.
                if tag.name().as_ref().contains(&b':') {
                    return Err(INVALID);
                }
                for (i, attr) in tag.attributes().enumerate() {
                    let attr = attr.map_err(|_| INVALID)?;
                    let key = attr.key.as_ref();
                    if i >= 32
                        || key == b"xmlns"
                        || key.contains(&b':')
                        || (depth == 0 && key == b"platform" && attr.value.as_ref() != platform)
                    {
                        return Err(INVALID);
                    }
                }
                if depth == 0 {
                    if root || tag.name().as_ref() != b"ProxifierProfile" {
                        return Err(INVALID);
                    }
                    root = true;
                } else if depth == 1 && tag.name().as_ref() == b"RuleList" {
                    if list || tag.attributes().next().is_some() {
                        return Err(INVALID);
                    }
                    list = true;
                    inside = true;
                } else if inside && depth == 2 {
                    if rows.len() >= MAX_ROWS {
                        return Err(INVALID);
                    }
                    start = (tag.name().as_ref() == b"Rule").then_some(offset);
                }
                depth += 1;
                if depth > 40 {
                    return Err(INVALID);
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(INVALID)?;
                if inside && depth == 2 {
                    rows.push(
                        start
                            .take()
                            .map(|pos| &text[pos..reader.buffer_position() as usize]),
                    );
                } else if depth == 1 {
                    inside = false
                }
            }
            Event::DocType(_) | Event::PI(_) => return Err(INVALID),
            Event::Decl(_) if offset != 0 => return Err(INVALID),
            Event::Text(t) if depth == 0 && !t.iter().all(u8::is_ascii_whitespace) => {
                return Err(INVALID);
            }
            Event::CData(_) | Event::GeneralRef(_) if depth == 0 => return Err(INVALID),
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 || !list {
        return Err(INVALID);
    }
    let count = rows.len();
    Ok(rows
        .into_iter()
        .enumerate()
        .map(|(i, r)| r.map_or_else(|| skip("invalid"), |src| rule(src, i + 1 == count, mac)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(rules: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <ProxifierProfile version="101" platform="MacOSX" product_id="2" product_minver="200">
                <Options><BlockUDP443 enabled="true"/></Options>
                <ProxyList><Proxy id="100" type="SOCKS5"><Password>private</Password></Proxy></ProxyList>
                <RuleList>{rules}</RuleList>
            </ProxifierProfile>"#
        )
    }

    #[test]
    fn mac_names_and_bundle_ids_preserve_order_and_tcp_scope() {
        let xml = profile(
            r#"<Rule enabled="true"><Name>private</Name><Applications>com.apple.Safari; &quot;Sample App&quot;</Applications><Action type="Proxy">100</Action></Rule>
            <Rule enabled="false"><Applications>Mail</Applications><Action type="Direct"/></Rule>"#,
        );
        let rows = parse(&xml, true).unwrap();
        assert!(matches!(
            &rows[..],
            [
                Row::Rule { apps, enabled: true, protocol: Protocol::Tcp, direct: false, .. },
                Row::Rule { apps: other, enabled: false, protocol: Protocol::Tcp, direct: true, .. }
            ] if apps == "com.apple.Safari;Sample App" && other == "Mail"
        ));
        assert!(!serde_json::to_string(&rows).unwrap().contains("private"));
    }

    #[test]
    fn ignores_built_ins_but_retains_restricted_rows_for_review() {
        let xml = profile(
            r#"<Rule enabled="true"><Targets>localhost; 127.0.0.1; ::1; %ComputerName%</Targets><Action type="Direct"/></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Action type="Block"/></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Action type="Chain">100</Action></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Action type="Proxy">100</Action><Ports>443</Ports></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Targets>example.test</Targets><Action type="Direct"/></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Action type="Direct"/><Action type="Direct"/></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Action type="Direct"/><Interface>1</Interface></Rule>
            <Rule enabled="true"><Applications>Safari</Applications><Action type="Direct"/><Targets><Mask/></Targets></Rule>
            <Rule enabled="true"><Applications>Safari*</Applications><Action type="Direct"/></Rule>
            <Rule enabled="true"><Applications>pid=1234</Applications><Action type="Direct"/></Rule>
            <Rule enabled="true"><Name>Default</Name><Action type="Proxy">100</Action></Rule>"#,
        );
        let rows = serde_json::to_value(parse(&xml, true).unwrap()).unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 11);
        assert_eq!(rows[0]["skip"], "loopback");
        assert_eq!(rows[10]["skip"], "default");
        for r in &rows[1..10] {
            assert_eq!(r["harmless"], false);
        }
    }

    #[test]
    fn refuses_ambiguous_documents_and_cross_platform_profiles() {
        let xml = profile(r#"<Rule enabled="true"><Action type="Direct"/></Rule>"#);
        assert!(parse(&xml, false).is_err());
        assert!(parse(&xml.replace("MacOSX", "Windows"), true).is_err());
        for input in [
            format!("{xml}garbage"),
            format!("{xml}{xml}"),
            xml.replace("RuleList>", "prefix:RuleList>"),
            xml.replace("<Action", "<Action xmlns=\"urn:test\""),
            xml.replace("<RuleList>", "<?other?><RuleList>"),
            xml.replace("<RuleList>", "<RuleList/><RuleList>"),
            profile(&"<Rule/>".repeat(MAX_ROWS + 1)),
        ] {
            assert!(parse(&input, true).is_err());
        }
    }
}
