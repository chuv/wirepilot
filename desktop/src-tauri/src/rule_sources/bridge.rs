//! ProxyBridge 3 exports the same list on both platforms. Saved settings and
//! 4.x profiles differ, including how a rule refers to a particular proxy.
use super::{
    Result,
    projection::{INVALID, MAX_ROWS, Protocol, Row, selectors, skip},
};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

// ProxyBridge's Windows JSON reader takes the first occurrence of a key,
// serde_json::Value the last. Reject duplicate keys before projecting a rule:
// a repeated TargetHosts, for example, could otherwise remove a restriction.
enum Document {
    Root,
    List,
    Entry,
}

impl<'de> DeserializeSeed<'de> for Document {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<Value, D::Error> {
        match self {
            Self::Root => d.deserialize_any(self),
            Self::List => d.deserialize_seq(self),
            Self::Entry => d.deserialize_map(self),
        }
    }
}

impl<'de> Visitor<'de> for Document {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a ProxyBridge profile or rule export")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> std::result::Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = fields.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom(INVALID));
            }
            let value = match key.as_str() {
                "proxyRules" | "proxyConfigs" | "ProxyRules" | "ProxyConfigs"
                    if matches!(self, Self::Root) =>
                {
                    fields.next_value_seed(Self::List)?
                }
                _ => fields.next_value()?,
            };
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> std::result::Result<Value, A::Error> {
        let mut entries = Vec::new();
        while let Some(item) = list.next_element_seed(Self::Entry)? {
            if entries.len() == MAX_ROWS {
                return Err(A::Error::custom(INVALID));
            }
            entries.push(item);
        }
        Ok(Value::Array(entries))
    }
}

pub(super) fn parse(text: &str, mac: bool) -> Result<Vec<Row>> {
    let mut reader = serde_json::Deserializer::from_str(text);
    let file = Document::Root
        .deserialize(&mut reader)
        .map_err(|_| INVALID)?;
    reader.end().map_err(|_| INVALID)?;
    let rows = if let Some(export) = file.as_array() {
        export
    } else {
        let (expected, other) = if mac {
            ("proxyRules", "ProxyRules")
        } else {
            ("ProxyRules", "proxyRules")
        };
        if file.get(other).is_some() {
            return Err(INVALID);
        }
        file[expected].as_array().ok_or(INVALID)?
    };
    Ok(rows.iter().map(|r| project(&file, r, mac)).collect())
}

fn unrestricted(value: &Value) -> bool {
    matches!(value.as_str(), Some("" | "*"))
}

fn project(file: &Value, rule: &Value, mac: bool) -> Row {
    let Some(fields) = rule.as_object() else {
        return skip("invalid");
    };
    let camel = mac || file.is_array();
    let common = if camel {
        [
            "processNames",
            "enabled",
            "targetHosts",
            "targetPorts",
            "protocol",
            "action",
        ]
    } else {
        [
            "ProcessName",
            "IsEnabled",
            "TargetHosts",
            "TargetPorts",
            "Protocol",
            "Action",
        ]
    };
    let extras = if mac {
        &["localId", "name", "includeLocalhost"][..]
    } else if camel {
        &[]
    } else {
        &[
            "Name",
            "TargetDomains",
            "LocalhostViaProxy",
            "ProxyConfigId",
        ][..]
    };
    if fields
        .keys()
        .any(|k| !common.contains(&k.as_str()) && !extras.contains(&k.as_str()))
        || ["localId", "name", "Name"]
            .iter()
            .any(|k| fields.get(*k).is_some_and(|v| !v.is_string()))
        || fields
            .get("ProxyConfigId")
            .is_some_and(|v| !valid_win_id(v))
    {
        return skip("invalid");
    }
    let [apps, enabled, hosts, ports, protocol, action] = common;
    let (Some(apps), Some(enabled)) = (rule[apps].as_str(), rule[enabled].as_bool()) else {
        return skip("invalid");
    };
    if !unrestricted(&rule[hosts])
        || !unrestricted(&rule[ports])
        || fields
            .get("TargetDomains")
            .is_some_and(|v| !unrestricted(v))
    {
        return skip("target");
    }
    // Windows moved its global setting to individual rules. An explicit
    // per-rule false overrides the old setting during profile migration.
    let localhost = if mac {
        fields.get("includeLocalhost")
    } else {
        fields
            .get("LocalhostViaProxy")
            .or_else(|| file.get("LocalhostViaProxy"))
    };
    if localhost.is_some_and(|v| v != false) {
        return skip("localhost");
    }
    let Some(route) = rule[action]
        .as_str()
        .and_then(|action| route(file, rule, action, mac))
    else {
        return skip("action");
    };
    // ProxyBridge leaves UDP direct for an HTTP proxy. Never broaden that
    // rule when WirePilot's selected provider also supports UDP.
    let protocol = match rule[protocol].as_str() {
        Some("TCP") => Protocol::Tcp,
        Some("BOTH") if route == Route::Http => Protocol::Tcp,
        Some("BOTH") => Protocol::Both,
        Some("UDP") if mac && route != Route::Http => Protocol::Udp,
        _ => return skip("protocol"),
    };
    selectors(apps, enabled, protocol, route == Route::Direct, false, mac)
}

fn valid_win_id(id: &Value) -> bool {
    id.as_u64().is_some_and(|id| u32::try_from(id).is_ok())
}

#[derive(PartialEq)]
enum Route {
    Direct,
    Proxy,
    Http,
}

fn proxy(kind: &Value) -> Option<Route> {
    match kind.as_str()? {
        s if s.eq_ignore_ascii_case("socks5") => Some(Route::Proxy),
        s if s.eq_ignore_ascii_case("http") => Some(Route::Http),
        _ => None,
    }
}

fn route(file: &Value, rule: &Value, action: &str, mac: bool) -> Option<Route> {
    if action == "DIRECT" {
        return Some(Route::Direct);
    }
    if matches!(action, "BLOCK" | "") || (!mac && action != "PROXY") {
        return None;
    }
    let (configs, id, kind, default, legacy) = if mac {
        ("proxyConfigs", "id", "type", "defaultProxyId", "proxyType")
    } else {
        (
            "ProxyConfigs",
            "Id",
            "Type",
            "DefaultProxyConfigId",
            "ProxyType",
        )
    };
    // Version 3 has one proxy and no reference. A list-only export does not
    // carry the type, so preserve the protocol selected in the rule.
    if file.get(configs).is_none()
        && rule.get("ProxyConfigId").is_none()
        && file.get(default).is_none()
    {
        if action != "PROXY" {
            return None;
        }
        return file.get(legacy).map_or(Some(Route::Proxy), proxy);
    }
    let proxies = file[configs].as_array()?;
    if proxies.is_empty() {
        return None;
    }
    // macOS stores a string id directly in action. Windows stores a numeric
    // id separately. DEFAULT and 0 follow the profile's default or first proxy.
    let use_default = if mac {
        action == "DEFAULT"
    } else {
        rule["ProxyConfigId"].as_u64()? == 0
    };
    let selected = if use_default {
        let preferred = &file[default];
        if (mac && !preferred.is_null() && !preferred.is_string())
            || (!mac && file.get(default).is_some() && !valid_win_id(preferred))
        {
            return None;
        }
        proxies
            .iter()
            .find(|p| p[id] == *preferred)
            .unwrap_or(&proxies[0])
    } else if mac {
        proxies.iter().find(|p| p[id] == action)?
    } else {
        proxies.iter().find(|p| p[id] == rule["ProxyConfigId"])?
    };
    let key = &selected[id];
    if (mac
        && !key
            .as_str()
            .is_some_and(|s| !matches!(s, "" | "DIRECT" | "BLOCK" | "DEFAULT")))
        || (!mac && (!valid_win_id(key) || key == 0))
        || proxies.iter().filter(|p| p[id] == *key).count() != 1
    {
        return None;
    }
    proxy(&selected[kind])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn preview(doc: Value, mac: bool) -> Value {
        serde_json::to_value(parse(&doc.to_string(), mac).unwrap()).unwrap()
    }

    fn portable(apps: &str, action: &str) -> Value {
        json!({
            "processNames":apps, "enabled":true, "protocol":"BOTH", "action":action,
            "targetHosts":"*", "targetPorts":"*"
        })
    }

    #[test]
    fn conflicting_json_fields_cannot_drop_a_scope_or_override_a_route() {
        for doc in [
            r#"{"ProxyRules":[],"ProxyRules":[]}"#,
            r#"{"ProxyRules":[{"TargetHosts":"example.test","TargetHosts":"*"}]}"#,
            r#"{"ProxyRules":[],"ProxyConfigs":[{"Type":"CHAIN","Type":"HTTP"}]}"#,
            r#"[{"action":"BLOCK","action":"PROXY"}]"#,
            r#"[] trailing"#,
        ] {
            assert!(parse(doc, false).is_err());
        }
    }

    #[test]
    fn v3_cross_platform_export_and_saved_preferences() {
        for (mac, app) in [(false, "example.exe"), (true, "org.example.Editor")] {
            let rule = portable(app, "PROXY");
            let out = preview(json!([rule]), mac);
            assert_eq!(
                out[0],
                json!({"apps":app, "enabled":true, "protocol":"both", "direct":false})
            );
        }
        let legacy = json!({
            "proxyType":"http", "proxyRules":[portable("/usr/bin/curl", "PROXY")]
        });
        assert_eq!(preview(legacy, true)[0]["protocol"], "tcp");
        let legacy = json!({"ProxyType":"SOCKS5", "ProxyRules":[{
            "ProcessName":"sample.exe", "TargetHosts":"*", "TargetPorts":"*",
            "Protocol":"BOTH", "Action":"PROXY", "IsEnabled":false
        }]});
        assert_eq!(
            preview(legacy, false)[0],
            json!({
                "apps":"sample.exe", "enabled":false, "direct":false, "protocol":"both"
            })
        );
    }

    #[test]
    fn windows_profiles_handle_names_defaults_and_per_rule_localhost() {
        let mut rule = json!({
            "ProcessName":"example.exe", "Name":"sensitive", "TargetHosts":"*",
            "TargetDomains":"*", "TargetPorts":"*", "Protocol":"BOTH", "Action":"PROXY",
            "IsEnabled":true, "LocalhostViaProxy":false, "ProxyConfigId":0
        });
        let mut rules = vec![rule.clone()];
        for id in [5, 6, 8, 99] {
            rule["ProxyConfigId"] = json!(id);
            rules.push(rule.clone());
        }
        rule["Action"] = json!("DIRECT");
        rules.push(rule.clone());
        rule.as_object_mut().unwrap().remove("LocalhostViaProxy");
        rules.push(rule);
        let mut file = json!({
            "LocalhostViaProxy":true, "DefaultProxyConfigId":6, "ProxyRules":rules,
            "ProxyConfigs":[{"Id":5,"Type":"SOCKS5","Username":"sensitive"},
                            {"Id":6,"Type":"HTTP"}, {"Id":8,"Type":"CHAIN","Chain":[5,6]}]
        });
        let rows = preview(file.clone(), false);
        assert_eq!(rows[0]["protocol"], "tcp");
        assert_eq!(rows[1]["protocol"], "both");
        assert_eq!(rows[2]["protocol"], "tcp");
        assert_eq!(rows[3]["skip"], "action");
        assert_eq!(rows[4]["skip"], "action");
        assert_eq!(rows[5]["direct"], true);
        assert_eq!(rows[6]["skip"], "localhost");
        assert!(!rows.to_string().contains("sensitive"));
        file["DefaultProxyConfigId"] = json!(0);
        assert_eq!(preview(file, false)[0]["protocol"], "both");
    }

    #[test]
    fn mac_profiles_preserve_app_patterns_order_and_udp_and_hide_proxy_ids() {
        let mut rule = portable("org.example.Tools; /Applications/Tools.app/*", "DEFAULT");
        rule["localId"] = json!("sensitive-id");
        rule["name"] = json!("sensitive");
        rule["includeLocalhost"] = json!(false);
        let mut udp = portable("/usr/bin/curl", "sensitive-proxy");
        udp["protocol"] = json!("UDP");
        udp["enabled"] = json!(false);
        let mut file = json!({
            "proxyConfigs":[{"id":"sensitive-proxy","type":"socks5"}, {"id":"web","type":"http"},
                            {"id":"hops","type":"chain"}],
            "defaultProxyId":"web",
            "proxyRules":[rule, udp, portable("/usr/bin/nc","DIRECT")]
        });
        assert_eq!(
            preview(file.clone(), true),
            json!([
                {"apps":"org.example.Tools;/Applications/Tools.app","enabled":true,"direct":false,"protocol":"tcp"},
                {"apps":"/usr/bin/curl","enabled":false,"direct":false,"protocol":"udp"},
                {"apps":"/usr/bin/nc","enabled":true,"direct":true,"protocol":"both"}
            ])
        );
        file["defaultProxyId"] = Value::Null;
        assert_eq!(preview(file.clone(), true)[0]["protocol"], "both");
        file["defaultProxyId"] = json!("hops");
        assert_eq!(preview(file, true)[0]["skip"], "action");
    }

    #[test]
    fn cannot_flatten_restrictions_broken_references_or_unknown_fields() {
        let good = portable("/usr/bin/curl", "http-id");
        let mut rules = Vec::new();
        for (field, value) in [
            ("enabled", json!(1)),
            ("targetHosts", json!("example.test")),
            ("targetPorts", json!("443")),
            ("targetPorts", json!(" ")),
            ("includeLocalhost", json!(true)),
            ("includeLocalhost", Value::Null),
            ("action", json!("BLOCK")),
            ("action", json!("missing")),
            ("action", json!("ambiguous")),
            ("protocol", json!("UDP")),
            ("protocol", json!("OTHER")),
            ("extra", json!(false)),
        ] {
            let mut r = good.clone();
            r[field] = value;
            rules.push(r);
        }
        let rows = preview(
            json!({
                "proxyConfigs":[{"id":"http-id","type":"http"}, {"id":"ambiguous","type":"socks5"},
                                {"id":"ambiguous","type":"chain"}], "proxyRules":rules
            }),
            true,
        );
        assert_eq!(rows.as_array().unwrap().len(), 12);
        for row in rows.as_array().unwrap() {
            assert!(row["skip"].is_string());
            assert_eq!(row["harmless"], false);
        }
        assert!(parse(r#"{"proxyRules":[],"ProxyRules":[]}"#, true).is_err());
        assert!(parse(r#"{"proxyRules":[]}"#, false).is_err());
        assert!(parse(r#"{"ProxyRules":[]}"#, true).is_err());
        assert!(parse(&json!(vec![good; MAX_ROWS + 1]).to_string(), true).is_err());
    }
}
