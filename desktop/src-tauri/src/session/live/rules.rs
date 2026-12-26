//! The UI has one row per application. The relay has one per path and
//! protocol. Only return the logical order after confirming every member.
use super::*;

#[derive(Clone, Copy, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
enum Selector {
    #[default]
    Exact,
    Name,
    Contains,
}
#[derive(Clone, Copy, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Tcp,
    #[default]
    Both,
}
#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Target {
    Direct,
    Proxy,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    id: u32,
    path: String,
    #[serde(default, rename = "match")]
    selector: Selector,
    enabled: bool,
    target: Target,
    #[serde(default)]
    protocol: Transport,
}

#[derive(Clone)]
struct Group {
    state: RuleStatus,
    members: Vec<u32>,
}
#[derive(Clone)]
pub(super) struct Plan {
    groups: Vec<Group>,
}

fn validate(path: &str, exact: bool, enabled: bool) -> Result<()> {
    if !path.is_ascii()
        || path.len() > 259
        || path.bytes().any(|b| b.is_ascii_control())
        || path.contains(['*', '?', ',', ';', '|', '"', '/', '<', '>'])
        || !path.to_ascii_lowercase().ends_with(".exe")
        || path.rsplit('\\').next().is_none_or(|s| s.len() <= 4)
    {
        return Err("unsupported_path");
    }
    if exact {
        if path.len() < 7
            || !path.as_bytes()[0].is_ascii_alphabetic()
            || !path[1..].starts_with(":\\")
            || path[3..].contains(':')
            || path[3..]
                .split('\\')
                .any(|p| p.is_empty() || p.ends_with(['.', ' ']))
            || !crate::local::local_path(Path::new(path))
        {
            return Err("unsupported_path");
        }
        if enabled && !Path::new(path).is_file() {
            return Err("missing_executable");
        }
    } else if path.contains(['\\', ':']) {
        return Err("unsupported_path");
    }
    Ok(())
}

impl Plan {
    pub(super) fn build(inputs: Vec<Input>, listener: Listener) -> Result<(Self, Value, bool)> {
        if !(1..=64).contains(&inputs.len())
            || !inputs
                .iter()
                .any(|i| i.enabled && i.target == Target::Proxy)
        {
            return Err("no_rules");
        }
        let apps = if inputs
            .iter()
            .any(|i| i.selector == Selector::Contains && i.enabled)
        {
            crate::system::applications()?
        } else {
            vec![]
        };
        let mut groups = Vec::<Group>::new();
        let mut rules = Vec::new();
        let mut udp = false;
        for row in inputs {
            if row.id == 0
                || row.path.trim() != row.path
                || row.path.is_empty()
                || row.path.len() > 259
                || groups.iter().any(|g| g.state.id == row.id)
            {
                return Err("invalid_rule");
            }
            let paths = match row.selector {
                Selector::Name | Selector::Exact => vec![row.path],
                Selector::Contains => {
                    let needle = row.path.to_lowercase();
                    if !needle.chars().any(char::is_alphanumeric)
                        || needle.contains(['*', '?', '/', ';', ',', '|', '"'])
                        || matches!(needle.as_str(), "exe" | ".exe")
                    {
                        return Err("invalid_rule");
                    }
                    let matches: Vec<String> = apps
                        .iter()
                        .filter(|a| a.instances > 0 && a.path.to_lowercase().contains(&needle))
                        .map(|a| a.path.clone())
                        .collect();
                    if matches.is_empty() && row.enabled {
                        return Err("no_matches");
                    }
                    matches
                }
            };
            let proxy = row.target == Target::Proxy;
            let mut members = vec![];
            for path in paths {
                validate(&path, row.selector != Selector::Name, row.enabled)?;
                for transport in ["tcp", "udp"] {
                    if transport == "udp" {
                        if row.protocol == Transport::Tcp {
                            continue;
                        }
                        udp |= proxy;
                    }
                    if rules.len() >= 128 {
                        return Err("too_many_rules");
                    }
                    let id = rules.len() as u32 + 1;
                    let mut r = json!({"id":id,"exe":path,"port":0,"protocol":transport,
                        "enabled":row.enabled,"action":if proxy {"proxy"}else{"direct"}});
                    if proxy {
                        r["profile_port"] = json!(listener.port)
                    }
                    members.push(id);
                    rules.push(r);
                }
            }
            groups.push(Group {
                state: RuleStatus {
                    id: row.id,
                    enabled: row.enabled,
                    profile_port: proxy.then_some(listener.port),
                },
                members,
            })
        }
        let start = json!({"op":"start","port":listener.port,"pid":listener.pid,"profiles":[],"rules":rules});
        if serde_json::to_vec(&start)
            .map_err(|_| "invalid_rule")?
            .len()
            >= 96 * 1024
        {
            return Err("too_many_rules");
        }
        Ok((Self { groups }, start, udp))
    }

    pub(super) fn verify(&self, report: &mut BridgeReport) -> Result<()> {
        let mut actual = report.rules.iter();
        for group in &self.groups {
            for id in &group.members {
                let row = actual.next().ok_or("mismatch")?;
                if row.id != *id
                    || row.enabled != group.state.enabled
                    || row.profile_port != group.state.profile_port
                {
                    return Err("mismatch");
                }
            }
        }
        if actual.next().is_some() {
            return Err("mismatch");
        }
        report.rules = self.groups.iter().map(|g| g.state.clone()).collect();
        Ok(())
    }

    fn index(&self, id: u32) -> Result<usize> {
        self.groups
            .iter()
            .position(|g| g.state.id == id)
            .ok_or("invalid_rule")
    }
    pub(super) fn toggle(&mut self, id: u32, enabled: bool) -> Result<Vec<Value>> {
        let i = self.index(id)?;
        let group = &mut self.groups[i];
        if group.members.is_empty() {
            return Err("no_matches");
        }
        group.state.enabled = enabled;
        Ok(group
            .members
            .iter()
            .map(|physical| json!({"op":"toggle","id":physical,"enabled":enabled}))
            .collect())
    }

    pub(super) fn reorder(&mut self, id: u32, position: usize) -> Result<Vec<Value>> {
        let from = self.index(id)?;
        if !(1..=self.groups.len()).contains(&position) {
            return Err("invalid_position");
        }
        let to = position - 1;
        let group = self.groups.remove(from);
        let before: usize = self.groups[..to].iter().map(|g| g.members.len()).sum();
        let mut ids = group.members.clone();
        let pos = if from > to {
            ids.reverse();
            before + 1
        } else {
            before + ids.len()
        };
        self.groups.insert(to, group);
        Ok(ids
            .into_iter()
            .map(|physical| json!({"op":"move","id":physical,"position":pos}))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> (Plan, Value, bool) {
        Plan::build(serde_json::from_value(json!([
            {"id":5,"path":"a.exe","match":"name","enabled":true,"target":"proxy"},
            {"id":2,"path":"b.exe","match":"name","enabled":true,"target":"direct","protocol":"tcp"},
            {"id":8,"path":"c.exe","match":"name","enabled":false,"target":"proxy"}
        ])).unwrap(),Listener{port:2316,pid:8}).unwrap()
    }
    #[test]
    fn mixed_rules_round_trip_and_grouped_move() {
        let (mut plan, start, udp) = plan();
        assert!(udp);
        let wire = start["rules"].as_array().unwrap();
        assert_eq!(wire.len(), 5);
        assert!(wire[2].get("profile_port").is_none());
        let mut rows: Vec<RuleStatus> = wire
            .iter()
            .map(|r| serde_json::from_value(r.clone()).unwrap())
            .collect();
        for (id, pos) in [(5, 3), (8, 1), (2, 2)] {
            for cmd in plan.reorder(id, pos).unwrap() {
                let ix = rows
                    .iter()
                    .position(|r| r.id == cmd["id"].as_u64().unwrap() as u32)
                    .unwrap();
                let row = rows.remove(ix);
                rows.insert(cmd["position"].as_u64().unwrap() as usize - 1, row)
            }
            let mut report = BridgeReport {
                rules: rows.clone(),
                ..Default::default()
            };
            plan.verify(&mut report).unwrap();
            assert_eq!(report.rules[pos - 1].id, id);
        }
        let cmds = plan.toggle(8, true).unwrap();
        assert_eq!(cmds.len(), 2);
        let mut partial = BridgeReport {
            rules: rows,
            ..Default::default()
        };
        partial.rules[0].enabled = true;
        assert!(plan.verify(&mut partial).is_err());
    }
    #[test]
    fn user_input_cannot_smuggle_another_selector() {
        for bad in [
            "*.exe",
            "a;b.exe",
            "temp\\a.exe",
            "garbage.exe,ok.exe",
            "x:bad.exe",
            "a.exe\n",
        ] {
            assert!(validate(bad, false, true).is_err())
        }
    }
}
