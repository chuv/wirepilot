//! The controller and its worker validate and stage the same routing changes.
use super::rules::{self, Action, Protocol, Result, Rule, port_if_present};
use serde::{Deserialize, Serialize};
use wirepilot::{Listener, MAX_PROFILES};

#[cfg(test)]
mod tests;

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Request {
    Start {
        port: u16,
        pid: u32,
        #[serde(default)]
        profiles: Vec<Listener>,
        rules: Vec<Rule>,
    },
    Toggle {
        id: u32,
        enabled: bool,
    },
    Move {
        id: u32,
        position: usize,
    },
    Bind {
        #[serde(
            default,
            deserialize_with = "port_if_present",
            skip_serializing_if = "Option::is_none"
        )]
        port: Option<u16>,
        pid: u32,
    },
    Status {},
    Recover {
        pid: Option<u32>,
        #[serde(default)]
        profiles: Vec<Listener>,
    },
    Quit {},
}

#[derive(Clone)]
pub(super) struct Plan {
    pub profiles: Vec<Listener>,
    pub rules: Vec<Rule>,
}

impl Plan {
    pub fn syncable(&self) -> bool {
        self.profiles.len() == 1
            && self.rules.iter().all(|r| r.port == 0 && r.host.is_none())
            && self.rules.iter().any(|r| r.action == Action::Proxy)
    }

    pub fn new(
        port: u16,
        pid: u32,
        mut profiles: Vec<Listener>,
        mut rules: Vec<Rule>,
    ) -> Result<Self> {
        if profiles.len() >= MAX_PROFILES {
            return Err("invalid_start");
        }
        profiles.insert(0, Listener { port, pid });
        for (i, p) in profiles.iter().enumerate() {
            if p.pid == 0
                || p.port < 1024
                || matches!(p.port, 34010 | 34011)
                || profiles[..i]
                    .iter()
                    .any(|other| p.port == other.port || p.pid == other.pid)
            {
                return Err("invalid_start");
            }
        }
        rules::validate(&rules)?;
        for rule in &mut rules {
            if rule.action == Action::Direct {
                if rule.profile_port.is_some() {
                    return Err("invalid_rule");
                }
                continue;
            }
            // ProxyBridge caches UDP mappings by source port across rule changes.
            // Do not mix multiple exits until socket reuse is covered.
            if profiles.len() > 1 && rule.protocol == Protocol::Udp {
                return Err("multiprofile_udp_unsupported");
            }
            let target = *rule.profile_port.get_or_insert(port);
            if !profiles.iter().any(|p| p.port == target) {
                return Err("unknown_profile");
            }
        }
        Ok(Self { profiles, rules })
    }

    pub fn start(&self) -> Request {
        let first = self.profiles[0];
        Request::Start {
            port: first.port,
            pid: first.pid,
            profiles: self.profiles[1..].to_vec(),
            rules: self.rules.clone(),
        }
    }

    fn index(&self, id: u32) -> Result<usize> {
        self.rules
            .iter()
            .position(|r| r.id == id)
            .ok_or("unknown_rule")
    }

    // Only the owner may change. The native config and the rules keep the port.
    fn rebind(&mut self, listener: Listener) -> Result<()> {
        let slot = self
            .profiles
            .iter_mut()
            .find(|p| p.port == listener.port)
            .ok_or("unknown_profile")?;
        if listener.pid == 0 {
            return Err("profile_offline");
        }
        *slot = listener;
        Ok(())
    }

    pub fn next(&self, command: &Request) -> Result<Self> {
        let mut next = self.clone();
        let default = self.profiles[0].port;
        match command {
            Request::Toggle { id, enabled } => next.rules[self.index(*id)?].enabled = *enabled,
            Request::Move { id, position } => {
                rules::position(*position, self.rules.len())?;
                let row = next.rules.remove(self.index(*id)?);
                next.rules.insert(position - 1, row);
            }
            Request::Bind { port, pid } => next.rebind(Listener {
                port: port.unwrap_or(default),
                pid: *pid,
            })?,
            Request::Recover { pid, profiles } => {
                if let Some(pid) = pid {
                    next.rebind(Listener {
                        port: default,
                        pid: *pid,
                    })?;
                }
                for (i, p) in profiles.iter().enumerate() {
                    if (pid.is_some() && p.port == default)
                        || profiles[..i].iter().any(|other| p.port == other.port)
                    {
                        return Err("invalid_recovery");
                    }
                    next.rebind(*p)?;
                }
            }
            Request::Status {} => {}
            _ => return Err("already_started"),
        }
        if next
            .profiles
            .iter()
            .enumerate()
            .any(|(i, p)| next.profiles[..i].iter().any(|other| p.pid == other.pid))
        {
            return Err("profile_offline");
        }
        Ok(next)
    }

    /// Check the candidate, including any overlapping rule made effective by
    /// the change. Another application's dead profile must not prevent edits.
    pub fn require_online(
        &self,
        command: &Request,
        online: impl Fn(&Listener) -> bool,
    ) -> Result<()> {
        let changed = match command {
            Request::Toggle { id, .. } | Request::Move { id, .. } => {
                Some(&self.rules[self.index(*id)?])
            }
            _ => None,
        };
        for profile in &self.profiles {
            let needed = if let Some(rule) = changed {
                self.rules.iter().any(|r| {
                    (r.enabled || r.id == rule.id)
                        && r.profile_port == Some(profile.port)
                        && r.overlaps(rule)
                })
            } else if let Request::Bind { port, .. } = command {
                profile.port == port.unwrap_or(self.profiles[0].port)
            } else {
                true
            };
            if needed && !online(profile) {
                return Err("profile_offline");
            }
        }
        Ok(())
    }
}
