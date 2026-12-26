use super::*;
use serde_json::json;

const FIRST: Listener = Listener {
    port: 12334,
    pid: 91,
};
const SECOND: Listener = Listener {
    port: 12335,
    pid: 92,
};

fn rule(id: u32) -> Rule {
    serde_json::from_value(json!({
        "id": id, "exe": format!(r"C:\app{id}\test.exe"), "port":443, "action":"proxy", "enabled":true
    })).unwrap()
}

fn pair() -> Plan {
    let second = Rule {
        profile_port: Some(SECOND.port),
        ..rule(2)
    };
    Plan::new(FIRST.port, FIRST.pid, vec![SECOND], vec![rule(1), second]).unwrap()
}

#[cfg(feature = "desktop")]
#[test]
fn udp_dns_stays_exempt_for_browsers_and_other_apps_after_reordering_or_toggling() {
    let proxy = Rule {
        exe: "Chrome.exe".into(),
        port: 0,
        protocol: Protocol::Udp,
        ..rule(1)
    };
    let direct = Rule {
        id: 2,
        exe: r"C:\Work\chrome.exe".into(),
        action: Action::Direct,
        ..proxy.clone()
    };
    let other = Rule {
        id: 3,
        exe: "editor.exe".into(),
        ..proxy.clone()
    };
    let explicit = Rule {
        port: 53,
        ..proxy.clone()
    };
    assert!(Plan::new(FIRST.port, FIRST.pid, vec![], vec![explicit]).is_err());
    let plan = Plan::new(FIRST.port, FIRST.pid, vec![], vec![direct, proxy, other]).unwrap();
    assert!(plan.syncable());
    let moved = plan.next(&Request::Move { id: 1, position: 1 }).unwrap();
    let disabled = moved
        .next(&Request::Toggle {
            id: 1,
            enabled: false,
        })
        .unwrap();
    assert!(rules::RESERVED_PORTS.contains(&53));
    for (current, browser_proxy) in [(plan, false), (moved, true), (disabled, false)] {
        // All application rules follow the same three native exclusions.
        assert_eq!(rules::position(1, current.rules.len()).unwrap(), 4);
        for (exe, expected) in [
            (r"C:\Work\chrome.exe", browser_proxy),
            (r"C:\Work\editor.exe", true),
        ] {
            for dns in ["192.168.1.1:53", "192.0.2.2:53", "[2001:db8::1]:53"] {
                assert!(!rules::protects(
                    &current.rules,
                    exe,
                    dns.parse().unwrap(),
                    Protocol::Udp
                ));
            }
            assert_eq!(
                rules::protects(
                    &current.rules,
                    exe,
                    "192.0.2.2:443".parse().unwrap(),
                    Protocol::Udp
                ),
                expected
            );
        }
    }
}

#[test]
fn profiles_are_unique_and_bounded() {
    for bad in [
        FIRST,
        Listener {
            pid: FIRST.pid,
            ..SECOND
        },
        Listener {
            port: FIRST.port,
            ..SECOND
        },
        Listener { pid: 0, ..SECOND },
        Listener {
            port: 1023,
            ..SECOND
        },
        Listener {
            port: 34010,
            ..SECOND
        },
        Listener {
            port: 34011,
            ..SECOND
        },
    ] {
        assert!(Plan::new(FIRST.port, FIRST.pid, vec![bad], vec![rule(1)]).is_err());
    }
    let mut additional: Vec<_> = (1..=MAX_PROFILES)
        .map(|i| Listener {
            port: FIRST.port + i as u16,
            pid: FIRST.pid + i as u32,
        })
        .collect();
    assert!(Plan::new(FIRST.port, FIRST.pid, additional.clone(), vec![rule(1)]).is_err());
    additional.pop();
    assert!(Plan::new(FIRST.port, FIRST.pid, additional, vec![rule(1)]).is_ok());
}

#[test]
fn never_fall_back_on_an_invalid_choice() {
    let mut second = rule(1);
    second.enabled = false;
    second.profile_port = Some(SECOND.port);
    assert_eq!(
        Plan::new(FIRST.port, FIRST.pid, vec![], vec![second.clone()]).err(),
        Some("unknown_profile")
    );
    second.action = Action::Direct;
    assert_eq!(
        Plan::new(FIRST.port, FIRST.pid, vec![SECOND], vec![second]).err(),
        Some("invalid_rule")
    );
    let mut raw = serde_json::to_value(rule(1)).unwrap();
    raw["profile_port"] = json!(null);
    assert!(serde_json::from_value::<Rule>(raw).is_err());
    assert!(serde_json::from_value::<Request>(json!({"op":"bind","pid":77,"port":null})).is_err());

    let udp = Rule {
        host: None,
        port: 0,
        protocol: Protocol::Udp,
        ..rule(1)
    };
    assert!(Plan::new(FIRST.port, FIRST.pid, vec![], vec![udp.clone()]).is_ok());
    assert_eq!(
        Plan::new(FIRST.port, FIRST.pid, vec![SECOND], vec![udp]).err(),
        Some("multiprofile_udp_unsupported")
    );
}

#[test]
fn reordering_and_worker_replay_preserve_port_assignments() {
    let plan = pair().next(&Request::Move { id: 2, position: 1 }).unwrap();
    let wire = serde_json::to_vec(&plan.start()).unwrap();
    let Request::Start {
        port,
        pid,
        profiles,
        rules,
    } = serde_json::from_slice(&wire).unwrap()
    else {
        panic!()
    };
    let confirmed = Plan::new(port, pid, profiles, rules).unwrap();
    assert_eq!(confirmed.profiles, [FIRST, SECOND]);
    assert_eq!(confirmed.rules[0].state().profile_port, Some(SECOND.port));
    assert_eq!(confirmed.rules[1].state().profile_port, Some(FIRST.port));
    assert!(confirmed.rules.iter().all(|r| r.port == 443));
}

#[test]
fn offline_profile_only_blocks_overlapping_edits() {
    let mut plan = pair();
    let alive = |p: &Listener| *p == SECOND;
    assert_eq!(
        plan.require_online(&Request::Status {}, alive),
        Err("profile_offline")
    );
    let toggle = Request::Toggle {
        id: 2,
        enabled: false,
    };
    assert!(
        plan.next(&toggle)
            .unwrap()
            .require_online(&toggle, alive)
            .is_ok()
    );
    let mut exception = Rule {
        action: Action::Direct,
        exe: plan.rules[0].exe.to_ascii_uppercase(),
        host: Some("192.0.2.20".parse().unwrap()),
        ..rule(3)
    };
    plan.rules.insert(0, exception.clone());
    let disable = Request::Toggle {
        id: 3,
        enabled: false,
    };
    assert_eq!(
        plan.next(&disable).unwrap().require_online(&disable, alive),
        Err("profile_offline")
    );
    let move_down = Request::Move { id: 3, position: 3 };
    assert_eq!(
        plan.next(&move_down)
            .unwrap()
            .require_online(&move_down, alive),
        Err("profile_offline")
    );
    // An unmodified disabled rule cannot affect the new winning route.
    plan.rules[1].enabled = false;
    assert!(
        plan.next(&move_down)
            .unwrap()
            .require_online(&move_down, alive)
            .is_ok()
    );
    plan.rules[1].enabled = true;
    exception.port = 80;
    plan.rules[0] = exception;
    assert!(
        plan.next(&disable)
            .unwrap()
            .require_online(&disable, alive)
            .is_ok()
    );
}

#[test]
fn rebind_is_per_port_and_recovery_is_atomic() {
    let plan = pair();
    assert_eq!(
        plan.next(&Request::Bind {
            port: Some(11111),
            pid: 100
        })
        .err(),
        Some("unknown_profile")
    );
    assert_eq!(
        plan.next(&Request::Bind {
            port: None,
            pid: SECOND.pid
        })
        .err(),
        Some("profile_offline")
    );
    let new_second = Listener { pid: 99, ..SECOND };
    let bind = Request::Bind {
        port: Some(SECOND.port),
        pid: new_second.pid,
    };
    let next = plan.next(&bind).unwrap();
    assert!(next.require_online(&bind, |p| *p == new_second).is_ok());
    assert_eq!(next.profiles, [FIRST, new_second]);
    let new_first = Listener { pid: 98, ..FIRST };
    for invalid in [vec![new_first], vec![new_second, new_second]] {
        assert_eq!(
            plan.next(&Request::Recover {
                pid: Some(98),
                profiles: invalid
            })
            .err(),
            Some("invalid_recovery")
        );
    }
    let recovered = plan
        .next(&Request::Recover {
            pid: Some(98),
            profiles: vec![new_second],
        })
        .unwrap();
    assert_eq!(recovered.profiles, [new_first, new_second]);
    assert_eq!(plan.profiles, [FIRST, SECOND]);
}
