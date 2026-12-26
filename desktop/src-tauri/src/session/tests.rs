use super::*;

const OLD: Binding = Binding {
    listener: Listener {
        port: 2316,
        pid: 91,
    },
    server_port: 8443,
};
const CHANGE: Option<(u16, u16)> = Some((2316, 9443));

fn core_reply(pid: u32, error: Option<&str>) -> CoreReport {
    serde_json::from_value(json!({
        "ok":error.is_none(), "error":error,
        "listeners":[{"port":2316,"pid":pid}],
        "server_port":44444
    }))
    .unwrap()
}

#[test]
fn replacement_and_rollback_preserve_the_confirmed_server_port() {
    let mut start = core_reply(91, None);
    assert_eq!(start.server_port, None);
    assert_eq!(start.confirm(None, Some((2316, 8443))), Ok(Some(OLD)));
    assert_eq!(start.server_port, Some(8443));
    for (error, server_port) in [(None, 9443), (Some("replace_rolled_back"), 8443)] {
        let mut result = core_reply(92, error);
        let binding = result.confirm(Some(OLD), CHANGE).unwrap();
        assert_eq!(result.server_port, Some(server_port));
        assert_eq!(result.ok, error.is_none());
        let mut status = core_reply(92, None);
        assert_eq!(status.confirm(binding, None), Ok(binding));
        assert_eq!(reply(status).unwrap()["server_port"], server_port);
    }
}

#[test]
fn rejected_changes_keep_only_confirmed_workers() {
    let mut rejected = core_reply(91, Some("config_rejected"));
    assert_eq!(rejected.confirm(Some(OLD), CHANGE), Ok(Some(OLD)));
    let mut failed = core_reply(91, Some("rollback_failed"));
    failed.listeners.clear();
    assert_eq!(failed.confirm(Some(OLD), CHANGE), Ok(None));
    assert_eq!(failed.server_port, None);

    let mut unrelated = core_reply(92, None);
    assert_eq!(unrelated.confirm(Some(OLD), None), Err("invalid_report"));
    unrelated.listeners[0].port += 1;
    assert_eq!(unrelated.confirm(Some(OLD), CHANGE), Err("invalid_report"));
    unrelated.listeners.push(OLD.listener);
    assert_eq!(unrelated.confirm(Some(OLD), CHANGE), Err("invalid_report"));
    unrelated.listeners.clear();
    assert_eq!(unrelated.confirm(Some(OLD), CHANGE), Err("invalid_report"));
    assert_eq!(unrelated.confirm(Some(OLD), None), Ok(None));
}

#[test]
fn bridge_must_confirm_exactly_one_live_worker_and_a_guard() {
    let mut r = BridgeReport {
        ok: true,
        worker_pid: Some(50),
        guarded: true,
        profiles: vec![ProfileStatus {
            port: 2316,
            pid: 91,
            online: true,
        }],
        rules: vec![RuleStatus {
            id: 1,
            enabled: true,
            profile_port: Some(2316),
        }],
        ..Default::default()
    };
    assert!(r.confirms(Some(OLD)));
    assert!(!r.confirms(None));
    r.profiles[0].pid += 1;
    assert!(!r.confirms(Some(OLD)));
    r.profiles[0].pid -= 1;
    r.profiles[0].online = false;
    assert!(!r.confirms(Some(OLD)));
    r.profiles[0].online = true;
    r.guarded = false;
    assert!(!r.confirms(Some(OLD)));
    r.guarded = true;
    r.rules[0].profile_port = Some(2317);
    assert!(!r.confirms(Some(OLD)));
}

#[test]
fn no_profile_or_free_text_returned() {
    let report=serde_json::from_value::<CoreReport>(json!({
        "ok":false,"error":"bad request with private data", "listeners":[], "profile":{"uuid":"private"}
    })).unwrap();
    assert_eq!(
        reply(report).unwrap(),
        json!({"ok":false,"error":"invalid_report","listeners":[]})
    );
}

#[test]
fn late_ack_is_never_reused_or_an_implicit_release() {
    let (commands, requests) = mpsc::sync_channel(1);
    let (reports, responses) = mpsc::sync_channel(1);
    let mut pipe = Pipe {
        commands,
        responses,
        failed: false,
    };
    assert_eq!(
        pipe.exchange(json!(1), Duration::ZERO),
        Err("session_timeout")
    );
    assert_eq!(requests.try_recv().unwrap(), json!(1));
    reports.send(Ok(true)).unwrap();
    assert_eq!(
        pipe.exchange(json!(2), Duration::ZERO),
        Err("session_offline")
    );
    assert_eq!(requests.try_recv(), Err(mpsc::TryRecvError::Empty));
}
