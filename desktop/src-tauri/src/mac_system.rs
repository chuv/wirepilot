#[derive(serde::Serialize)]
pub(crate) struct Capabilities {
    platform: &'static str,
    login: bool,
    connections: bool,
    interception: bool,
    vpn: bool,
}
pub(crate) fn capabilities() -> Capabilities {
    let interception = crate::session::interception_available();
    Capabilities {
        platform: "macos",
        login: true,
        connections: true,
        interception,
        vpn: crate::mac_tunnel::Client::available(),
    }
}

unsafe extern "C" {
    fn wp_login(request: i32) -> i32;
    fn wp_network_ready() -> i32;
}
pub(crate) fn login(change: Option<bool>) -> i32 {
    // SAFETY: only -1 (read), 0 (unregister), or 1 (register) cross the FFI.
    unsafe { wp_login(change.map_or(-1, i32::from)) }
}
pub(crate) fn network_ready() -> bool {
    // SAFETY: no arguments or retained data.
    unsafe { wp_network_ready() == 1 }
}
