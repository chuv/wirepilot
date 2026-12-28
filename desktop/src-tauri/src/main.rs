#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cisco;
mod diagnostics;
#[cfg(any(windows, target_os = "macos"))]
mod health;
mod imports;
#[cfg(any(windows, target_os = "macos"))]
mod local;
mod locale;
#[cfg(target_os = "macos")]
mod mac_system;
#[cfg(target_os = "macos")]
mod mac_tunnel;
#[cfg(any(windows, target_os = "macos"))]
#[cfg_attr(target_os = "macos", path = "mac_vpn.rs")]
mod openconnect;
mod ports;
mod rule_sources;
#[cfg(any(windows, target_os = "macos"))]
mod session;
#[cfg(any(windows, target_os = "macos"))]
mod smartproxy;
mod startup;
mod system;
#[cfg(any(windows, target_os = "macos"))]
mod traffic;
#[cfg(any(windows, target_os = "macos"))]
mod updates;

use serde::Serialize;
use serde_json::Value;
use std::sync::Mutex;
use tauri::{
    AppHandle, Manager, WindowEvent,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Default)]
struct Desktop {
    #[cfg(any(windows, target_os = "macos"))]
    exiting: std::sync::atomic::AtomicBool,
    cisco_lock: Mutex<()>,
    #[cfg(any(windows, target_os = "macos"))]
    vpn: Mutex<openconnect::Vpn>,
    #[cfg(any(windows, target_os = "macos"))]
    core: Mutex<session::Session>,
}

#[cfg(any(windows, target_os = "macos"))]
impl Desktop {
    fn check_active(&self) -> Result<()> {
        if self.exiting.load(std::sync::atomic::Ordering::Acquire) {
            return Err("session_busy");
        }
        Ok(())
    }

    fn shutdown(&self, app: &AppHandle) {
        let started = std::time::Instant::now();
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let result = core.shutdown();
        traffic::flush();
        let vpn = self
            .vpn
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shutdown(app);
        diagnostics::Entry::new("exit", started)
            .outcome(result.and(vpn).err())
            .write(app);
    }
}

#[derive(Serialize)]
struct Environment {
    language: locale::Language,
    #[cfg(any(windows, target_os = "macos"))]
    updates: bool,
    core: bool,
    live: bool,
    admin: bool,
    conflict: bool,
    cisco: bool,
    startup: bool,
    #[cfg(target_os = "macos")]
    #[serde(flatten)]
    mac: mac_system::Capabilities,
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|_| "task_failed")?
}

#[tauri::command]
async fn environment() -> Result<Environment> {
    // A WebView reload is not a new process. Consume the opportunity once,
    // even if the user later disconnects the VPN or disables the proxy.
    static FIRST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
    blocking(|| {
        #[cfg(any(windows, target_os = "macos"))]
        let core = session::available();
        #[cfg(not(any(windows, target_os = "macos")))]
        let core = false;
        #[cfg(windows)]
        let (live, admin, conflict) = (true, session::admin(), session::conflict());
        #[cfg(not(any(windows, target_os = "macos")))]
        let (live, admin, conflict) = (false, false, false);
        #[cfg(target_os = "macos")]
        let (live, admin, conflict) = (core, false, false);
        Ok(Environment {
            language: locale::Language::system(),
            #[cfg(any(windows, target_os = "macos"))]
            updates: live && core && updates::configured(),
            #[cfg(target_os = "macos")]
            mac: mac_system::capabilities(),
            core,
            live,
            admin,
            conflict,
            cisco: live && cisco::ready(),
            startup: live && FIRST.swap(false, std::sync::atomic::Ordering::AcqRel),
        })
    })
    .await
}

#[cfg(not(any(windows, target_os = "macos")))]
#[tauri::command]
async fn cisco_status() -> Result<system::Cisco> {
    blocking(system::cisco).await
}

#[cfg(any(windows, target_os = "macos"))]
#[tauri::command]
async fn cisco_status(app: AppHandle) -> Result<openconnect::Status> {
    blocking(move || openconnect::status(&app)).await
}

#[tauri::command]
async fn cisco_set(app: AppHandle, enabled: bool) -> Result<system::Cisco> {
    blocking(move || {
        let state = app.state::<Desktop>();
        #[cfg(any(windows, target_os = "macos"))]
        let _idle = state.core.try_lock().map_err(|_| "session_busy")?;
        #[cfg(any(windows, target_os = "macos"))]
        state.check_active()?;
        #[cfg(any(windows, target_os = "macos"))]
        if _idle.intercepting() {
            return Err("bridge_active");
        }
        let _lock = state.cisco_lock.try_lock().map_err(|_| "cisco_busy")?;
        #[cfg(any(windows, target_os = "macos"))]
        if state.vpn.try_lock().map_err(|_| "oc_busy")?.running() {
            return Err("oc_conflict");
        }
        let started = std::time::Instant::now();
        let result = cisco::set_connected(enabled).and_then(|_| system::cisco());
        diagnostics::Entry::new(
            if enabled {
                "cisco_connect"
            } else {
                "cisco_disconnect"
            },
            started,
        )
        .outcome(result.as_ref().err().copied())
        .write(&app);
        result
    })
    .await
}

#[tauri::command]
async fn processes() -> Result<Vec<system::Application>> {
    blocking(system::applications).await
}

#[tauri::command]
async fn connections(restart: Option<bool>) -> Result<Vec<system::Connection>> {
    let mut peers = system::udp::poll(restart.unwrap_or(false));
    let sockets = blocking(system::connections).await?;
    peers.extend(sockets);
    Ok(peers)
}

#[tauri::command]
fn stop_journal() {
    system::udp::stop();
}

#[tauri::command]
async fn discover_sources(
    app: AppHandle,
    legacy: Vec<String>,
    folder: bool,
) -> Result<Option<imports::Discovery>> {
    blocking(move || imports::discover(&source_dir(&app)?, legacy, folder)).await
}

#[tauri::command]
async fn profile_nodes(app: AppHandle, id: String) -> Result<Vec<imports::Node>> {
    blocking(move || imports::catalog(&source_dir(&app)?, &id)).await
}

#[tauri::command]
async fn match_node(
    app: AppHandle,
    previous: String,
    selected: usize,
    current: String,
) -> Result<Option<usize>> {
    blocking(move || imports::match_node(&source_dir(&app)?, &previous, selected, &current)).await
}

#[tauri::command]
async fn source_metadata(app: AppHandle, id: String) -> Result<imports::Stored> {
    blocking(move || imports::metadata(&source_dir(&app)?, &id)).await
}
#[tauri::command]
async fn config_text(app: AppHandle, id: String) -> Result<String> {
    blocking(move || imports::config_text(&source_dir(&app)?, &id)).await
}
#[tauri::command]
async fn edit_config(app: AppHandle, id: String, text: String) -> Result<imports::Stored> {
    blocking(move || {
        let started = std::time::Instant::now();
        let result = imports::edit_config(&source_dir(&app)?, &id, &text);
        diagnostics::Entry::new("edit_config", started)
            .outcome(result.as_ref().err().copied())
            .write(&app);
        result
    })
    .await
}
#[tauri::command]
async fn refresh_source(app: AppHandle, id: String) -> Result<imports::Stored> {
    blocking(move || {
        let started = std::time::Instant::now();
        let result = imports::refresh(&source_dir(&app)?, &id);
        diagnostics::Entry::new("refresh", started)
            .outcome(result.as_ref().err().copied())
            .write(&app);
        result
    })
    .await
}
#[tauri::command]
async fn ping_node(
    app: AppHandle,
    id: String,
    index: usize,
    secure_dns: Option<bool>,
    system_dns: Option<bool>,
) -> Result<Value> {
    #[cfg(any(windows, target_os = "macos"))]
    return blocking(move || {
        session::ping_node(
            &app.state::<Desktop>().core,
            &source_dir(&app)?,
            &id,
            index,
            secure_dns.unwrap_or(false),
            system_dns.unwrap_or(false),
        )
    })
    .await;
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, id, index, secure_dns, system_dns);
        Err("probe_unavailable")
    }
}

#[tauri::command]
async fn probe_candidate(app: AppHandle, active: Value, candidate: Value) -> Result<Value> {
    #[cfg(any(windows, target_os = "macos"))]
    return blocking(move || {
        session::probe_candidate(
            &app.state::<Desktop>().core,
            &source_dir(&app)?,
            active,
            candidate,
        )
    })
    .await;
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, active, candidate);
        Err("probe_unavailable")
    }
}

#[tauri::command]
async fn discover_rules() -> Result<Vec<rule_sources::Source>> {
    blocking(rule_sources::discover).await
}

#[tauri::command]
async fn read_rules(id: String) -> Result<rule_sources::Import> {
    blocking(move || rule_sources::read(&id)).await
}

#[tauri::command]
async fn choose_rule_file() -> Result<Option<rule_sources::Import>> {
    #[cfg(any(windows, target_os = "macos"))]
    return blocking(|| {
        let Some(file) = rfd::FileDialog::new()
            .set_title(locale::text("Выбрать файл правил", "Choose a rule file"))
            .add_filter(
                locale::text("ProxyBridge и Proxifier", "ProxyBridge and Proxifier"),
                &["json", "pbprofile", "ppx", "xml"],
            )
            .pick_file()
        else {
            return Ok(None);
        };
        rule_sources::from_file(&file).map(Some)
    })
    .await;
    #[cfg(not(any(windows, target_os = "macos")))]
    Err("unsupported_platform")
}

#[tauri::command]
async fn choose_port(reserved: Vec<u16>, requested: Option<u16>) -> Result<u16> {
    blocking(move || ports::choose(reserved, requested)).await
}

fn source_dir(app: &AppHandle) -> Result<std::path::PathBuf> {
    app.path()
        .app_local_data_dir()
        .map(|dir| dir.join("sources"))
        .map_err(|_| "vault_failed")
}

#[tauri::command]
async fn save_source(
    app: AppHandle,
    source: String,
    confirm_plain: Option<bool>,
    confirm_device: Option<bool>,
) -> Result<imports::Stored> {
    blocking(move || {
        let started = std::time::Instant::now();
        let dir = source_dir(&app)?;
        let result = match (confirm_plain == Some(true), confirm_device == Some(true)) {
            (true, false) => imports::confirm_plain(&dir, &source),
            (false, true) => imports::confirm_device(&dir, &source),
            (false, false) => imports::save(&dir, source),
            (true, true) => Err("source_missing"),
        };
        diagnostics::Entry::new("import_source", started)
            .outcome(result.as_ref().err().copied())
            .write(&app);
        result
    })
    .await
}

#[tauri::command]
async fn inspect_source(
    text: Option<String>,
    png: Option<String>,
    archive: Option<String>,
) -> Result<imports::Stored> {
    blocking(move || match archive {
        Some(data) if text.is_none() && png.is_none() => imports::inspect_zip(data),
        Some(_) => Err("invalid_archive"),
        None => imports::inspect(text, png),
    })
    .await
}

#[tauri::command]
fn discard_source(id: String) {
    imports::discard(&id)
}

#[tauri::command]
async fn remove_source(app: AppHandle, id: String) -> Result<()> {
    blocking(move || {
        #[cfg(any(windows, target_os = "macos"))]
        let state = app.state::<Desktop>();
        #[cfg(any(windows, target_os = "macos"))]
        let session = state.core.lock().map_err(|_| "session_unavailable")?;
        #[cfg(any(windows, target_os = "macos"))]
        if session.using_source(&id) {
            return Err("active_source");
        }
        imports::remove(&source_dir(&app)?, &id)
    })
    .await
}

#[tauri::command]
async fn choose_path() -> Result<Option<String>> {
    blocking(|| {
        #[cfg(target_os = "macos")]
        let Some(file) = rfd::FileDialog::new()
            .set_title(locale::text("Выбрать приложение", "Choose an application"))
            .add_filter(locale::text("Приложения", "Applications"), &["app"])
            .pick_file()
        else {
            return Ok(None);
        };
        #[cfg(target_os = "macos")]
        if !file.is_dir()
            || !file
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("app"))
        {
            return Err("invalid_file");
        }
        #[cfg(not(target_os = "macos"))]
        let Some(file) = rfd::FileDialog::new()
            .set_title(locale::text("Выбрать приложение", "Choose an application"))
            .add_filter(
                locale::text("Приложения Windows", "Windows applications"),
                &["exe"],
            )
            .pick_file()
        else {
            return Ok(None);
        };
        #[cfg(not(target_os = "macos"))]
        if !file.is_file()
            || !file
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        {
            return Err("invalid_file");
        }
        Ok(Some(file.to_str().ok_or("invalid_file")?.to_owned()))
    })
    .await
}

#[tauri::command]
async fn core_request(app: AppHandle, command: Value) -> Result<Value> {
    #[cfg(any(windows, target_os = "macos"))]
    return blocking(move || {
        let path = source_dir(&app)?;
        let state = app.state::<Desktop>();
        let mut core = state.core.lock().map_err(|_| "session_unavailable")?;
        state.check_active()?;
        core.request_logged(command, &path, &app)
    })
    .await;
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, command);
        Err("unsupported_platform")
    }
}

fn reveal(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        #[cfg(target_os = "macos")]
        let _ = window
            .eval("window.dispatchEvent(new CustomEvent('wirepilot-visibility',{detail:true}))");
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn quit_from_tray(app: &AppHandle) {
    #[cfg(any(windows, target_os = "macos"))]
    if !app
        .state::<Desktop>()
        .exiting
        .swap(true, std::sync::atomic::Ordering::AcqRel)
    {
        // Keep the GUI thread pumping Windows device notifications until
        // the Wintun adapter and the child have actually closed.
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            app.state::<Desktop>().shutdown(&app);
            app.exit(0);
        });
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    app.exit(0);
}

fn main() {
    #[cfg(windows)]
    if let Some(code) = startup::installer_command() {
        std::process::exit(code);
    }
    if startup::relaunch() {
        return;
    }
    let builder = tauri::Builder::default();
    #[cfg(any(windows, target_os = "macos"))]
    let builder = builder.manage(updates::Updater::default());
    builder
        .plugin(tauri_plugin_single_instance::init(|app, _, _| reveal(app)))
        .manage(Desktop::default())
        .invoke_handler(tauri::generate_handler![
            environment,
            locale::set_language,
            locale::notify_route_change,
            #[cfg(any(windows, target_os = "macos"))]
            smartproxy::open_smartproxy,
            #[cfg(any(windows, target_os = "macos"))]
            updates::check_update,
            #[cfg(any(windows, target_os = "macos"))]
            updates::download_update,
            #[cfg(any(windows, target_os = "macos"))]
            updates::install_update,
            #[cfg(any(windows, target_os = "macos"))]
            startup::startup_network_ready,
            startup::startup_options,
            startup::set_startup_options,
            diagnostics::diagnostic_log,
            diagnostics::clear_diagnostic_log,
            source_metadata,
            config_text,
            edit_config,
            refresh_source,
            ping_node,
            probe_candidate,
            cisco_status,
            cisco_set,
            #[cfg(any(windows, target_os = "macos"))]
            openconnect::openconnect_configure,
            #[cfg(any(windows, target_os = "macos"))]
            openconnect::openconnect_import,
            #[cfg(any(windows, target_os = "macos"))]
            openconnect::openconnect_forget,
            #[cfg(any(windows, target_os = "macos"))]
            openconnect::openconnect_set,
            processes,
            connections,
            stop_journal,
            #[cfg(any(windows, target_os = "macos"))]
            traffic::traffic_snapshot,
            #[cfg(any(windows, target_os = "macos"))]
            traffic::clear_traffic,
            discover_sources,
            profile_nodes,
            match_node,
            discover_rules,
            read_rules,
            choose_rule_file,
            choose_port,
            save_source,
            inspect_source,
            discard_source,
            remove_source,
            choose_path,
            core_request
        ])
        .setup(|app| {
            #[cfg(any(windows, target_os = "macos"))]
            traffic::start(app.path().app_local_data_dir().ok());
            #[cfg(any(windows, target_os = "macos"))]
            diagnostics::Entry::new("launch", std::time::Instant::now()).write(app.handle());
            let language = locale::Language::system();
            language.select();
            let open = MenuItem::with_id(app, "open", language.open(), true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", language.quit(), true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            app.manage(locale::TrayLabels { open, quit });
            let icon = app.default_window_icon().ok_or("missing app icon")?.clone();
            TrayIconBuilder::with_id("wirepilot")
                .icon(icon)
                .tooltip("WirePilot")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => reveal(app),
                    "quit" => quit_from_tray(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if matches!(
                        event,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        }
                    ) {
                        reveal(tray.app_handle());
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && window.hide().is_ok()
            {
                api.prevent_close();
                #[cfg(target_os="macos")]
                if let Some(webview)=window.get_webview_window("main") {
                    let _=webview.eval("window.dispatchEvent(new CustomEvent('wirepilot-visibility',{detail:false}))");
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("desktop initialization failed")
        .run(|_app, _event| {
            #[cfg(target_os="macos")]
            if matches!(_event, tauri::RunEvent::Reopen{..}) { reveal(_app); }
            #[cfg(any(windows, target_os = "macos"))]
            if matches!(_event, tauri::RunEvent::Exit) {
                let state = _app.state::<Desktop>();
                if !state
                    .exiting
                    .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    state.shutdown(_app)
                }
            }
        });
}
