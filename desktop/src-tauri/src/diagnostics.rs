//! Fixed diagnostic schema. Never stringify a request, a subscription, a URL,
//! a path, OS output, or a peer's free-form error. Failure to write a log
//! must not affect a live network session.
use crate::Result;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager};

const LIMIT: u64 = 256 * 1024;
const ERR: &str = "log_unavailable";
static LOCK: Mutex<()> = Mutex::new(());
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    at: u64,
    event: String,
    status: String,
    elapsed: u64,
    provider: Option<u32>,
    node: Option<usize>,
    port: Option<u16>,
    count: Option<usize>,
    detail: Option<u32>,
}

fn location(app: &AppHandle) -> Result<PathBuf> {
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|_| ERR)?
        .join("logs");
    let path = dir.join("events.jsonl");
    #[cfg(windows)]
    if !crate::local::local_path(&path) {
        return Err(ERR);
    }
    std::fs::create_dir_all(&dir).map_err(|_| ERR)?;
    Ok(path)
}

fn token(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 48
        && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

impl Entry {
    pub fn new(event: &str, start: Instant) -> Self {
        Self {
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            event: event.into(),
            status: "ok".into(),
            elapsed: start.elapsed().as_millis() as u64,
            provider: None,
            node: None,
            port: None,
            count: None,
            detail: None,
        }
    }
    pub fn outcome(mut self, code: Option<&str>) -> Self {
        if let Some(code) = code {
            self.status = if token(code) { code } else { "failed" }.to_owned()
        }
        self
    }
    pub fn write(&self, app: &AppHandle) {
        let _ = self.append(app);
    }
    fn append(&self, app: &AppHandle) -> Result<()> {
        if !token(&self.event) || !token(&self.status) {
            return Err(ERR);
        }
        let _lock = LOCK.lock().map_err(|_| ERR)?;
        let path = location(app)?;
        let mut line = serde_json::to_vec(self).map_err(|_| ERR)?;
        line.push(b'\n');
        if let Ok(file) = File::open(&path)
            && file.metadata().map_err(|_| ERR)?.len() + line.len() as u64 > LIMIT
        {
            // Compact at most one bounded log, retaining recent complete rows.
            let mut rows = read_entries(file)?;
            rows.drain(..rows.len().saturating_sub(256));
            let mut out = File::create(&path).map_err(|_| ERR)?;
            for row in rows {
                serde_json::to_writer(&mut out, &row).map_err(|_| ERR)?;
                out.write_all(b"\n").map_err(|_| ERR)?;
            }
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(&line))
            .map_err(|_| ERR)
    }
}

fn read_entries(file: File) -> Result<Vec<Entry>> {
    if file.metadata().map_err(|_| ERR)?.len() > LIMIT + 1024 {
        return Err(ERR);
    }
    Ok(BufReader::new(file)
        .lines()
        .map_while(|r| r.ok())
        .filter_map(|s| serde_json::from_str::<Entry>(&s).ok())
        .filter(|r| token(&r.event) && token(&r.status))
        .collect())
}

#[tauri::command]
pub fn diagnostic_log(app: AppHandle) -> Result<Vec<Entry>> {
    let _lock = LOCK.lock().map_err(|_| ERR)?;
    let path = location(&app)?;
    if !path.exists() {
        return Ok(vec![]);
    }
    Ok(read_entries(File::open(path).map_err(|_| ERR)?)?
        .into_iter()
        .rev()
        .take(500)
        .collect())
}
#[tauri::command]
pub fn clear_diagnostic_log(app: AppHandle) -> Result<()> {
    let _lock = LOCK.lock().map_err(|_| ERR)?;
    File::create(location(&app)?).map_err(|_| ERR)?;
    Ok(())
}

#[cfg(any(windows, target_os = "macos"))]
impl Entry {
    pub fn session(
        mut self,
        provider: Option<(u32, usize)>,
        port: Option<u16>,
        count: Option<usize>,
        detail: Option<u32>,
    ) -> Self {
        self.provider = provider.map(|r| r.0);
        self.node = provider.and_then(|r| r.1.checked_add(1));
        self.port = port;
        self.count = count;
        self.detail = detail;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_values_and_free_text_in_place_of_categories() {
        for unsafe_value in [
            "https://example.test/x",
            "a@b",
            "192.0.2.1:99",
            "Any error",
            r"C:\app",
        ] {
            let row = Entry::new("probe", Instant::now()).outcome(Some(unsafe_value));
            assert_eq!(row.status, "failed");
            assert!(!serde_json::to_string(&row).unwrap().contains(unsafe_value));
        }
    }
}
