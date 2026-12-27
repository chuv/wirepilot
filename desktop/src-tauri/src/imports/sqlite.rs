//! Read installed clients with system SQLite, without creating any files.
use super::{
    MAX_LINK, Metadata, Result,
    installed::{FAILED, open_file},
};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::Read;
use std::path::Path;
use std::ptr::{null, null_mut};

const READONLY: c_int = 1;
const URI: c_int = 0x40;
const ROW: c_int = 100;
const DONE: c_int = 101;
type Handle = *mut c_void;

#[cfg_attr(windows, link(name = "winsqlite3"))]
#[cfg_attr(target_os = "macos", link(name = "sqlite3"))]
unsafe extern "system" {
    fn sqlite3_open_v2(
        path: *const c_char,
        db: *mut Handle,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: Handle) -> c_int;
    fn sqlite3_limit(db: Handle, id: c_int, value: c_int) -> c_int;
    fn sqlite3_progress_handler(
        db: Handle,
        steps: c_int,
        handler: unsafe extern "system" fn(Handle) -> c_int,
        context: Handle,
    );
    fn sqlite3_prepare_v2(
        db: Handle,
        query: *const c_char,
        len: c_int,
        stmt: *mut Handle,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: Handle) -> c_int;
    fn sqlite3_step(stmt: Handle) -> c_int;
    fn sqlite3_column_count(stmt: Handle) -> c_int;
    fn sqlite3_column_name(stmt: Handle, col: c_int) -> *const c_char;
    fn sqlite3_column_text(stmt: Handle, col: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: Handle, col: c_int) -> c_int;
}

// Do not let an unexpected view or recursive query monopolize a worker.
unsafe extern "system" fn stop_query(_: Handle) -> c_int {
    1
}

pub(super) struct Database(Handle);
struct Statement(Handle);

impl Drop for Database {
    fn drop(&mut self) {
        unsafe { sqlite3_close(self.0) };
    }
}

impl Drop for Statement {
    fn drop(&mut self) {
        unsafe { sqlite3_finalize(self.0) };
    }
}

fn read_mode(path: &Path) -> Result<&'static str> {
    let mut db = open_file(path)?.ok_or(FAILED)?;
    let mut header = [0; 20];
    db.read_exact(&mut header).map_err(|_| FAILED)?;
    let sidecar = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        open_file(Path::new(&name))
    };
    // Include committed WAL data through SQLite's locking protocol. Reject a
    // detached WAL instead of silently importing the older main database.
    let wal = sidecar("-wal")?;
    let shm = sidecar("-shm")?;
    sidecar("-journal")?;
    if wal.is_some() != shm.is_some() {
        return Err(FAILED);
    }
    if header[18..] == [2, 2] && wal.is_none() && shm.is_none() {
        // A closed WAL database with no sidecars. A normal open here would
        // create -wal and -shm even with SQLITE_OPEN_READONLY.
        return Ok("mode=ro&immutable=1");
    }
    Ok("mode=ro&readonly_shm=1")
}

fn open(path: &Path, flags: c_int) -> Result<Database> {
    let mut uri = url::Url::from_file_path(path).map_err(|_| FAILED)?;
    if flags == READONLY {
        uri.set_query(Some(read_mode(path)?));
    }
    let path = CString::new(uri.as_str()).map_err(|_| FAILED)?;
    let mut db = Database(null_mut());
    // sqlite3_close accepts NULL and must run even on a partial open.
    unsafe {
        if sqlite3_open_v2(path.as_ptr(), &mut db.0, flags | URI, null()) != 0 {
            return Err(FAILED);
        }
        sqlite3_limit(db.0, 0, 1024 * 1024); // SQLITE_LIMIT_LENGTH
        sqlite3_limit(db.0, 2, 128); // SQLITE_LIMIT_COLUMN
        sqlite3_progress_handler(db.0, 250_000, stop_query, null_mut());
    }
    if flags == READONLY {
        // Keep related subscriptions and profiles in a single snapshot.
        for sql in [c"PRAGMA trusted_schema = OFF", c"BEGIN"] {
            let stmt = prepare(&db, sql)?;
            if unsafe { sqlite3_step(stmt.0) } != DONE {
                return Err(FAILED);
            }
        }
    }
    Ok(db)
}

// v2rayN migrations add optional fields. Resolve them by name, never by
// position, and fail closed on invalid or oversized connection options.
pub(super) struct Row(BTreeMap<String, String>);

impl Row {
    pub fn get(&self, key: &str) -> &str {
        self.0.get(key).map(String::as_str).unwrap_or_default()
    }
}

impl Database {
    pub(super) fn read(path: &Path) -> Result<Self> {
        open(path, READONLY)
    }

    pub(super) fn rows(&self, sql: &'static CStr, mut visit: impl FnMut(&Row)) -> Result<()> {
        let stmt = prepare(self, sql)?;
        let mut budget = super::installed::MAX_CACHE;
        let mut names = Vec::new();
        // Column names belong to the statement. Copy before stepping.
        for i in 0..unsafe { sqlite3_column_count(stmt.0) } {
            let name = unsafe { sqlite3_column_name(stmt.0, i) };
            if name.is_null() {
                return Err(FAILED);
            }
            let name = unsafe { CStr::from_ptr(name) }
                .to_str()
                .map_err(|_| FAILED)?;
            if name.len() > 128 {
                return Err(FAILED);
            }
            names.push(name.to_owned());
        }
        loop {
            match unsafe { sqlite3_step(stmt.0) } {
                ROW => {
                    let mut row = BTreeMap::new();
                    for (i, name) in names.iter().enumerate() {
                        let col = i as c_int;
                        if let Some(text) = column(&stmt, col, MAX_LINK) {
                            budget = budget.checked_sub(text.len() as u64).ok_or(FAILED)?;
                            row.insert(name.clone(), text);
                        } else if unsafe { sqlite3_column_bytes(stmt.0, col) } != 0 {
                            return Err(FAILED);
                        }
                    }
                    visit(&Row(row));
                }
                DONE => return Ok(()),
                _ => return Err(FAILED),
            }
        }
    }
}

fn prepare(db: &Database, sql: &CStr) -> Result<Statement> {
    let mut stmt = Statement(null_mut());
    // All statements are compile-time literals. Finalize before closing db.
    if unsafe { sqlite3_prepare_v2(db.0, sql.as_ptr(), -1, &mut stmt.0, null_mut()) } != 0
        || stmt.0.is_null()
    {
        return Err(FAILED);
    }
    Ok(stmt)
}

fn column(stmt: &Statement, col: c_int, limit: usize) -> Option<String> {
    // Only called at SQLITE_ROW. Copy before the next step or finalize.
    unsafe {
        let p = sqlite3_column_text(stmt.0, col);
        if p.is_null() {
            return None;
        }
        let len = sqlite3_column_bytes(stmt.0, col) as usize;
        if !(1..=limit).contains(&len) {
            return None;
        }
        let text = std::str::from_utf8(std::slice::from_raw_parts(p, len)).ok()?;
        (!text.contains('\0')).then(|| text.to_owned())
    }
}

pub(super) struct Entry {
    pub id: String,
    pub url: Option<String>,
    pub active: bool,
    pub title: Option<String>,
    pub metadata: Metadata,
}
pub(super) fn profiles(path: &Path) -> Result<Vec<Entry>> {
    let db = Database::read(path)?;
    // Keep the projection order stable on older schema variants.
    let stmt = [
        c"SELECT id, CASE WHEN type = 'remote' THEN url END, active, name, upload, download, total, expire, update_interval FROM profile_entries WHERE type IN ('remote','local') LIMIT 128",
        c"SELECT id, url, active, name, upload, download, total, expire FROM profile_entries LIMIT 128",
        c"SELECT id, url, active, name, NULL,NULL,NULL,NULL FROM profile_entries LIMIT 128",
        c"SELECT id, url, active, NULL,NULL,NULL,NULL,NULL FROM profile_entries LIMIT 128",
        c"SELECT id, url, 0, name,NULL,NULL,NULL,NULL FROM profile_entries LIMIT 128",
        c"SELECT id, url, 0, NULL,NULL,NULL,NULL,NULL FROM profile_entries LIMIT 128",
    ]
    .into_iter()
    .find_map(|query| prepare(&db, query).ok())
    .ok_or(FAILED)?;
    let mut rows = Vec::new();
    loop {
        match unsafe { sqlite3_step(stmt.0) } {
            ROW => {
                if let Some(id) = column(&stmt, 0, 128) {
                    let mut metadata = Metadata::default();
                    if unsafe { sqlite3_column_count(stmt.0) } == 9
                        && let Some(seconds) =
                            column(&stmt, 8, 12).and_then(|n| n.parse::<u32>().ok())
                        && seconds > 0
                        && seconds.is_multiple_of(3600)
                    {
                        metadata.interval_hours = u16::try_from(seconds / 3600).ok();
                    }
                    for (i, key) in ["upload", "download", "total", "expire"]
                        .into_iter()
                        .enumerate()
                    {
                        if let Some(value) = column(&stmt, 4 + i as c_int, 64) {
                            metadata.counter(key, &value);
                        }
                    }
                    // Hiddify 4.1.1 ProfileParser._parseSubscriptionInfo uses
                    // these exact stand-ins for unlimited traffic and expiry.
                    // Only convert the SQLite representation, not HTTP values.
                    if metadata.total == Some(920_233_720_369) {
                        metadata.total = None;
                    }
                    if metadata.expire == Some(92_233_720_368) {
                        metadata.expire = None;
                    }
                    rows.push(Entry {
                        metadata,
                        id,
                        url: column(&stmt, 1, MAX_LINK),
                        active: column(&stmt, 2, 1).as_deref() == Some("1"),
                        title: column(&stmt, 3, 512),
                    });
                }
            }
            DONE => return Ok(rows),
            _ => return Err(FAILED),
        }
    }
}

#[cfg(test)]
pub(super) fn fixture(path: &Path) {
    let db = open(path, 2 | 4).unwrap(); // READWRITE | CREATE for a synthetic database
    for sql in [
        c"CREATE TABLE profile_entries (id TEXT PRIMARY KEY, url TEXT, active INTEGER, name TEXT)",
        c"INSERT INTO profile_entries VALUES ('local',NULL,0,'Local profile'),('remote','https://unit.test/synthetic',1,'ExampleVPN'),('bad','http://unit.test',0,NULL),('new','https://example.test/node',0,'https://example.test/token')",
    ] {
        let stmt = prepare(&db, sql).unwrap();
        assert_eq!(unsafe { sqlite3_step(stmt.0) }, DONE);
    }
}

#[cfg(test)]
pub(super) fn with_usage(path: &Path) {
    let db = open(path, 2).unwrap();
    for sql in [
        c"ALTER TABLE profile_entries ADD COLUMN upload INTEGER",
        c"ALTER TABLE profile_entries ADD COLUMN download INTEGER",
        c"ALTER TABLE profile_entries ADD COLUMN total INTEGER",
        c"ALTER TABLE profile_entries ADD COLUMN expire TEXT",
        c"UPDATE profile_entries SET upload=10,download=20,total=30,expire='2024-01-01T03:00:00.000 +03:00' WHERE id='remote'",
        c"UPDATE profile_entries SET upload=0,download=20,total=920233720369,expire='92233720368' WHERE id='new'"
    ]{
        let stmt=prepare(&db,sql).unwrap();
        assert_eq!(unsafe{sqlite3_step(stmt.0)},DONE);
    }
}

#[cfg(test)]
pub(super) fn write_fixture(path: &Path, statements: &[&CStr]) -> Database {
    let db = open(path, 2 | 4).unwrap();
    for sql in statements {
        let stmt = prepare(&db, sql).unwrap();
        loop {
            match unsafe { sqlite3_step(stmt.0) } {
                ROW => continue,
                DONE => break,
                code => panic!("SQLite fixture failed with code {code}"),
            }
        }
    }
    db
}
