//! Sparse UTC buckets. Keep minute detail for one hour, hourly detail for
//! the last day, and daily totals for a year. No sockets or packet contents.
use super::{Bytes, ERROR, Key, Period, Result, Totals};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;

const MIN: u64 = 60;
const HOUR: u64 = 60 * MIN;
const DAY: u64 = 24 * HOUR;
const YEAR: u64 = 365 * DAY;
const MAX_SIZE: u64 = 32 * 1024 * 1024;
const MAX_TAIL: u64 = 1024 * 1024;
const MAX_KEYS: usize = 4096;
const MAX_BUCKETS: usize = 200_000;

type Series = BTreeMap<u64, Bytes>;
type Table = BTreeMap<Key, Series>;

#[derive(Serialize, Deserialize)]
struct FileData<K, V> {
    since: u64,
    partial: bool,
    rows: Vec<(K, V)>,
}

pub(super) struct History {
    path: Option<PathBuf>,
    rows: Table,
    pending: Table,
    count: usize,
    pub(super) since: u64,
    pub(super) saved: bool,
    pub(super) partial: bool,
    rewrite: bool,
    readable: bool,
    compacted: u64,
    length: u64,
    tail: u64,
}

fn bucket(at: u64, now: u64) -> u64 {
    let width = if at / DAY + 1 < now / DAY {
        DAY
    } else if at / HOUR + 1 < now / HOUR {
        HOUR
    } else {
        MIN
    };
    at / width * width
}

impl History {
    pub(super) fn open(path: Option<PathBuf>, now: u64) -> Self {
        let mut history = Self {
            path,
            rows: Table::new(),
            pending: Table::new(),
            count: 0,
            since: 0,
            saved: true,
            partial: false,
            rewrite: false,
            readable: true,
            compacted: now / HOUR,
            length: 0,
            tail: 0,
        };
        if history.load(now).is_err() {
            // Keep counting in memory. Never replace an unreadable history.
            history.saved = false;
            history.readable = false;
            history.rows.clear();
            history.count = 0;
            history.since = 0;
        }
        history
    }

    fn load(&mut self, now: u64) -> Result<()> {
        let path = self.path.as_ref().ok_or(ERROR)?;
        let Some(file) = crate::local::open_file(path)? else {
            return Ok(());
        };
        let mut buf = vec![];
        self.length = file
            .take(MAX_SIZE + 1)
            .read_to_end(&mut buf)
            .map_err(|_| ERROR)? as u64;
        if self.length > MAX_SIZE {
            return Err(ERROR);
        }
        for (i, line) in buf.split_inclusive(|&b| b == b'\n').enumerate() {
            // An interrupted append cannot invalidate earlier checkpoints.
            if i > 0 && !line.ends_with(b"\n") {
                self.rewrite = true;
                self.partial = true;
                break;
            }
            let doc: FileData<Key, Series> = serde_json::from_slice(line).map_err(|_| ERROR)?;
            if doc.since > u64::MAX / 1000 || doc.rows.len() > MAX_KEYS {
                return Err(ERROR);
            }
            self.since = doc.since;
            self.partial |= doc.partial;
            if i > 0 {
                self.tail += line.len() as u64;
            }
            for (key, series) in doc.rows {
                if key.app.len() > 1024
                    || key.app.contains(['/', '\\'])
                    || key.app.chars().any(char::is_control)
                    || uuid::Uuid::parse_str(&key.provider).is_err()
                {
                    return Err(ERROR);
                }
                let row = self.rows.entry(key).or_default();
                for (at, bytes) in series {
                    if at % MIN != 0 || at > u64::MAX / 1000 {
                        return Err(ERROR);
                    }
                    row.entry(bucket(at, now)).or_default().add(bytes);
                }
            }
            if self.rows.len() > MAX_KEYS {
                return Err(ERROR);
            }
        }
        self.compact(now);
        if self.count > MAX_BUCKETS {
            return Err(ERROR);
        }
        Ok(())
    }

    fn compact(&mut self, now: u64) {
        let first = (now / DAY).saturating_sub(364) * DAY;
        self.rewrite |= (!self.rows.is_empty() && self.compacted / 24 != now / DAY)
            || (self.since > 0 && self.since < first);
        self.compacted = now / HOUR;
        self.count = 0;
        self.rows.retain(|_, series| {
            let mut merged = Series::new();
            for (&at, &bytes) in series.range(first..) {
                merged.entry(bucket(at, now)).or_default().add(bytes);
            }
            self.count += merged.len();
            *series = merged;
            !series.is_empty()
        });
        self.since = if self.rows.is_empty() {
            0
        } else {
            self.since.max(first)
        };
    }

    pub(super) fn record(&mut self, now: u64, values: &Totals) {
        if self.compacted != now / HOUR {
            self.compact(now);
        }
        if self.since == 0 {
            self.since = now;
        }
        let at = now / MIN * MIN;
        for (key, &bytes) in values {
            if self.rows.len() >= MAX_KEYS && !self.rows.contains_key(key)
                || self.count >= MAX_BUCKETS
                    && !self.rows.get(key).is_some_and(|s| s.contains_key(&at))
            {
                self.partial = true;
                continue;
            }
            let series = self.rows.entry(key.clone()).or_default();
            if !series.contains_key(&at) {
                self.count += 1;
            }
            series.entry(at).or_default().add(bytes);
            if self.readable && !self.rewrite {
                self.pending
                    .entry(key.clone())
                    .or_default()
                    .entry(at)
                    .or_default()
                    .add(bytes);
            }
        }
    }

    pub(super) fn totals(&self, period: Period, now: u64) -> Totals {
        let (duration, width) = match period {
            Period::FiveMinutes => (5 * MIN, MIN),
            Period::Hour => (HOUR, MIN),
            Period::Day => (DAY, HOUR),
            Period::Week => (7 * DAY, DAY),
            Period::Month => (30 * DAY, DAY),
            Period::Year => (YEAR, DAY),
            Period::Live => unreachable!(),
        };
        let first = (now / width * width).saturating_sub(duration - width);
        let mut result = Totals::new();
        for (key, series) in &self.rows {
            let mut value = Bytes::default();
            for (_, bytes) in series.range(first..=now) {
                value.add(*bytes);
            }
            if value != Bytes::default() {
                result.insert(key.clone(), value);
            }
        }
        result
    }

    fn encode(&self, table: &Table) -> Result<Vec<u8>> {
        let data = FileData {
            since: self.since,
            partial: self.partial,
            rows: table.iter().collect(),
        };
        let mut buf = serde_json::to_vec(&data).map_err(|_| ERROR)?;
        buf.push(b'\n');
        Ok(buf)
    }

    // Append only the changed minutes. Occasionally replace the entire file
    // atomically to fold in deltas and expire old days. No writes when idle.
    fn persist(&mut self) -> Result<()> {
        let path = self.path.as_ref().ok_or(ERROR)?;
        if !self.readable || !crate::local::local_path(path) {
            return Err(ERROR);
        }
        if !self.rewrite && self.length > 0 && self.tail < MAX_TAIL {
            let buf = self.encode(&self.pending)?;
            if self.length + buf.len() as u64 <= MAX_SIZE
                && let Some(mut file) = crate::local::open_local(path, true)?
                && file.metadata().map_err(|_| ERROR)?.len() == self.length
            {
                file.write_all(&buf).map_err(|_| ERROR)?;
                self.length += buf.len() as u64;
                self.tail += buf.len() as u64;
                return Ok(());
            }
        }
        let dir = path.parent().ok_or(ERROR)?;
        std::fs::create_dir_all(dir).map_err(|_| ERROR)?;
        let buf = self.encode(&self.rows)?;
        if buf.len() as u64 > MAX_SIZE {
            return Err(ERROR);
        }
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| ERROR)?;
        tmp.write_all(&buf).map_err(|_| ERROR)?;
        tmp.persist(path).map_err(|_| ERROR)?;
        self.length = buf.len() as u64;
        self.tail = 0;
        Ok(())
    }

    pub(super) fn save(&mut self, now: u64) {
        if self.compacted != now / HOUR {
            self.compact(now);
        }
        if self.readable && (self.rewrite || !self.pending.is_empty()) {
            self.saved = self.persist().is_ok();
            self.rewrite = !self.saved;
            self.pending.clear();
        }
    }

    pub(super) fn clear(&mut self) -> Result<()> {
        if let Some(path) = self.path.as_ref()
            && crate::local::open_file(path).map_err(|_| ERROR)?.is_some()
        {
            std::fs::remove_file(path).map_err(|_| ERROR)?;
        }
        *self = Self::open(self.path.take(), super::now());
        Ok(())
    }
}
