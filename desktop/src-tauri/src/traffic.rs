//! Payload accounting at the loopback gateway, never in the route planner.
//! One counter per (app, provider). Writers do not allocate, lock, consult the
//! clock or wake a thread per packet. The collector sleeps until the first byte.
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, Receiver, Sender},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

mod history;
#[cfg(test)]
mod tests;
use history::History;

const ERROR: &str = "traffic_unavailable";
const INTERVAL: Duration = Duration::from_secs(2);
const FLUSH: Duration = Duration::from_secs(120);
const LIVE: u64 = 10;
static SERVICE: OnceLock<Service> = OnceLock::new();

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
struct Key {
    app: String,
    provider: String,
}

#[derive(Clone, Copy, Default, PartialEq, Debug, Serialize, Deserialize)]
struct Bytes {
    up: u64,
    down: u64,
}

impl Bytes {
    fn add(&mut self, other: Self) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }
}

type Totals = BTreeMap<Key, Bytes>;

#[derive(Clone, Copy, Deserialize)]
pub(crate) enum Period {
    #[serde(rename = "live")]
    Live,
    #[serde(rename = "5m")]
    FiveMinutes,
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
    #[serde(rename = "365d")]
    Year,
}

#[derive(Serialize)]
struct Row {
    #[serde(flatten)]
    key: Key,
    up: f64,
    down: f64,
}

#[derive(Serialize)]
pub(crate) struct Snapshot {
    rows: Vec<Row>,
    saved: bool,
    partial: bool,
    since: u64,
}

enum Message {
    Active,
    Snapshot(Period, Sender<Snapshot>),
    Clear(Sender<Result<()>>),
    Flush(Sender<()>),
}

struct Signal {
    active: Arc<AtomicBool>,
    tx: Sender<Message>,
}

#[derive(Default)]
struct Counter {
    up: AtomicU64,
    down: AtomicU64,
}

pub(crate) struct Meter {
    counter: Arc<Counter>,
    signal: Option<Arc<Signal>>,
}

impl Meter {
    #[inline]
    pub(crate) fn add(&self, outbound: bool, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let count = if outbound {
            &self.counter.up
        } else {
            &self.counter.down
        };
        // Only a zero -> nonzero transition can require a wakeup. A write
        // racing the collector either precedes its swap or observes zero.
        if count.fetch_add(bytes as u64, Ordering::AcqRel) == 0
            && let Some(signal) = &self.signal
            && !signal.active.swap(true, Ordering::AcqRel)
        {
            let _ = signal.tx.send(Message::Active);
        }
    }
}

type Registry = Arc<Mutex<HashMap<Key, Arc<Counter>>>>;

struct Service {
    counters: Registry,
    signal: Arc<Signal>,
    #[cfg(test)]
    wakes: Arc<AtomicU64>,
}

fn app_name(path: &str) -> String {
    // Only a basename or a wildcard label leaves the session. A substring
    // rule can match a directory; never store the literal path of that rule.
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    if name.chars().any(char::is_control) || name.len() > 1024 {
        return String::new();
    }
    if cfg!(windows) {
        name.to_lowercase()
    } else {
        name.to_owned()
    }
}

pub(crate) fn meter(provider: Uuid, path: Option<&str>) -> Meter {
    if let Some(service) = SERVICE.get() {
        return service.meter(provider, path);
    }
    // A failed collector startup must never prevent the proxy from working.
    Meter {
        counter: Arc::default(),
        signal: None,
    }
}

impl Service {
    fn start(path: Option<PathBuf>) -> std::io::Result<Self> {
        let counters = Registry::default();
        let (tx, rx) = mpsc::channel();
        let signal = Arc::new(Signal {
            active: Arc::default(),
            tx,
        });
        let worker = counters.clone();
        let active = signal.active.clone();
        #[cfg(test)]
        let wakes = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let wake_counter = wakes.clone();
        std::thread::Builder::new()
            .name("traffic".into())
            .spawn(move || {
                Self::collect(
                    worker,
                    active,
                    rx,
                    History::open(path, now()),
                    #[cfg(test)]
                    wake_counter,
                )
            })?;
        Ok(Self {
            counters,
            signal,
            #[cfg(test)]
            wakes,
        })
    }

    fn meter(&self, provider: Uuid, path: Option<&str>) -> Meter {
        let mut counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let mut key = Key {
            provider: provider.to_string(),
            app: app_name(path.unwrap_or("")),
        };
        if counters.len() >= 2048 && !counters.contains_key(&key) {
            key.app.clear();
        }
        Meter {
            counter: counters.entry(key).or_default().clone(),
            signal: Some(self.signal.clone()),
        }
    }

    fn sample(counters: &Registry) -> Totals {
        let mut values = Totals::new();
        let mut counters = counters.lock().unwrap_or_else(|e| e.into_inner());
        counters.retain(|key, counter| {
            let live = Arc::strong_count(counter) > 1;
            let bytes = Bytes {
                up: counter.up.swap(0, Ordering::AcqRel),
                down: counter.down.swap(0, Ordering::AcqRel),
            };
            if bytes != Bytes::default() {
                values.insert(key.clone(), bytes);
            }
            live
        });
        values
    }

    fn collect(
        counters: Registry,
        active: Arc<AtomicBool>,
        rx: Receiver<Message>,
        mut history: History,
        #[cfg(test)] wakes: Arc<AtomicU64>,
    ) {
        let mut recent = VecDeque::<(u64, Totals)>::new();
        let mut tick = None;
        let mut flush = None;
        loop {
            let deadline = [tick, flush].into_iter().flatten().min();
            let message = if let Some(at) = deadline {
                match rx.recv_timeout(Instant::saturating_duration_since(&at, Instant::now())) {
                    Ok(message) => Some(message),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Err(_) => break,
                }
            } else {
                let Ok(m) = rx.recv() else {
                    break;
                };
                Some(m)
            };
            #[cfg(test)]
            wakes.fetch_add(1, Ordering::Relaxed);
            let instant = Instant::now();
            let time = now();
            if matches!(message, Some(Message::Active)) {
                tick.get_or_insert(instant + INTERVAL);
            }
            if tick.is_some_and(|t| t <= instant)
                || message
                    .as_ref()
                    .is_some_and(|m| !matches!(m, Message::Active))
            {
                // Reset before sampling so a racing writer always schedules
                // another sample, even if its increment missed this swap.
                active.store(false, Ordering::Release);
                tick = None;
                let values = Self::sample(&counters);
                if !values.is_empty() {
                    history.record(time, &values);
                    recent.push_back((time, values));
                    flush.get_or_insert(instant + FLUSH);
                }
                recent.retain(|(at, _)| *at <= time && time - at < LIVE);
            }
            if flush.is_some_and(|t| t <= instant) || matches!(message, Some(Message::Flush(_))) {
                history.save(time);
                flush = None;
            }
            match message {
                Some(Message::Snapshot(period, reply)) => {
                    let (totals, divisor) = match period {
                        Period::Live => (recent_totals(&recent), LIVE as f64),
                        _ => (history.totals(period, time), 1.0),
                    };
                    let rows = totals
                        .into_iter()
                        .map(|(key, bytes)| Row {
                            key,
                            up: bytes.up as f64 / divisor,
                            down: bytes.down as f64 / divisor,
                        })
                        .collect();
                    let _ = reply.send(Snapshot {
                        rows,
                        saved: history.saved,
                        partial: history.partial,
                        since: history.since * 1000,
                    });
                }
                Some(Message::Clear(reply)) => {
                    let result = history.clear();
                    if result.is_ok() {
                        recent.clear();
                        flush = None;
                    }
                    let _ = reply.send(result);
                }
                Some(Message::Flush(reply)) => {
                    let _ = reply.send(());
                }
                _ => {}
            }
        }
    }

    fn request<T>(&self, message: impl FnOnce(Sender<T>) -> Message) -> Result<T> {
        let (tx, rx) = mpsc::channel();
        self.signal.tx.send(message(tx)).map_err(|_| ERROR)?;
        rx.recv_timeout(Duration::from_secs(5)).map_err(|_| ERROR)
    }
}

#[cfg(test)]
impl Meter {
    pub(crate) fn isolated() -> Self {
        let (tx, _) = mpsc::channel();
        Self {
            counter: Arc::default(),
            signal: Some(Arc::new(Signal {
                active: Arc::new(AtomicBool::new(true)),
                tx,
            })),
        }
    }

    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.counter.up.load(Ordering::Relaxed),
            self.counter.down.load(Ordering::Relaxed),
        )
    }
}

fn recent_totals(recent: &VecDeque<(u64, Totals)>) -> Totals {
    let mut result = Totals::new();
    for (_, values) in recent {
        for (key, bytes) in values {
            result.entry(key.clone()).or_default().add(*bytes);
        }
    }
    result
}

pub(crate) fn start(dir: Option<PathBuf>) {
    if let Ok(service) = Service::start(dir.map(|d| d.join("traffic-v1.jsonl"))) {
        let _ = SERVICE.set(service);
    }
}

pub(crate) fn flush() {
    if let Some(service) = SERVICE.get() {
        let _ = service.request(Message::Flush);
    }
}

#[tauri::command]
pub(crate) async fn traffic_snapshot(period: Period) -> Result<Snapshot> {
    crate::blocking(move || {
        SERVICE
            .get()
            .ok_or(ERROR)?
            .request(|tx| Message::Snapshot(period, tx))
    })
    .await
}

#[tauri::command]
pub(crate) async fn clear_traffic() -> Result<()> {
    crate::blocking(|| SERVICE.get().ok_or(ERROR)?.request(Message::Clear)?).await
}
