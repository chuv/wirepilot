use super::*;
use std::fs;

fn location(dir: &tempfile::TempDir) -> PathBuf {
    #[cfg(target_os = "macos")]
    let root = dir.path().canonicalize().unwrap();
    #[cfg(windows)]
    let root = dir.path();
    root.join("traffic.jsonl")
}

fn values(size: u64) -> Totals {
    Totals::from([(
        Key {
            app: "sample.exe".into(),
            provider: Uuid::nil().to_string(),
        },
        Bytes {
            up: size,
            down: size * 2,
        },
    )])
}

#[test]
fn utc_buckets_survive_restarts_rollups_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let path = location(&dir);
    let day = 86400;
    let now = day * 20000 + 12 * 3600 + 34 * 60;
    let mut store = History::open(Some(path.clone()), now);
    for age in [
        365 * day,
        364 * day,
        30 * day,
        29 * day,
        7 * day,
        6 * day,
        day,
        23 * 3600,
        3600,
        59 * 60,
        300,
        240,
        0,
    ] {
        store.record(now - age, &values(1));
        store.save(now - age);
        assert!(store.saved);
    }
    store.record(now, &values(2));
    store.save(now);
    let len = fs::metadata(&path).unwrap().len();
    store.save(now);
    assert_eq!(fs::metadata(&path).unwrap().len(), len);
    let store = History::open(Some(path), now);
    assert!(store.saved && !store.partial);
    assert_eq!(store.since, 19636 * day);
    for (period, sum) in [
        (Period::FiveMinutes, 4),
        (Period::Hour, 6),
        (Period::Day, 8),
        (Period::Week, 10),
        (Period::Month, 12),
        (Period::Year, 14),
    ] {
        assert_eq!(store.totals(period, now), values(sum));
    }
}

#[test]
fn damaged_append_keeps_last_checkpoint_and_unreadable_file_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = location(&dir);
    let open = || History::open(Some(path.clone()), 600);
    let mut store = open();
    store.record(600, &values(100));
    store.save(600);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"since\":");
    fs::write(&path, bytes).unwrap();
    let mut saved = open();
    assert!(saved.partial);
    assert_eq!(saved.totals(Period::Hour, 600), values(100));
    saved.record(600, &values(1));
    saved.save(600);
    assert_eq!(open().totals(Period::Year, 600), values(101));
    fs::write(&path, b"broken").unwrap();
    let mut damaged = open();
    damaged.record(600, &values(2));
    damaged.save(600);
    assert!(!damaged.saved);
    assert_eq!(fs::read(&path).unwrap(), b"broken");
    damaged.clear().unwrap();
    assert!(!path.exists());
}

#[test]
fn simultaneous_streams_provider_change_reset_and_privacy() {
    let dir = tempfile::tempdir().unwrap();
    let path = location(&dir);
    let service = Service::start(Some(path.clone())).unwrap();
    let first = Uuid::from_u128(1);
    let second = Uuid::from_u128(2);
    let app = Some("/Applications/Private Folder/Test.app");
    let long = service.meter(first, app);
    let snapshot = |period| service.request(|tx| Message::Snapshot(period, tx)).unwrap();
    assert!(snapshot(Period::Live).rows.is_empty());
    assert!(!path.exists());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let other = service.meter(first, app);
            scope.spawn(move || {
                for _ in 0..10000 {
                    other.add(true, 10);
                    other.add(false, 20);
                }
            });
        }
        for _ in 0..5 {
            snapshot(Period::Live);
        }
    });
    service.meter(second, app).add(true, 100);
    service.meter(first, None).add(false, 60);
    let rows = snapshot(Period::Hour).rows;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().any(|r| r.key.provider == first.to_string()
        && r.bytes
            == Bytes {
                up: 400000,
                down: 800000
            }));
    assert!(
        rows.iter()
            .any(|r| r.key.provider == second.to_string() && r.bytes.up == 100)
    );
    assert!(
        rows.iter()
            .any(|r| r.key.app.is_empty() && r.bytes.down == 60)
    );
    service.request(Message::Flush).unwrap();
    assert!(
        !fs::read_to_string(&path)
            .unwrap()
            .contains("Private Folder")
    );
    assert_eq!(
        History::open(Some(path.clone()), now())
            .totals(Period::Year, now())
            .len(),
        3
    );
    service.request(Message::Clear).unwrap().unwrap();
    assert!(!path.exists());
    assert!(snapshot(Period::Live).rows.is_empty());
    long.add(false, 130);
    assert_eq!(snapshot(Period::Live).rows[0].bytes.down, 13);
    assert_eq!(snapshot(Period::Month).rows[0].bytes.down, 130);
}

#[test]
#[ignore = "manual timing on an idle system, no network or private data"]
fn traffic_idle_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = location(&dir);
    let service = Service::start(Some(path.clone())).unwrap();
    let meter = service.meter(Uuid::nil(), Some("demo.exe"));
    std::thread::sleep(Duration::from_secs(8));
    let idle = service.wakes.load(Ordering::Relaxed);
    assert_eq!(idle, 0);
    assert!(!path.exists());
    let start = Instant::now();
    for _ in 0..10_000_000 {
        std::hint::black_box(&meter).add(true, 8192);
    }
    let elapsed = start.elapsed();
    let snap = service
        .request(|tx| Message::Snapshot(Period::Hour, tx))
        .unwrap();
    assert_eq!(snap.rows[0].bytes.up, 81_920_000_000);
    let mut store = History::open(Some(path.clone()), now());
    let mut data = Totals::new();
    for i in 0..64 {
        data.insert(
            Key {
                app: format!("app{i}.exe"),
                provider: Uuid::nil().to_string(),
            },
            Bytes {
                up: 8192,
                down: 16384,
            },
        );
    }
    let time = now();
    for i in (0..365).rev() {
        store.record(time - 86400 * i, &data);
    }
    store.save(time);
    let full = fs::metadata(&path).unwrap().len();
    store.record(time, &data);
    store.save(time);
    let next = fs::metadata(&path).unwrap().len() - full;
    let query = Instant::now();
    for _ in 0..100 {
        std::hint::black_box(store.totals(Period::Year, time));
    }
    println!(
        "8 s idle: {idle} collector wakes, 0 writes. 10M increments {elapsed:?}, year of 64 apps {full} B, next append {next} B, mean year query {:?}",
        query.elapsed() / 100
    );
}
