use super::{FlowStore, Settings, sample, seed};
use std::{
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

fn sizes(path: &Path) -> u64 {
    [
        path.to_path_buf(),
        path.with_extension("sqlite-wal"),
        path.with_extension("sqlite-shm"),
    ]
    .iter()
    .filter_map(|p| p.metadata().ok())
    .map(|m| m.len())
    .sum()
}

#[test]
#[ignore = "manual concurrent SQLite load comparison"]
fn concurrent_load() {
    fn run(with_reader: bool) -> (Duration, Duration, usize, u64, u64) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("load.sqlite");
        let store = Arc::new(FlowStore::open(&path, Settings::default()).unwrap());
        for id in 1..=6 {
            seed(&store, id, true);
        }
        drop(store);
        let initial = sizes(&path);
        let store = Arc::new(FlowStore::open(&path, Settings::default()).unwrap());
        let peak = Arc::new(AtomicUsize::new(initial as usize));
        let done = Arc::new(AtomicBool::new(false));
        let sampler = {
            let (path, peak, done) = (path.clone(), peak.clone(), done.clone());
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    peak.fetch_max(sizes(&path) as usize, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(2));
                }
            })
        };
        let barrier = Arc::new(Barrier::new(if with_reader { 7 } else { 6 }));
        let reads = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let mut times = std::thread::scope(|scope| {
            let mut writers = Vec::new();
            for id in 1..=6 {
                let (store, barrier) = (store.clone(), barrier.clone());
                writers.push(scope.spawn(move || {
                    barrier.wait();
                    let mut times = Vec::new();
                    for seq in 0..96 {
                        let batch: Vec<_> = (0..32).map(|i| sample(seq * 32 + i)).collect();
                        let t = Instant::now();
                        store
                            .append_ws_block(id, "owner", seq * 32, &batch)
                            .unwrap();
                        times.push(t.elapsed());
                    }
                    times
                }));
            }
            let reader = if with_reader {
                let (store, barrier, reads) = (store.clone(), barrier.clone(), reads.clone());
                Some(scope.spawn(move || {
                    barrier.wait();
                    let deadline = Instant::now() + Duration::from_secs(30);
                    for block in 0..96 {
                        for id in 1..=6 {
                            let seq = block * 32;
                            loop {
                                if let Some((first, items)) =
                                    store.read_ws_block(id, "owner", seq).unwrap()
                                {
                                    assert_eq!(first, seq);
                                    assert_eq!(items.len(), 32);
                                    assert_eq!(items[31], sample(seq + 31));
                                    reads.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                                assert!(Instant::now() < deadline);
                                std::thread::yield_now();
                            }
                        }
                    }
                }))
            } else {
                None
            };
            let times = writers
                .into_iter()
                .flat_map(|w| w.join().unwrap())
                .collect::<Vec<_>>();
            if let Some(r) = reader {
                r.join().unwrap();
            }
            times
        });
        let elapsed = start.elapsed();
        peak.fetch_max(sizes(&path) as usize, Ordering::Relaxed);
        drop(store);
        done.store(true, Ordering::Relaxed);
        sampler.join().unwrap();
        let closed_growth = sizes(&path).saturating_sub(initial);
        times.sort();
        let p99 = times[(times.len() * 99 / 100).min(times.len() - 1)];
        (
            p99,
            elapsed,
            reads.load(Ordering::Relaxed),
            peak.load(Ordering::Relaxed) as u64,
            closed_growth,
        )
    }
    let no_reader = run(false);
    let loaded = run(true);
    eprintln!(
        "6 writers x 96 blocks x 32 msgs: append p99 no-reader {:?}, reader-load {:?}; elapsed {:?} / {:?}; reader count {}; peak db+wal+shm {} / {} bytes; closed growth {} / {} bytes",
        no_reader.0,
        loaded.0,
        no_reader.1,
        loaded.1,
        loaded.2,
        no_reader.3,
        loaded.3,
        no_reader.4,
        loaded.4
    );
}
