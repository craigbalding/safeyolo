//! Synthetic checks at the SQLite boundary. No proxy or network fixtures.
use super::{FlowStore, Settings, websocket::StoredMessage};
use rusqlite::params;
use std::time::Instant;

fn seed(store: &FlowStore, id: i64, ws: bool) {
    store.lock().unwrap().execute(
        "INSERT INTO flows(id,request_id,ts_start,engagement_id,evidence_owner,flow_state,host,is_websocket,status_code)
         VALUES(?1,?2,0,'synthetic','owner','complete','synthetic.invalid',?3,?4)",
        params![id,format!("synthetic-{id}"),ws,if ws {101} else {200}]
    ).unwrap();
}

fn sample(i: i64) -> StoredMessage {
    StoredMessage {
        timestamp_us: 1000000 + i / 2,
        from_client: i % 2 == 0,
        is_text: false,
        complete: i % 3 != 0,
        payload: vec![0, 255, i as u8],
    }
}

#[test]
fn ordered_upgrade_blocks_survive_reopen_and_expire_with_parent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let open = || FlowStore::open(&path, Settings::default()).unwrap();
    let store = open();
    seed(&store, 1, true);
    seed(&store, 2, false);
    seed(&store, 3, true);
    let first = vec![sample(0), sample(1)];
    for (id, owner, seq) in [
        (1, "other", 0),
        (2, "owner", 0),
        (4, "owner", 0),
        (1, "owner", 1),
        (1, "owner", -1),
    ] {
        assert!(store.append_ws_block(id, owner, seq, &first).is_err());
    }
    assert!(store.append_ws_block(1, "owner", 0, &[]).is_err());
    store.append_ws_block(1, "owner", 0, &first).unwrap();
    store.append_ws_block(3, "owner", 0, &[sample(9)]).unwrap();
    drop(store);
    let store = open();
    assert_eq!(
        store.read_ws_block(1, "owner", 1).unwrap(),
        Some((0, first.clone()))
    );
    assert!(store.read_ws_block(1, "other", 1).unwrap().is_none());
    assert!(store.read_ws_block(1, "owner", 2).unwrap().is_none());
    for seq in [0, 1, 3, i64::MAX] {
        assert!(store.append_ws_block(1, "owner", seq, &first).is_err());
    }
    store.append_ws_block(1, "owner", 2, &[sample(2)]).unwrap();
    assert_eq!(
        store.read_ws_block(1, "owner", 2).unwrap(),
        Some((2, vec![sample(2)]))
    );
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM flows WHERE id=1", [])
        .unwrap();
    assert!(store.read_ws_block(1, "owner", 0).unwrap().is_none());
    assert_eq!(
        store.read_ws_block(3, "owner", 0).unwrap(),
        Some((0, vec![sample(9)]))
    );
    assert!(
        !store
            .lock()
            .unwrap()
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
}

#[test]
#[ignore = "manual synthetic storage timing, excludes proxy and transport"]
fn synthetic_block_timing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let open = || FlowStore::open(&path, Settings::default()).unwrap();
    let store = open();
    for id in 1..=6 {
        seed(&store, id, true);
    }
    drop(store);
    let before = path.metadata().unwrap().len();
    let store = open();
    let mut batch: Vec<_> = (0..128).map(sample).collect();
    let mut state = 12345u64;
    let start = Instant::now();
    for batch_id in 0..64 {
        for id in 1..=6 {
            for (j, m) in batch.iter_mut().enumerate() {
                m.timestamp_us = batch_id * 128 + j as i64;
                m.payload.resize(256, 42);
                if id % 2 == 0 {
                    for byte in &mut m.payload {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        *byte = state as u8;
                    }
                } else {
                    m.payload.fill(j as u8);
                }
            }
            store
                .append_ws_block(id, "owner", batch_id * 128, &batch)
                .unwrap();
        }
    }
    let elapsed = start.elapsed();
    drop(store);
    let growth = path.metadata().unwrap().len() - before;
    let store = open();
    let start = Instant::now();
    for id in 1..=6 {
        for i in 0..64 {
            let (seq, msgs) = store.read_ws_block(id, "owner", i * 128).unwrap().unwrap();
            assert_eq!(seq, i * 128);
            assert_eq!(msgs.len(), 128);
            assert_eq!(msgs[127].timestamp_us, seq + 127);
        }
    }
    eprintln!(
        "49152 messages, 12582912 payload bytes, {growth} closed DB growth, {elapsed:?} append, {:?} ordered read",
        start.elapsed()
    );
}

#[test]
fn competing_connections_commit_once_and_bad_blocks_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let open = || FlowStore::open(&path, Settings::default()).unwrap();
    let left = open();
    seed(&left, 1, true);
    let right = open();
    let barrier = std::sync::Barrier::new(2);
    let write = |store: &FlowStore, index| {
        barrier.wait();
        store
            .append_ws_block(1, "owner", 0, &[sample(index)])
            .is_ok()
    };
    let (a, b) = std::thread::scope(|s| {
        let handle = s.spawn(|| write(&left, 0));
        let b = write(&right, 1);
        (handle.join().unwrap(), b)
    });
    assert_ne!(a, b);
    assert_eq!(
        left.read_ws_block(1, "owner", 0).unwrap(),
        Some((0, vec![sample(if a { 0 } else { 1 })]))
    );
    right
        .lock()
        .unwrap()
        .execute("UPDATE websocket_blocks SET data=x'00' WHERE flow_id=1", [])
        .unwrap();
    assert_eq!(
        left.read_ws_block(1, "owner", 0).unwrap_err().kind(),
        super::ErrorKind::Integrity
    );
}

mod load;

#[test]
fn instance_limit_counts_encoded_blocks_across_flows_and_releases_on_delete() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let open = |limit| {
        FlowStore::open(
            &path,
            Settings {
                max_websocket_store_bytes: limit,
                ..Settings::default()
            },
        )
        .unwrap()
    };
    let store = open(None);
    for id in 1..=3 {
        seed(&store, id, true);
    }
    let batch = vec![StoredMessage {
        payload: vec![0; 65536],
        ..sample(1)
    }];
    assert_eq!(store.websocket_usage().unwrap(), (0, None));
    store.append_ws_block(1, "owner", 0, &batch).unwrap();
    let (size, _) = store.websocket_usage().unwrap();
    assert!(size > 0 && size < 65536);
    drop(store);
    let store = open(Some(0));
    assert_eq!(
        store.read_ws_block(1, "owner", 0).unwrap().unwrap().1,
        batch
    );
    let over = super::ErrorKind::WebSocketBudget;
    assert_eq!(
        store
            .append_ws_block(2, "owner", 0, &batch)
            .unwrap_err()
            .kind(),
        over
    );
    drop(store);
    let store = open(Some(size * 2));
    let other = open(Some(size * 2));
    assert_eq!(
        store
            .append_ws_block(1, "owner", 0, &batch)
            .unwrap_err()
            .kind(),
        super::ErrorKind::Value
    );
    assert_eq!(other.websocket_usage().unwrap().0, size);
    let barrier = std::sync::Barrier::new(2);
    let append = |s: &FlowStore, id| {
        barrier.wait();
        s.append_ws_block(id, "owner", 0, &batch)
    };
    let (a, b) = std::thread::scope(|s| {
        let first = s.spawn(|| append(&store, 2));
        let b = append(&other, 3);
        (first.join().unwrap(), b)
    });
    let missing = match (a, b) {
        (Ok(()), Err(e)) if e.kind() == over => 3,
        (Err(e), Ok(())) if e.kind() == over => 2,
        _ => panic!("only one block should fit"),
    };
    assert_eq!(store.websocket_usage().unwrap(), (2 * size, Some(2 * size)));
    assert!(store.read_ws_block(missing, "owner", 0).unwrap().is_none());
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM flows WHERE id=1", [])
        .unwrap();
    assert_eq!(other.websocket_usage().unwrap().0, size);
    other.append_ws_block(missing, "owner", 0, &batch).unwrap();
    drop(store);
    drop(other);
    let store = open(None);
    assert_eq!(store.websocket_usage().unwrap(), (2 * size, None));
    store.append_ws_block(missing, "owner", 1, &batch).unwrap();
}

#[test]
fn startup_rebuilds_missing_block_accounting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let open = || FlowStore::open(&path, Settings::default()).unwrap();
    let store = open();
    seed(&store, 1, true);
    let block = vec![sample(0), sample(1)];
    store.append_ws_block(1, "owner", 0, &block).unwrap();
    let expected = store.websocket_usage().unwrap().0;
    store
        .lock()
        .unwrap()
        .execute("DROP TABLE websocket_usage", [])
        .unwrap();
    drop(store);

    let store = open();
    assert_eq!(store.websocket_usage().unwrap(), (expected, None));
    assert_eq!(
        store.read_ws_block(1, "owner", 0).unwrap(),
        Some((0, block.clone()))
    );
    store.append_ws_block(1, "owner", 2, &[sample(2)]).unwrap();
    assert!(store.websocket_usage().unwrap().0 > expected);
}

#[test]
fn reopening_after_an_uncommitted_delete_preserves_block_and_charge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    seed(&store, 1, true);
    let block = vec![sample(0), sample(1)];
    store.append_ws_block(1, "owner", 0, &block).unwrap();
    let expected = store.websocket_usage().unwrap();
    store
        .lock()
        .unwrap()
        .execute_batch("BEGIN IMMEDIATE; DELETE FROM flows WHERE id=1;")
        .unwrap();
    assert_eq!(store.websocket_usage().unwrap().0, 0);
    drop(store);
    let reopened = FlowStore::open(&path, Settings::default()).unwrap();
    assert_eq!(reopened.websocket_usage().unwrap(), expected);
    assert_eq!(
        reopened.read_ws_block(1, "owner", 1).unwrap(),
        Some((0, block))
    );
}
