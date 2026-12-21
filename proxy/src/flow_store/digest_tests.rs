use super::*;

fn metadata(id: &str) -> Map<String, Value> {
    serde_json::json!({"request_id": id, "ts_start": 1000, "engagement_id": "test", "host": "synthetic.invalid",
        "flow_state": "completed", "evidence_owner": "test"})
        .as_object().unwrap().clone()
}

#[test]
fn digests_hash_exact_retained_request_and_response_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let store = FlowStore::open(
        &dir.path().join("flows.db"),
        Settings {
            max_request_body_bytes: 3.into(),
            max_response_body_bytes: 4.into(),
            ..Settings::default()
        },
    )
    .unwrap();
    let meta = metadata("digest-exact");
    store
        .record(
            FlowRecord {
                metadata: &meta,
                request_body: Some(BodyInput::decoded_prefix(b"abcdef", 6)),
                response_body: Some(BodyInput::decoded_prefix(b"uvwxyz", 6)),
            },
            1000,
        )
        .unwrap();
    drop(store);
    let reopened = FlowStore::open(&dir.path().join("flows.db"), Settings::default()).unwrap();
    let conn = reopened.lock().unwrap();
    let (req, resp, rt, st): (Option<String>, Option<String>, i64, i64) = conn.query_row(
        "SELECT request_sha256,response_sha256,request_body_truncated,response_body_truncated FROM flows WHERE request_id='digest-exact' AND body_digest_version=1", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
    assert_eq!(
        req.as_deref(),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        resp.as_deref(),
        Some("0f76e92579d5586ece0ee2b26f4ad3e5d5c5e34b8acdd7675927e52c0f668d0d")
    );
    assert_eq!((rt, st), (1, 1));
}

#[test]
fn absent_bodies_and_migrated_legacy_rows_have_null_digests() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(sql::FLOWS_TABLE).unwrap();
    conn.execute_batch(
        "ALTER TABLE flows DROP COLUMN request_sha256;
        ALTER TABLE flows DROP COLUMN response_sha256;
        ALTER TABLE flows DROP COLUMN body_digest_version;
        INSERT INTO flows(request_id, ts_start, engagement_id, flow_state, host)
        VALUES('legacy',1,'test','completed','synthetic.invalid');
        PRAGMA user_version=2;",
    )
    .unwrap();
    drop(conn);
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    let legacy: (Option<String>, Option<String>) = store.lock().unwrap().query_row(
        "SELECT request_sha256,response_sha256 FROM flows WHERE request_id='legacy' AND body_digest_version IS NULL", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(legacy, (None, None));
    let meta = metadata("empty-bodies");
    store
        .record(
            FlowRecord {
                metadata: &meta,
                request_body: None,
                response_body: None,
            },
            1000,
        )
        .unwrap();
    let empty: (Option<String>, Option<String>) = store.lock().unwrap().query_row(
        "SELECT request_sha256,response_sha256 FROM flows WHERE request_id='empty-bodies' AND body_digest_version IS NULL", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
    assert_eq!(empty, (None, None));
}

#[test]
fn stored_digest_is_identical_for_gzip_and_identity_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let body = b"same exact decoded payload";
    let hashes = [true, false].map(|compress| {
        let store = FlowStore::open(
            &dir.path().join(format!("{compress}.db")),
            Settings {
                compress_bodies: CircuitValue::Bool(compress),
                ..Settings::default()
            },
        )
        .unwrap();
        let meta = metadata(if compress { "gzip" } else { "identity" });
        store
            .record(
                FlowRecord {
                    metadata: &meta,
                    request_body: Some(BodyInput::complete(body)),
                    response_body: None,
                },
                1000,
            )
            .unwrap();
        store
            .lock()
            .unwrap()
            .query_row("SELECT request_sha256 FROM flows", [], |r| {
                r.get::<_, Option<String>>(0)
            })
            .unwrap()
            .unwrap()
    });
    assert_eq!(hashes[0], hashes[1]);
    assert_eq!(
        hashes[0],
        "b8995583a5dc5ad5056b9d739173e4dfe960c25ae41185fcc36b5cbef64a7d81"
    );
}

#[test]
#[ignore = "storage-only hash reuse microbenchmark; run explicitly with --ignored --nocapture"]
fn benchmark_hash_reuse_against_recomputation() {
    use std::time::Instant;
    let bytes = vec![b'x'; 1024 * 1024];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bench.db");
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    let meta = metadata("synthetic");
    let row = store
        .record(
            FlowRecord {
                metadata: &meta,
                request_body: None,
                response_body: Some(BodyInput::complete(&bytes)),
            },
            1000,
        )
        .unwrap();
    drop(store);
    let store = FlowStore::open(&path, Settings::default()).unwrap();
    let reference = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let hex = reference
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let n = 32;
    let start = Instant::now();
    for _ in 0..n {
        let digest: String = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT response_sha256 FROM flows WHERE id=? AND body_digest_version=1",
                [row.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(digest, hex);
    }
    let cached = start.elapsed();
    let start = Instant::now();
    for _ in 0..n {
        let body = store.body(row.id, Side::Response).unwrap().unwrap();
        assert_eq!(
            ring::digest::digest(&ring::digest::SHA256, &body.body).as_ref(),
            reference.as_ref()
        );
    }
    eprintln!(
        "1 MiB x {n}: SQLite digest reads {cached:?}, full decoded body reads + hashing {:?}",
        start.elapsed()
    );
}
