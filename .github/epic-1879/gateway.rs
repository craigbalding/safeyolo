use safeyolo_proxy::grants::{GrantRequest, GrantScope, RequestScope, Store};
use std::{
    fs,
    hint::black_box,
    sync::{Arc, Barrier},
    time::Instant,
};
use time::OffsetDateTime;
fn timed(mut f: impl FnMut()) -> f64 {
    let mut samples = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(f64::total_cmp);
    samples[2]
}
#[test]
fn unchanged_hits_and_misses() {
    for size in [2, 20, 200] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("policy.toml");
        let mut source = String::from("budget=12000\n");
        for i in 0..size {
            source.push_str(&format!("[agents.a{i}]\nfolder='/work/a{i}'\n[[agents.a{i}.grants]]\ngrant_id='id{i}'\nscope='remembered'\nservice='gmail'\nmethod='GET'\npath='/messages/*'\ncreated='2024-01-01T00:00:00Z'\nexpires='2099-01-01T00:00:00Z'\n"));
            if i % 2 == 0 {
                source.push_str(&format!("[[agents.a{i}.contract_bindings]]\nbinding_id='b{i}'\nservice='gmail'\ncapability='read_messages'\ntemplate='gmail.read_messages.v1'\nbound_values={{approved_category='CATEGORY_PROMOTIONS'}}\ngrantable_operations=['list_messages']\ncreated='2024-01-01T00:00:00Z'\n"));
            }
        }
        fs::write(&path, &source).unwrap();
        let now = OffsetDateTime::now_utc();
        let store = Arc::new(Store::open(path.clone(), now).unwrap());
        assert!(store.load_problems().unwrap().is_empty());
        assert!(
            store
                .binding_for_agent("a0", "gmail", "read_messages")
                .unwrap()
                .is_some()
        );
        let serialized = fs::read_to_string(&path).unwrap();
        let check = |agent| {
            store
                .check_grant(
                    RequestScope {
                        agent,
                        service: "gmail",
                        method: "GET",
                        path: "/messages/42",
                    },
                    now,
                    |_| Ok(()),
                )
                .unwrap()
                .is_some()
        };
        assert!(check("a0"));
        assert!(!check("missing"));
        let read = timed(|| {
            black_box(fs::read_to_string(&path).unwrap());
        });
        let parse = timed(|| {
            black_box(serialized.parse::<toml_edit::DocumentMut>().unwrap());
        });
        eprintln!("EPBEGIN {size} hit");
        let hit = timed(|| {
            assert!(check("a0"));
        });
        eprintln!("EPBEGIN {size} miss");
        let miss = timed(|| {
            assert!(!check("missing"));
        });
        eprintln!("EPBEGIN {size} reload");
        let reload = timed(|| {
            store.reload(now, |_| Ok(())).unwrap();
        });
        let mut generation = 0;
        eprintln!("EPBEGIN {size} writer");
        let writer = timed(|| {
            generation += 1;
            store
                .add_grant(
                    GrantRequest {
                        agent: "a0".into(),
                        service: "other".into(),
                        method: "GET".into(),
                        path: format!("/isolated/{generation}"),
                        scope: GrantScope::Remembered,
                    },
                    now,
                    |_| Ok(()),
                )
                .unwrap();
        });
        eprintln!("EPBEGIN {size} concurrent");
        let gate = Arc::new(Barrier::new(3));
        let times = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for i in 0..3 {
                let gate = gate.clone();
                let store = store.clone();
                handles.push(s.spawn(move || {
                    gate.wait();
                    let t = Instant::now();
                    for j in 0..5 {
                        if i == 2 {
                            store
                                .add_grant(
                                    GrantRequest {
                                        agent: "a0".into(),
                                        service: "other".into(),
                                        method: "GET".into(),
                                        path: format!("/other/{j}"),
                                        scope: GrantScope::Remembered,
                                    },
                                    now,
                                    |_| Ok(()),
                                )
                                .unwrap();
                        } else {
                            assert!(
                                store
                                    .check_grant(
                                        RequestScope {
                                            agent: "a0",
                                            service: "gmail",
                                            method: "GET",
                                            path: "/messages/42"
                                        },
                                        now,
                                        |_| Ok(())
                                    )
                                    .unwrap()
                                    .is_some()
                            );
                        }
                    }
                    t.elapsed().as_secs_f64() * 200.
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        println!(
            "size={size} bytes={} read_ms={read:.3} parse_ms={parse:.3} hit_ms={hit:.3} miss_ms={miss:.3} reload_ms={reload:.3} write_ms={writer:.3} concurrent_reader_reader_writer_ms={times:.3?}",
            serialized.len()
        );
    }
}
