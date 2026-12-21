//! The approved inline interaction must preserve canonical scope and decisions.
use super::*;
use operator_pty::Terminal;

fn number(output: &str, agent: &str) -> usize {
    output
        .lines()
        .find_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            (fields.get(1) == Some(&agent))
                .then(|| fields.first()?.parse().ok())
                .flatten()
        })
        .unwrap_or_else(|| panic!("no stable number for {agent}: {output}"))
}

async fn shown(fixture: &Fixture, request: &str) -> Value {
    success(
        fixture.root.path(),
        &["approvals", "show", request, "--json"],
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_watch_no_follow_restores_inline_approve_and_deny() {
    let fixture = Fixture::new().await;
    configure(&fixture);
    let pending = fixture.network("worker", fixture.address).await;
    assert_eq!(pending.status, 428);
    let mut terminal =
        Terminal::start(fixture.root.path(), &["watch", "--no-follow", "--no-color"]);
    terminal.until(0, "Choice [l]:").await;
    let output = terminal.output();
    assert!(
        output.contains("worker -> ")
            && output.contains("Permission: worker may connect to this host and port."),
        "{output}"
    );
    assert!(
        !output.contains("Requests\n") && !output.contains("CANONICAL OUTCOME"),
        "{output}"
    );
    terminal.send("d\n");
    terminal.until(0, "Denied.").await;
    terminal.wait_success().await;
    assert_eq!(shown(&fixture, &pending.id()).await["status"], "rejected");
    let pending = fixture.network("helper", fixture.address).await;
    assert_eq!(pending.status, 428);
    let mut terminal =
        Terminal::start(fixture.root.path(), &["watch", "--no-follow", "--no-color"]);
    terminal.until(0, "Choice [l]:").await;
    // There is no verified current run in this fixture: one available
    // persistent option is displayed explicitly and uses the ordinary a key.
    assert!(
        terminal
            .output()
            .contains("  a  Allow for helper until removed"),
        "{}",
        terminal.output()
    );
    terminal.send("a\n");
    terminal.wait_success().await;
    assert_eq!(shown(&fixture, &pending.id()).await["status"], "approved");
    assert!(
        !terminal.output().contains("approved"),
        "success must return quietly: {}",
        terminal.output()
    );
    assert!(
        timeout(Duration::from_millis(30), fixture.origin.accept())
            .await
            .is_err(),
        "approval replayed the blocked request"
    );
    fixture.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_watch_keeps_selected_input_arrivals_deferral_and_concurrent_outcomes() {
    let fixture = Fixture::new().await;
    configure(&fixture);
    let worker = fixture.network("worker", fixture.address).await;
    let helper = fixture.network("helper", fixture.address).await;
    let worker_view = shown(&fixture, &worker.id()).await;
    let helper_view = shown(&fixture, &helper.id()).await;
    let mut terminal = Terminal::start(fixture.root.path(), &["watch", "--no-color"]);
    let listed = terminal.until(0, "Review [number/l/q]:").await;
    let worker_number = number(&listed, "worker");
    let helper_number = number(&listed, "helper");
    assert_ne!(worker_number, helper_number);
    terminal.send(&format!("{worker_number}\n"));
    terminal.until(0, "Choice [l]:").await;
    let invalid = terminal.mark();
    terminal.send("z\n");
    terminal.until(invalid, "Choose a, d, l, e or q.").await;
    assert_eq!(shown(&fixture, &worker.id()).await["status"], "pending");
    // An entered decision belongs to the displayed immutable request even
    // when subscriber attention arrives before its Return key.
    terminal.send("a");
    let arrival = terminal.mark();
    let peer = fixture.network("peer", fixture.address).await;
    assert_eq!(peer.status, 428);
    terminal.until(arrival, "more request waiting.").await;
    assert!(
        !terminal.output()[arrival..].contains("peer ->"),
        "arrival replaced the selected request"
    );
    terminal.send("\n");
    terminal.until(arrival, "Review [number/l/q]:").await;
    assert_eq!(shown(&fixture, &worker.id()).await["status"], "approved");
    assert_eq!(shown(&fixture, &helper.id()).await["status"], "pending");
    let latest = terminal.output();
    let last_list = latest.rfind("Requests").unwrap();
    assert_eq!(number(&latest[last_list..], "helper"), helper_number);
    let peer_number = number(&latest[last_list..], "peer");
    assert!(
        peer_number > worker_number.max(helper_number),
        "resolved number was reused"
    );
    assert!(
        timeout(Duration::from_millis(30), fixture.origin.accept())
            .await
            .is_err()
    );

    terminal.send(&format!("{helper_number}\n"));
    let selected = terminal.mark();
    terminal.until(selected, "Choice [l]:").await;
    terminal.send("\n");
    terminal.until(selected, "Left pending.").await;
    terminal.until(selected, "peer ->").await;
    assert_eq!(shown(&fixture, &helper.id()).await["status"], "pending");
    // Another reviewer settles the request while this primary view is open.
    let peer_view = shown(&fixture, &peer.id()).await;
    let rejected = success(
        fixture.root.path(),
        &[
            "approvals",
            "reject",
            peer_view["approval_id"].as_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert_eq!(rejected["status"], "rejected");
    let concurrent = terminal.mark();
    terminal.send("a\n");
    terminal
        .until(
            concurrent,
            &format!("Request #{peer_number} is already resolved. No decision was sent."),
        )
        .await;
    assert_eq!(shown(&fixture, &peer.id()).await["status"], "rejected");
    let quiet = terminal.output().len();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(
        !terminal.output()[quiet..].contains("helper ->"),
        "unchanged deferred request was redisplayed"
    );
    terminal.finish().await;
    let audit = fs::read_to_string(fixture.root.path().join("audit.jsonl")).unwrap();
    for id in [&worker_view["approval_id"], &peer_view["approval_id"]] {
        assert_eq!(
            audit
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .filter(|event| event["event"] == "admin.approval_decided"
                    && event["details"]["approval_id"] == *id)
                .count(),
            1,
            "duplicate decision for {id}"
        );
    }
    assert_eq!(
        shown(&fixture, &helper.id()).await["approval_id"],
        helper_view["approval_id"]
    );
    fixture.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_watch_idle_waits_and_once_reads_without_deciding() {
    let fixture = Fixture::new().await;
    configure(&fixture);
    let empty = cli(fixture.root.path(), &["watch", "--once"]).await;
    assert_eq!(
        String::from_utf8(empty.stdout).unwrap(),
        "No pending requests.\n"
    );
    let mut terminal = Terminal::start(fixture.root.path(), &["watch", "--no-color"]);
    terminal
        .until(0, "Watching for requests... (q to quit)")
        .await;
    let pending = fixture.network("worker", fixture.address).await;
    terminal.until(0, "worker ->").await;
    terminal.until(0, "Choice [l]:").await;
    terminal.finish().await;
    assert_eq!(shown(&fixture, &pending.id()).await["status"], "pending");
    fixture.stop().await;
}
