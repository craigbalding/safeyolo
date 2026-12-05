"""Independent, temporary probes for the actual v5 upgrade and live Coord pages."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess

from tests.proxy_contracts.test_native_policy_cli import native_inputs
from tests.proxy_contracts.test_work_timeline import ALICE, ROOM, cli, instance, mutation

REPO = Path(__file__).resolve().parents[2]


def test_upgrade_on_first_room_list(tmp_path):
    root = tmp_path / "retained"
    data = root / "data/coord"
    data.mkdir(parents=True)
    (root / "config.toml").write_text("")
    identity = "sy-" + "7" * 32
    (root / "data/instance_id").write_text(identity + "\n")
    database = data / "v0.db"
    tables = ["coord_work", "coord_work_revisions", "coord_operations"]
    with sqlite3.connect(database) as db:
        db.execute("PRAGMA foreign_keys=ON")
        for stem in ("coord_schema", "coord_work_schema", "coord_signal_schema",
                     "coord_federation_schema", "coord_membership_grants"):
            historical = subprocess.check_output(
                ["git", "show", f"2fc18d6b^:proxy/src/{stem}.sql"], cwd=REPO, text=True)
            db.executescript(historical)
        db.execute("INSERT INTO instance VALUES(?)", (identity,))
        db.executemany("INSERT INTO rooms VALUES(?,?,1)", [("r-a", "one"), ("r-b", "two")])
        for i in range(129):
            room = "r-a" if i % 2 else "r-b"
            work = f"work-{i:04d}"
            state = ("open", "claimed", "done")[i % 3]
            document = json.dumps(dict(room_id=room, work_id=work, state=state,
                                       claim_generation=2, target_generation=3,
                                       title=f"retained body {i}", version=1))
            db.execute("INSERT INTO coord_work_revisions VALUES(?,?,1,?,'hash','operator','operator',?,?)",
                       (work, room, document, "op-" + work, i))
            db.execute("INSERT INTO coord_work VALUES(?,?,1,?,?)", (work, room, state, document))
            db.execute("INSERT INTO coord_operations VALUES('operator','operator','coord.work.create',?,'hash','success',?,?)",
                       ("op-" + work, json.dumps({"work": json.loads(document)}), i))
        before = {name: db.execute(f"SELECT * FROM {name} ORDER BY 1,2").fetchall() for name in tables}
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
    for attempt in (1, 2):
        result = subprocess.run([str(native_inputs()[0] / "safeyolo"), "--instance-dir", str(root),
                                 "--json", "coord", "room", "list"], capture_output=True,
                                text=True, timeout=15, env=dict(os.environ, SAFEYOLO_NATIVE_CONFIG_DIR=str(root)))
        assert result.returncode == 0, (result.stderr, result.stdout)
        assert [row["room_name"] for row in json.loads(result.stdout)["rooms"]] == ["one", "two"]
        with sqlite3.connect(database) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 14
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            assert before == {name: db.execute(f"SELECT * FROM {name} ORDER BY 1,2").fetchall() for name in tables}
            indexes = {row[1] for row in db.execute("PRAGMA index_list(coord_work)")}
            assert {"coord_work_status_page", "coord_work_check_root", "coord_work_challenge_root", "coord_work_room_state_id"} <= indexes
        print(f"REVIEW v5->v14 open={attempt} rooms=2 preserved=129 projections+129 revisions+129 receipts fk_errors=0 indexes=4")


def test_actual_cli_page_and_room_boundary(instance):
    def make(room, title, assign):
        args = ["work", "create", room, title, "--operation-id", title]
        if assign:
            args += ["--assignee", json.dumps(ALICE)]
        return cli(instance, *args)["work"]["work_id"]
    selected = {make(ROOM, "local-" + str(i), True) for i in range(4)}
    cli(instance, "room", "create", "elsewhere")
    other = make("elsewhere", "elsewhere-only", False)
    first = cli(instance, "work", "timeline", ROOM, "--limit", "2")
    second = cli(instance, "work", "timeline", ROOM, "--limit", "2", "--after", first["next_after"])
    actual = first["items"] + second["items"]
    assert len(first["items"]) == len(second["items"]) == 2
    assert second["next_after"] is None
    ids = [row["work_id"] for row in actual]
    assert ids == sorted(selected) and other not in ids
    for row in actual:
        direct = cli(instance, "work", "timeline", ROOM, row["work_id"], "--limit", "1")
        assert direct["work_id"] == row["work_id"]
        assert row["source"] == direct["source"]
        for field in ("version", "state", "target_generation", "claim_generation"):
            assert row[field] == direct["current"][field]
        assert [item["action"] for item in row["pending"]] == [item["action"] for item in direct["pending"]]
    print("REVIEW native list pages=2 selected=4 private=0 repeated=0 canonical_details=4")

def test_interleaved_state_cursor_and_empty_tail(instance):
    pending = []
    for i in range(7):
        created = cli(instance, "work", "create", ROOM, "state-" + str(i),
                      "--assignee", json.dumps(ALICE), "--operation-id", f"state-{i}")["work"]
        pending.append(created)
    pending.sort(key=lambda work: work["work_id"])
    done = []
    for work in pending[1::2]:
        claimed = mutation(instance, "alice", "claim", work)
        done.append(mutation(instance, "alice", "complete", claimed)["work_id"])
    args = ("work", "timeline", ROOM, "--state", "done", "--limit", "2")
    first = cli(instance, *args)
    assert [row["work_id"] for row in first["items"]] == done[:2]
    assert first["next_after"] == done[1]
    last = cli(instance, *args, "--after", first["next_after"])
    assert [row["work_id"] for row in last["items"]] == done[2:]
    assert last["next_after"] is None
    assert cli(instance, *args, "--after", pending[-1]["work_id"])["items"] == []
    print("REVIEW mixed-state CLI first=2 last=1 tail=0 skipped_open=4 same_order=true")


def test_count_free_room_scoped_signal_pages(instance):
    for room, n in [(ROOM, 5), ("another", 2)]:
        if room != ROOM:
            cli(instance, "room", "create", room)
            cli(instance, "grant", room, "alice")
        for i in range(n):
            instance.agent_api("alice", f"/api/coord/rooms/{room}/signals", method="POST",
                               body={"action":"create","kind":"blocker","basis":"observed",
                                     "summary":f"{room} item {i}","operation_id":f"sig-{room}-{i}"})
    listing = "/admin/coord/signals?limit=2"
    assert instance.admin("GET", listing)["total"] == 7
    check = instance.admin("GET", listing + "&total=true")
    assert check["total"] == 7 and len(check["items"]) == 2
    with sqlite3.connect(instance.root / "data/coord/v0.db") as db:
        room_id, = db.execute("SELECT room_id FROM rooms WHERE name=?", (ROOM,)).fetchone()
    after, visited = "", []
    while True:
        url = listing + "&room_id=" + room_id + "&after=" + after
        regular = instance.admin("GET", url)
        short = instance.admin("GET", url + "&total=false")
        assert regular.pop("total") == 5
        assert short == regular
        visited.extend(row["signal_id"] for row in short["items"])
        after = short["next_after"]
        if not after:
            break
    assert len(set(visited)) == 5 and visited == sorted(visited)
    print("REVIEW signal pages=3 scoped=5 global=7 count_free_envelope_equal=true")


def test_three_page_watch_with_compatible_and_strict_peers(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    metadata = {}
    detail = {}
    for i in range(6):
        sid = "signal-" + str(i)
        signal = {"signal_id": sid, "room_id": "selected", "revision": 1,
                  "kind": "blocker", "author": {"kind": "agent", "id": "agent-test"},
                  "basis": "observed", "state": "current", "needs_operator": True}
        metadata[sid] = dict(signal, content_hash="hash-" + sid)
        detail[sid] = {"signal": dict(signal, summary="pending item"), "content_hash": "hash-" + sid}

    class Peer(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, obj, status=200):
            value = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value)

        def do_GET(self):
            if self.path == "/admin/approvals":
                self.reply({"approvals":[]})
                return
            parsed = urlsplit(self.path)
            assert parsed.path == "/admin/coord/signals"
            params = parse_qs(parsed.query)
            short = params.get("total") == ["false"]
            after = params.get("after", [""])[0]
            self.server.pages.append((short, after))
            if self.server.strict and short:
                self.reply({"error":"invalid signal query"}, 400)
                return
            ids = [sid for sid in metadata if sid > after]
            chunk = ids[:2]
            response = {"items": [metadata[sid] for sid in chunk], "supports_revision_batch": True,
                        "next_after": chunk[-1] if len(ids) > 2 else None}
            if not short:
                response["total"] = len(metadata)
            self.reply(response)

        def do_POST(self):
            assert self.path == "/admin/coord/signals/revisions"
            keys = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            ids = [key["signal_id"] for key in keys]
            self.server.batches.append(ids)
            self.reply([detail[sid] for sid in ids])

    for strict in (False, True):
        peer = ThreadingHTTPServer(("127.0.0.1", 0), Peer)
        peer.strict = strict
        peer.pages, peer.batches = [], []
        thread = threading.Thread(target=peer.serve_forever)
        thread.start()
        try:
            (tmp_path / "config.toml").write_text(f'admin_port={peer.server_port}\nadmin_api_token_file="admin-token"\n')
            (tmp_path / "admin-token").write_text("private-review-token")
            result = subprocess.run([str(native_inputs()[0] / "safeyolo"), "--instance-dir", str(tmp_path),
                                     "watch", "--once", "--json"], capture_output=True, text=True, timeout=15)
            assert result.returncode == 0, (result.stderr, result.stdout)
            rows = [json.loads(line)["signal"]["signal_id"] for line in result.stdout.splitlines()]
            assert rows == list(metadata)
            assert peer.batches == [rows[:2], rows[2:4], rows[4:]]
            expected = [(not strict, key) for key in ("", rows[1], rows[3])]
            if strict:
                expected.insert(0, (True, ""))
            assert peer.pages == expected, peer.pages
            print(f"REVIEW watch strict={strict} cursors=3 detail_batches=3 metadata_calls={len(peer.pages)} same_outcomes=6")
        finally:
            peer.shutdown()
            peer.server_close()
            thread.join()
