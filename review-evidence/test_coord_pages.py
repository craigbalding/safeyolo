"""Independent, temporary probes for the actual v5 upgrade and live Coord pages."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess

from tests.proxy_contracts.test_native_policy_cli import native_inputs
from tests.proxy_contracts.test_work_timeline import ALICE, ROOM, cli, instance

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
            assert {"coord_work_status_page", "coord_work_check_root", "coord_work_challenge_root"} <= indexes
        print(f"REVIEW v5->v14 open={attempt} rooms=2 preserved=129 projections+129 revisions+129 receipts fk_errors=0 indexes=3")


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
