"""Command discovery and option contracts use matching native CLI bytes without Cargo."""

import gzip
import hashlib
import html
import json
import os
import shlex
from collections import defaultdict
from types import SimpleNamespace

import pytest

from tests.proxy_contracts.test_native_human_cli import (
    discovery_cli,
    discovery_command,
    selected_cli,
)
from tests.proxy_contracts.test_native_human_cli import (
    matching_cli as matching_cli,
)


@pytest.fixture(autouse=True)
def one_runtime_thread(monkeypatch):
    monkeypatch.setenv("TOKIO_WORKER_THREADS", "1")


def test_public_tree_matches_terminal_and_web_reference_without_state(tmp_path):
    root = tmp_path / "absent"
    spec = json.loads(discovery_cli(root, "cli", "spec"))
    reference = discovery_cli(root, "cli", "reference")
    groups = defaultdict(set)
    commands = set()
    for command in spec["commands"]:
        if command.get("hidden"):
            assert f'<section id="{command["path"].replace(" ", "-")}">' not in reference
            continue
        for path in (command["path"], *command["aliases"]):
            commands.add(path)
            words = path.split()
            for i, word in enumerate(words):
                groups[" ".join(words[:i])].add(word)
    groups[""].add("helpers")
    groups["helpers"] = set(spec["help"]["helpers"])
    anchors = set()
    for path in sorted(commands | groups.keys()):
        words = path.split()
        explicit = discovery_cli(root, *words, "--help")
        assert explicit.strip(), path
        for arguments in ([*words, "-h"], ["help", *words]):
            assert discovery_cli(root, *arguments) == explicit, arguments
        if path not in commands:
            assert discovery_cli(root, *words) == explicit, path
        if path in groups:
            rows = explicit.split("\nCommands\n", 1)[1].split("\n\n", 1)[0].splitlines()
            children = {row.lstrip().split("  ", 1)[0] for row in rows if "  " in row.lstrip()}
            assert children == groups[path], path
        else:
            assert "\nCommands\n" not in explicit, path
        anchor = path.replace(" ", "-") or "overview"
        assert anchor not in anchors, path
        anchors.add(anchor)
        assert f'href="#{anchor}"' in reference, path
        section = reference.split(f'<section id="{anchor}">', 1)[1].split("</section>", 1)[0]
        assert section.split("<pre>", 1)[1].split("</pre>", 1)[0] == html.escape(explicit, quote=False), path
    assert not list(tmp_path.iterdir())
    discovery_cli(root, "init")
    before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    for args in (("configure", "identity", "--help"), ("configure", "identity", "-h"), ("help", "configure", "identity")):
        assert "configure identity FILE" in discovery_cli(root, *args)
        assert before == {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_every_public_example_and_option_stays_with_its_action(tmp_path):
    root = tmp_path / "absent"
    spec = json.loads(discovery_cli(root, "cli", "spec"))
    for command in spec["commands"]:
        if command.get("hidden"):
            continue
        page = discovery_cli(root, *command["path"].split(), "--help")
        options = page.split("\nOptions\n", 1)[1].split("\n\n", 1)[0]
        labels = set()
        for row in options.splitlines():
            label = row.strip().split("  ", 1)[0]
            if label.startswith("-") and " requires " not in label:
                labels.update(word.rstrip(",") for word in label.split() if word.startswith("-"))
        expected = {"-h", "--help"} | {flag for option in command["options"] for flag in option[0]}
        if command.get("json"):
            expected.add("--json")
        assert labels == expected, command["path"]
        example = page.split("\nExample\n", 1)[1].splitlines()[0].strip()
        assert shlex.split(example)[0] == "safeyolo"
        assert discovery_cli(root, "--help", *shlex.split(example)[1:]) == page, example
    assert not root.exists()


def test_bare_groups_nearest_help_and_runnable_defaults(tmp_path):
    root = tmp_path / "absent"
    for args, required in (
        (("coord",), "brief"), (("coord", "brief"), "show"),
        (("logs", "--help"), "connection"), (("factory", "--help"), "report"),
    ):
        page = discovery_cli(root, *args)
        assert required in page
        assert all(len(line) <= 88 for line in page.splitlines())
    for args, target in (
        (("coord", "brief", "unknown", "--help"), "coord brief --help"),
        (("help", "coord", "brief", "unknown"), "coord brief --help"),
        (("logs", "unknown", "-h"), "logs --help"),
        (("help", "logs", "unknown"), "logs --help"),
        (("agent", "lifecycle", "work"), "agent lifecycle --help"),
    ):
        result = discovery_command(root, *args)
        assert result.returncode == 2 and not result.stdout, (args, result)
        assert target in result.stderr, (args, result.stderr)
    for group, first in ((("logs",), "list"), (("coord", "brief"), "show"), (("factory",), "setup")):
        page = discovery_cli(root, *group, "--help")
        assert page.split("\nCommands\n", 1)[1].split()[0] == first
    signing = " ".join(discovery_cli(root, "signals", "sign-update", "--help").split())
    assert "Reads BUNDLE.json and writes SIGNED.json." in signing
    assert "Publishing and adopting the update are separate steps." in signing
    assert all(text not in signing for text in ("configure validates", "signals status", "NATS"))
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    assert json.loads(discovery_cli(root, "logs", "--file", str(audit), "--json"))["inputs"][0]["events"] == []
    assert "sample" in discovery_cli(root, "test-context", "--run", "sample", "--agent", "work")
    assert not root.exists()


def test_option_scope_and_dependencies_reach_native_validation(tmp_path):
    root = tmp_path / "absent"
    page = discovery_cli(root, "logs", "--help")
    reference = discovery_cli(root, "cli", "reference").split('<section id="logs">', 1)[1].split("</section>", 1)[0]
    for flag in ("--instance", "--runtime", "--sandbox-run", "--capture"):
        assert flag not in page and flag not in reference
        result = discovery_command(root, "logs", flag, "unused")
        assert result.returncode == 2 and "Unknown option for logs" in result.stderr
    for args, reason in (
        (("guest", "kernel-assets"), "exactly one"),
        (("guest", "kernel-assets", "--image-sha256", "digest", "--snapshot-metadata", "file"), "exactly one"),
        (("help", "upgrade", "unknown-action"), "upgrade"),
        (("agent", "watch", "work", "--json"), "--json"),
        (("agent", "publish", "work", "--port", "8080"), "--audience"),
        (("coord", "mattermost", "check", "--once"), "--once"),
        (("traffic", "list", "--unattributed", "--agent", "work"), "--unattributed"),
        (("job", "schedule", "surprise"), "job"),
        (("agent", "mounts", "surprise"), "agent"),
        (("agent", "diagnostics", "work", "dump"), "diagnostics"),
        (("traffic", "list", "--not-a-flag"), "--not-a-flag"),
        (("coord", "catch-up", "room", "--since", "2"), "--since requires --prompt"),
        (("coord", "catch-up", "room", "--evidence"), "--evidence requires --summary"),
        (("coord", "watch", "--jsonl", "-", "--once"), "--jsonl, --once"),
        (("coord", "brief", "set", "room", "--expected-revision", "0", "--file", "missing", "--stdin"), "--file, --stdin"),
        (("coord", "signal", "create", "room", "correction", "summary", "--basis", "observed", "--supersedes", "old"), "--supersedes requires --expected-revision"),
        (("watch", "--follow"), "Unknown option for watch"),
        (("watch", "--interactive"), "Unknown option for watch"),
    ):
        result = discovery_command(root, *args)
        assert result.returncode == 2 and reason in result.stderr, (args, result)
    assert not list(tmp_path.iterdir()), "Invalid options wrote state before validation"
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    assert json.loads(discovery_cli(root, "logs", "list", "--file", str(audit), "--instance", "selected", "--runtime", "runtime", "--sandbox-run", "run", "--json"))
    discovery_cli(root, "coord", "watch", "--jsonl", str(audit))
    assert not root.exists()


@pytest.mark.parametrize("selection", ["none", "client", "file"])
def test_partial_client_import_reaches_terminal_guide_and_cancels(tmp_path, monkeypatch, selection):
    from tests.proxy_contracts.test_native_coord_operator import terminal, wait_terminal_exit

    home = tmp_path / "empty home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    root = tmp_path / "instance"
    discovery_cli(root, "init")
    before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    options = {
        "none": (),
        "client": ("--client", "codex"),
        "file": ("--auth-file", str(tmp_path / "unread login.json")),
    }[selection]
    instance = SimpleNamespace(root=root, environment={**os.environ, "SAFEYOLO_DANGEROUSLY_ALLOW_ROOT": "1"})
    command = [str(selected_cli()), "--instance-dir", str(root), "credentials", "import-client", "login", *options]
    with terminal(instance, command=command) as (process, master, until):
        output = until(b"Choice [f/b/q]: " if selection == "client" else b"Client [1/2/q]: ")
        os.write(master, b"q\n")
        output += until(b"Import cancelled. Existing credentials are unchanged.")
        assert wait_terminal_exit(process, master, bytearray(), timeout=5) == 0, output
    assert before == {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert not home.exists()


@pytest.mark.parametrize("json_output", [False, True])
@pytest.mark.parametrize("selection,reason", [
    ("client", "--auth-file is required"),
    ("file", "--client must be codex or claude"),
])
def test_partial_client_import_requires_complete_noninteractive_options(tmp_path, json_output, selection, reason):
    root = tmp_path / "instance"
    discovery_cli(root, "init")
    before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    options = ("--client", "codex") if selection == "client" else ("--auth-file", str(tmp_path / "unread login.json"))
    result = discovery_command(root, "credentials", "import-client", "login", *options, *(("--json",) if json_output else ()))
    assert result.returncode == 1 and reason in result.stderr, result
    assert "Client [1/2/q]:" not in result.stdout and "Choice [f/b/q]:" not in result.stdout
    assert before == {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_paired_options_reach_handlers_in_either_order(tmp_path):
    root = tmp_path / "absent"
    spec = tmp_path / "job.json"
    spec.write_text("invalid JSON")
    for options in (("--input", "input", "--console-file", "console"), ("--console-file", "console", "--input", "input")):
        result = discovery_command(root, "job", "run", str(spec), *options)
        assert result.returncode != 0 and "expected value at line 1" in result.stderr, result
        assert not (tmp_path / "console").exists()
    archive = gzip.compress(b"archive contents\n")
    source = tmp_path / "input.gz"
    source.write_bytes(archive)
    digest = hashlib.sha256(archive).hexdigest()
    for index, flags in enumerate((("--save", "--sha256"), ("--sha256", "--save"))):
        saved = tmp_path / f"saved-{index}.gz"
        values = {"--save": str(saved), "--sha256": digest}
        options = [word for flag in flags for word in (flag, values[flag])]
        assert discovery_cli(root, "host-package", "gunzip", str(source), *options) == "archive contents\n"
        assert saved.read_bytes() == archive
    assert not root.exists()


def test_documented_precedence_preserves_supported_option_combinations(tmp_path):
    root = tmp_path / "absent"
    audit = tmp_path / "audit.jsonl"
    audit.write_text("")
    structured = json.loads(discovery_cli(root, "logs", "--file", str(audit), "--raw", "--json"))
    assert structured["inputs"][0]["events"] == []
    assert discovery_cli(root, "watch", "--jsonl", str(audit), "--once", "--no-follow") == ""
    # These valid selections reach their owners. Unavailable fixture inputs are
    # operational errors, not a new parser restriction on the combination.
    for args in (
        ("observations", "--details", "--json"),
        ("watch", "--once", "--no-follow"),
        ("guest", "kernel-assets", "--image-sha256", "sha256:" + "0" * 64,
         "--store", str(tmp_path / "store"), "--assets", str(tmp_path / "missing"),
         "--addr2line", "unused-tool"),
    ):
        result = discovery_command(root, *args)
        assert result.returncode == 1, (args, result)
        assert "Choose one of" not in result.stderr and "requires --address" not in result.stderr
    assert not root.exists()
