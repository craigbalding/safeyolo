"""Exercise the published CI selection with real Git history and required gates."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


@pytest.fixture
def history(tmp_path):
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.name", "CI selection test")
    git(tmp_path, "config", "user.email", "ci-test@example.invalid")
    (tmp_path / "website").mkdir()
    (tmp_path / "website/index.html").write_text("base\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path, git(tmp_path, "rev-parse", "HEAD")


def run_general(root, base, event="pull_request"):
    output = root / ".git/selection"
    output.unlink(missing_ok=True)
    result = subprocess.run([sys.executable, str(ROOT / "scripts/select_ci_checks.py"),
                             "--event", event, "--base", base, "--output", str(output)],
                            cwd=root, capture_output=True, text=True, check=True)
    return dict(line.split("=", 1) for line in output.read_text().splitlines()), result.stdout


def run_native(root, base, event="pull_request"):
    output = root / ".git/native-selection"
    output.unlink(missing_ok=True)
    jobs = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]
    step = next(step for step in jobs["native-changes"]["steps"] if step.get("id") == "changes")
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root, check=True,
                   capture_output=True, text=True,
                   env=dict(os.environ, BASE=base, EVENT=event, RUNNER_TEMP=str(root),
                            GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull))
    return dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}


@pytest.mark.parametrize("paths,expected", [
    (["proxy/src/policy/budgets.rs"], {"policy": "true"}),
    (["proxy/coord-client/src/coord_tools.rs"], {"coord": "true"}),
    (["proxy/coord/src/main.rs", "proxy/coord-client/src/coord_tools.rs"], {"coord": "true"}),
    (["website/index.html"], {}),
    (["proxy/src/policy/budgets.rs", "proxy/src/http.rs"], {"rust": "true"}),
    (["proxy/coord-client/src/coord_tools.rs", "proxy/src/http.rs"], {"rust": "true"}),
    (["proxy/Cargo.lock"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "dispatch"), "true")),
    (["unclassified-build-input"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "dispatch"), "true")),
])
def test_native_routing_keeps_component_and_shared_consumers(history, paths, expected):
    root, base = history
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    assert run_native(root, base) == expected


def test_native_pr_diff_excludes_upstream_and_rename_keeps_both_consumers(history):
    root, base = history
    git(root, "checkout", "-qb", "website-pr")
    (root / "website/index.html").write_text("candidate\n")
    git(root, "commit", "-qam", "site")
    candidate = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", base)
    (root / "proxy").mkdir()
    (root / "proxy/Cargo.lock").write_text("upstream-only\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "upstream")
    upstream = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", candidate)
    assert run_native(root, upstream) == {}
    assert set(run_native(root, upstream, "push").values()) == {"true"}
    (root / "proxy/coord-client/src").mkdir(parents=True)
    git(root, "mv", "website/index.html", "proxy/coord-client/src/moved.rs")
    git(root, "commit", "-qm", "rename across boundaries")
    # The removed website path prevents narrowing this mixed change to Coord.
    assert run_native(root, candidate) == {"rust": "true"}


@pytest.mark.parametrize("base", ["", "0" * 40, "missing", "HEAD"])
def test_native_incomplete_change_data_keeps_full_coverage(history, base):
    root, _ = history
    assert run_native(root, base) == dict.fromkeys(
        ("rust", "guest", "macos", "linux", "executor", "dispatch"), "true")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_site_only_keeps_required_contexts_without_product_setup(history, event):
    root, base = history
    (root / "website/index.html").write_text("candidate\n")
    git(root, "commit", "-qam", "site")
    selected, _ = run_general(root, base, event)
    assert selected == {"cli": "false", "addons": "false", "lint": "false", "site": "true"}
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    for key in ("test-cli", "test-addons", "lint"):
        steps = workflow["jobs"][key]["steps"]
        assert steps[0]["name"] == "Check affected-work selection"
        assert all("needs.ci-changes.outputs." in step["if"] for step in steps[1:])


def test_pr_diff_excludes_upstream_only_executor_edit_but_push_retains_it(history):
    root, base = history
    git(root, "checkout", "-qb", "website-pr")
    (root / "website/index.html").write_text("candidate\n")
    git(root, "commit", "-qam", "site")
    candidate = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", base)
    (root / "host-executor").mkdir()
    (root / "host-executor/lib.rs").write_text("upstream-only\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "upstream")
    upstream = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", "--detach", candidate)
    assert run_general(root, upstream)[0] == {"cli":"false","addons":"false","lint":"false","site":"true"}
    assert set(run_general(root, upstream, "push")[0].values()) == {"true"}


def test_rename_retains_both_old_and_new_consumers(history):
    root, base = history
    (root / "host-executor").mkdir()
    git(root, "mv", "website/index.html", "host-executor/source.rs")
    git(root, "commit", "-qm", "move across components")
    assert set(run_general(root, base)[0].values()) == {"true"}


@pytest.mark.parametrize("base,event", [("", "push"), ("0" * 40, "push"),
                                       ("missing", "pull_request"), ("HEAD", "schedule")])
def test_missing_or_integration_change_data_keeps_full_coverage(history, base, event):
    root, _ = history
    assert set(run_general(root, base, event)[0].values()) == {"true"}


@pytest.mark.parametrize("lane", ["test-cli", "test-addons", "lint"])
@pytest.mark.parametrize("selection,selected,exit_code", [("failure", "false", 1),
                                                        ("success", "", 1),
                                                        ("success", "false", 0),
                                                        ("success", "true", 0)])
def test_required_gate_reports_selection_failure(lane, selection, selected, exit_code):
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    step = workflow["jobs"][lane]["steps"][0]
    result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", step["run"]],
                            env=dict(os.environ, SELECTION=selection, SELECTED=selected),
                            capture_output=True, text=True)
    assert result.returncode == exit_code, result.stderr
