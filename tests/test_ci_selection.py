"""Exercise the published CI selection with real Git history and required gates."""

import json
import os
import shutil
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


def run_codeql(root, base, event="push", expected_head=None, selector_source=None):
    steps = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text())["jobs"]["analyze"]["steps"]
    step = next(step for step in steps if step.get("id") == "select")
    script = root / "scripts/select_ci_checks.py"
    script.parent.mkdir(exist_ok=True)
    if selector_source is None:
        shutil.copyfile(ROOT / "scripts/select_ci_checks.py", script)
    else:
        script.write_text(selector_source)
    output = root / ".git/codeql-selection"
    output.unlink(missing_ok=True)
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"]], cwd=root, capture_output=True, text=True,
        env=dict(os.environ, BASE=base, EVENT=event, GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull,
                 EXPECTED_HEAD=git(root, "rev-parse", "HEAD") if expected_head is None else expected_head),
    )
    selected = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
    return result, selected


@pytest.mark.parametrize("path,analyze", [
    ("website/index.html", "false"),
    ("site/dispatch/news.md", "false"),
    ("website/assets/site.css", "false"),
    ("website/assets/walkthrough.js", "false"),
    ("website/assets/mark.svg", "false"),
    ("website/assets/image.png", "false"),
    ("website/assets/photo.jpg", "false"),
    ("website/assets/font.woff2", "false"),
    ("website/new.py", "true"),
    ("site/new.py", "true"),
    ("website/unknown.input", "true"),
    ("site/_config.yml", "true"),
    ("site/CNAME", "true"),
    ("site/_sources/dispatch/news.json", "true"),
    (".github/workflows/codeql.yml", "true"),
    (".github/codeql/codeql-config.yml", "true"),
    ("scripts/select_ci_checks.py", "true"),
    ("cli/src/safeyolo/config.py", "true"),
    ("docs/index.md", "true"),
])
def test_codeql_push_omits_only_known_static_site_inputs(history, path, analyze):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": analyze}
    assert "Cannot fetch" not in result.stdout


@pytest.mark.parametrize("before,after,analyze", [
    ("regular", "missing", "false"),
    ("missing", "regular", "false"),
    ("regular", "executable", "false"),
    ("regular", "symlink", "true"),
    ("symlink", "regular", "true"),
    ("missing", "symlink", "true"),
    ("symlink", "missing", "true"),
    ("missing", "gitlink", "true"),
    ("gitlink", "missing", "true"),
    ("regular", "gitlink", "true"),
    ("gitlink", "regular", "true"),
])
def test_codeql_static_names_require_regular_files_on_each_present_side(history, before, after, analyze):
    root, initial = history
    target = root / "website/index.html"
    for index, kind in enumerate((before, after)):
        target.unlink(missing_ok=True)
        if kind == "missing":
            git(root, "rm", "--cached", "--ignore-unmatch", "website/index.html")
        elif kind == "gitlink":
            git(root, "update-index", "--add", "--cacheinfo", f"160000,{initial},website/index.html")
        else:
            if kind == "symlink":
                target.symlink_to("source.py")
            else:
                target.write_text(f"static entry {index}\n")
                target.chmod(0o755 if kind == "executable" else 0o644)
            git(root, "add", "website/index.html")
        git(root, "commit", "-qm", f"entry {index}")
        if index == 0:
            base = git(root, "rev-parse", "HEAD")
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": analyze}


@pytest.mark.parametrize("multi_commit,mixed", [(False, False), (True, False), (True, True)])
def test_codeql_fetches_only_the_missing_exact_before_tip(history, multi_commit, mixed):
    root, base = history
    if multi_commit:
        earlier = root / ("website/earlier.py" if mixed else "website/earlier.html")
        earlier.write_text("earlier change\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "earlier commit")
    (root / "website/index.html").write_text("last static commit\n")
    git(root, "commit", "-qam", "head")
    checkout = root / "shallow-checkout"
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkout))
    assert git(checkout, "rev-parse", "--is-shallow-repository") == "true"
    assert subprocess.run(["git", "cat-file", "-e", f"{base}^{{commit}}"], cwd=checkout,
                          capture_output=True).returncode != 0
    result, selected = run_codeql(checkout, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": str(mixed).lower()}
    assert git(checkout, "rev-parse", "--is-shallow-repository") == "true"
    assert git(checkout, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype)").splitlines().count("commit") == 2
    command = ["git", "diff", "--no-renames", "--raw", "--no-abbrev", "-z", base, "HEAD"]
    assert subprocess.check_output(command, cwd=checkout) == subprocess.check_output(command, cwd=root)


@pytest.mark.parametrize("unreadable_origin", [False, True])
def test_codeql_failed_exact_tip_fetch_keeps_analysis(history, unreadable_origin):
    root, base = history
    (root / "website/index.html").write_text("static update\n")
    git(root, "commit", "-qam", "head")
    checkout = root / "shallow-checkout"
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkout))
    if unreadable_origin:
        git(checkout, "remote", "set-url", "origin", str(root / "unavailable-origin"))
    else:
        base = "f" * 40
    result, selected = run_codeql(checkout, base)
    assert result.returncode == 0, result.stderr
    assert "Cannot fetch the before revision" in result.stdout
    assert selected == {"analyze": "true"}
    assert git(checkout, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype)").splitlines().count("commit") == 1


@pytest.mark.parametrize("mixed", [False, True])
def test_codeql_uses_all_paths_beyond_the_event_filter_limit(history, mixed):
    root, base = history
    for index in range(310):
        (root / f"website/page-{index:03}.html").write_text("static\n")
    if mixed:
        (root / "website/last.py").write_text("print('Python input')\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "large push")
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": str(mixed).lower()}
    assert json.loads(result.stdout)["changed_paths"] == 310 + mixed


@pytest.mark.parametrize("base", ["", "0" * 40, "unavailable", "HEAD"])
def test_codeql_missing_or_empty_diff_keeps_analysis(history, base):
    root, _ = history
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": "true"}


@pytest.mark.parametrize("event", ["pull_request", "schedule"])
def test_codeql_pr_and_schedule_keep_full_analysis(history, event):
    root, base = history
    (root / "website/index.html").write_text("copy change\n")
    git(root, "commit", "-qam", "static update")
    result, selected = run_codeql(root, base, event)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": "true"}


@pytest.mark.parametrize("reverse", [False, True])
def test_codeql_moves_keep_the_nonstatic_side(history, reverse):
    root, _ = history
    if reverse:
        (root / "website/index.py").write_text("Python source\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "source")
    base = git(root, "rev-parse", "HEAD")
    source, destination = ("website/index.py", "website/page.html") if reverse else (
        "website/index.html", "website/index.py")
    git(root, "mv", source, destination)
    git(root, "commit", "-qm", "move across static boundary")
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": "true"}
    assert json.loads(result.stdout)["changed_paths"] == 2


def test_codeql_reads_the_full_push_before_the_last_static_commit(history):
    root, base = history
    (root / "website/source.py").write_text("Python source\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "source")
    (root / "website/index.html").write_text("static change\n")
    git(root, "commit", "-qam", "copy")
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": "true"}
    assert json.loads(result.stdout)["changed_paths"] == 2


@pytest.mark.parametrize("failure", ["missing-head", "wrong-head", "selector"])
def test_codeql_selection_failures_fail_the_workflow_step(history, failure):
    root, base = history
    arguments = ({"selector_source": "raise SystemExit(37)\n"} if failure == "selector" else
                 {"expected_head": "" if failure == "missing-head" else "f" * 40})
    result, selected = run_codeql(root, base, **arguments)
    assert result.returncode == (37 if failure == "selector" else 1), result.stderr
    assert selected == {}


def test_codeql_workflow_keeps_protected_scans_and_existing_failure_semantics():
    workflow = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text())
    assert set(workflow[True]) == {"push", "pull_request", "schedule"}
    assert workflow[True]["pull_request"] == {"branches": ["master", "main"]}
    assert workflow[True]["push"] == {"branches": ["master", "main"]}
    assert workflow[True]["schedule"] == [{"cron": "0 0 * * 0"}]
    assert set(workflow["jobs"]) == {"analyze"}
    job = workflow["jobs"]["analyze"]
    assert job["name"] == "Analyze"
    assert job["permissions"] == {"contents": "read", "security-events": "write"}
    steps = job["steps"]
    assert steps[0]["with"]["fetch-depth"] == 1
    assert steps[1]["if"] == (
        "github.event_name == 'push' && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)")
    assert all(not step.get("continue-on-error") for step in steps)
    for step in steps[2:]:
        assert step["if"] == "steps.select.outputs.analyze != 'false'"
        # A skipped selector has no output on PRs and schedules, so both scan.
        for selected, runs in (("false", False), ("true", True), ("", True)):
            assert eval(step["if"].replace("steps.select.outputs.analyze", repr(selected))) == runs
    assert steps[2]["with"] == {
        "languages": "python", "tools": "linked", "queries": "security-and-quality",
        "config-file": "./.github/codeql/codeql-config.yml",
    }
    assert steps[3]["run"] == 'python3 scripts/check_codeql.py --verify-version "$ACTUAL_CODEQL_VERSION"'
    assert steps[4]["with"] == {"category": "/language:python"}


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
    (["proxy/src/policy/budgets.rs"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_agent_api_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_connect_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_operator_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["proxy/coord-client/src/coord_tools.rs"], {"coord_tests": "true", "coord": "true"}),
    (["cli/tests/test_coord_mcp_adapter.py"], {"coord_tests": "true", "coord": "true"}),
    (["tests/proxy_contracts/test_work_timeline.py"], {"coord_tests": "true", "coord": "true"}),
    (["proxy/coord/src/main.rs", "proxy/coord-client/src/coord_tools.rs"], {"coord_tests": "true", "coord": "true"}),
    (["proxy/src/flow_store/query.rs"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["proxy/src/trace/lib.rs"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["proxy/component-tests/flow-store/flow_store.rs"], {"storage_components_only": "true", "storage_callers": "false"}),
    (["website/index.html"], {}),
    (["proxy/src/policy/budgets.rs", "proxy/src/http.rs"], {"rust": "true", "policy_tests": "true"}),
    (["proxy/coord-client/src/coord_tools.rs", "proxy/src/http.rs"], {"rust": "true", "coord_tests": "true", "macos": "true"}),
    (["proxy/src/flow_store/Cargo.toml"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests"), "true")),
    (["proxy/coord/Cargo.toml"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests"), "true")),
    (["site/index.md"], {}),
    (["proxy/Cargo.lock"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests"), "true")),
    (["unclassified-build-input"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests"), "true")),
])
@pytest.mark.parametrize("with_website", [False, True])
def test_native_routing_keeps_component_and_shared_consumers(history, paths, expected, with_website):
    root, base = history
    if with_website:
        paths = [*paths, "website/index.html"]
    for path in paths:
        changed = root / path
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    assert run_native(root, base) == expected
    if with_website:
        assert run_general(root, base)[0]["site"] == "true"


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
    # Both sides of the move retain their real consumers: site and Coord.
    assert run_native(root, candidate) == {"coord_tests": "true", "coord": "true"}
    assert run_general(root, candidate)[0]["site"] == "true"


@pytest.mark.parametrize("base", ["", "0" * 40, "missing", "HEAD"])
def test_native_incomplete_change_data_keeps_full_coverage(history, base):
    root, _ = history
    assert run_native(root, base) == dict.fromkeys(
        ("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests"), "true")


@pytest.mark.parametrize("path,check", [
    ("proxy/src/policy/budgets.rs", "policy_tests"),
    ("proxy/coord-client/src/coord_tools.rs", "coord_tests"),
])
def test_shared_native_build_keeps_direct_affected_checks(history, path, check):
    root, base = history
    for changed in (path, "proxy/src/http.rs"):
        target = root / changed
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed native source")
    selected = run_native(root, base)
    assert selected["rust"] == selected[check] == "true"
    jobs = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]
    steps = jobs["focused-pr"]["steps"]
    producer = next(step for step in steps if step.get("id") == "linux_host_inputs")
    name = ("Test affected budget API and CONNECT contracts with the built proxy" if check == "policy_tests"
            else "Test affected Coord implementation and direct MCP contracts")
    affected = next(step for step in steps if step.get("name") == name)
    assert steps.index(producer) < steps.index(affected)
    assert affected["if"] == f"needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.{check} == 'true'"
    assert " build " not in affected["run"]
    if check == "policy_tests":
        assert "test_agent_api_budgets.py" in affected["run"]
        assert "test_connect_budgets.py" in affected["run"]
        assert "test_operator_budgets.py" in affected["run"]
        assert affected["env"]["SAFEYOLO_RUST_PROXY"].endswith("/proxy/target/release/safeyolo-proxy")
    else:
        assert selected["macos"] == "true"
        assert "cli/tests/test_coord_mcp_adapter.py" in affected["run"]
        macos = next(step for step in jobs["macos-pr"]["steps"]
                     if step.get("name") == "Test affected Coord and direct MCP contracts on macOS")
        assert macos["if"] == "needs.native-changes.outputs.coord_tests == 'true'"
        assert "cli/tests/test_coord_mcp_adapter.py" in macos["run"]


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_site_only_keeps_required_contexts_without_product_setup(history, event):
    root, base = history
    (root / "website/index.html").write_text("candidate\n")
    git(root, "commit", "-qam", "site")
    selected, _ = run_general(root, base, event)
    assert selected == {"cli": "false", "addons": "false", "lint": "false", "site": "true"}
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    for key in ("test-cli", "test-addons", "lint"):
        job = workflow["jobs"][key]
        if key in ("test-cli", "test-addons"):
            assert job["if"] == "${{ !cancelled() }}"
        steps = job["steps"]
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


@pytest.mark.parametrize("path,check_graph", [
    ("proxy/coord-client/src/coord_supervisor.rs", True),
    ("proxy/src/policy/budgets.rs", True),
    ("website/index.html", False),
])
def test_source_bindings_follow_lint_without_cli_or_site_setup(history, path, check_graph):
    root, base = history
    changed = root / path
    changed.parent.mkdir(parents=True, exist_ok=True)
    changed.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    selected, _ = run_general(root, base)
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    steps = workflow["jobs"]["lint"]["steps"]
    graph = next(step for step in steps if step.get("name") == "Check acceptance tool source bindings when CLI checks are unrelated")
    condition = graph["if"]
    for key, value in selected.items():
        condition = condition.replace(f"needs.ci-changes.outputs.{key}", repr(value))
    assert eval(condition.replace("&&", "and"), {"__builtins__": {}}, {}) == check_graph
    assert selected["cli"] == selected["addons"] == "false"
    assert "outputs.site" not in graph["if"]


@pytest.mark.parametrize("caller_change", [False, True])
@pytest.mark.parametrize("failure", ["", "component", "caller"])
def test_storage_route_runs_components_and_only_affected_callers(tmp_path, caller_change, failure):
    jobs = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]
    job = jobs["storage-components"]
    assert job["if"] == "needs.native-changes.outputs.storage_components_only == 'true'"
    assert "storage_components_only" not in jobs["focused-pr"]["if"]
    assert job["env"]["CARGO_PROFILE_DEV_DEBUG"] == "0"
    wrapper = tmp_path / "scripts/cargo_with_space.sh"
    wrapper.parent.mkdir()
    wrapper.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
with open(os.environ["CALLS"], "a") as calls:
    calls.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "test":
    kind = "caller" if "safeyolo-proxy" in sys.argv else "component"
    if kind == os.environ["FAILURE"]:
        raise SystemExit(29)
''')
    wrapper.chmod(0o755)
    (tmp_path / "proxy").mkdir()
    calls = tmp_path / "calls.jsonl"
    for step in job["steps"]:
        command = step.get("run", "")
        if "cargo_with_space.sh" not in command:
            continue
        if "if" in step:
            assert step["if"] == "needs.native-changes.outputs.storage_callers == 'true'"
            if not caller_change:
                continue
        result = subprocess.run(["bash", "-e", "-c", command],
                                cwd=tmp_path / step.get("working-directory", "."),
                                capture_output=True, text=True,
                                env=dict(os.environ, CALLS=str(calls), FAILURE=failure, BASH_ENV=os.devnull))
        if result.returncode:
            assert result.returncode == 29, result.stderr
            break
    observed = [json.loads(line) for line in calls.read_text().splitlines()]
    assert [arguments[0] for arguments in observed[:3]] == ["fmt", "clippy", "test"]
    caller_selected = caller_change and failure != "component"
    assert len(observed) == (3 if failure == "component" else 5 if caller_selected else 4)
    if caller_selected:
        assert observed[-1] == ["test", "--locked", "--manifest-path", "proxy/Cargo.toml",
                                "-p", "safeyolo-proxy", "--test", "agent_api_flows", "--test", "agent_api_flow_details",
                                "--test", "agent_api_trace", "--test", "network_trace", "--test", "flow_lookup_installed"]
    assert result.returncode == (29 if failure == "component" or failure == "caller" and caller_change else 0)
    assert not any("build_guest_command" in step.get("run", "") or "build_host_packages" in step.get("run", "")
                   for step in job["steps"])
