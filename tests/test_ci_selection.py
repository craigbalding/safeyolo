"""Exercise the published CI selection with real Git history and required gates."""

import hashlib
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


def run_general(root, base, event="pull_request", *, without_yaml=False, comparison_only=False):
    output = root / ".git/selection"
    output.unlink(missing_ok=True)
    result = subprocess.run([sys.executable, *(["-S"] if without_yaml or comparison_only else []),
                             str(ROOT / "scripts/select_ci_checks.py"), "--event", event, "--base", base,
                             "--output", str(output), *(["--workflow-comparison-only"] if comparison_only else [])],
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


def run_native(root, base, event="pull_request", *, without_yaml=False):
    output = root / ".git/native-selection"
    output.unlink(missing_ok=True)
    jobs = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]
    step = next(step for step in jobs["native-changes"]["steps"] if step.get("id") == "changes")
    environment = dict(os.environ, BASE=base, EVENT=event, RUNNER_TEMP=str(root),
                       GITHUB_OUTPUT=str(output), BASH_ENV=os.devnull, GITHUB_WORKSPACE=str(ROOT),
                       WORKFLOW_PYTHON="" if without_yaml else sys.executable)
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root, check=True,
                   capture_output=True, text=True,
                   env=environment)
    return dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}


@pytest.mark.parametrize("change,analyze", [
    ("website/index.html", False), ("site/post.md", False), ("both-sites", False),
    ("many-sites", False), ("docs/unrelated.md", False), ("empty", False),
    ("mixed", True), ("proxy/Cargo.toml", True), ("proxy/python-json/Cargo.toml", True),
    ("new-source", True), ("deleted-source", True), ("deleted-input", True),
    ("tools/assurance/rules.yml", True), ("tools/acceptance/uv.lock", True),
    ("tools/assurance/accepted.json", True), (".github/CODEOWNERS", True),
    (".github/workflows/proxy-assurance.yml", True),
    ("rename-into-site", True), ("rename-out-of-site", True),
    ("symlink", True), ("incomplete-source", True), ("missing-checker", True),
    ("broken-checker", True), ("missing-helper", True), ("candidate-checker", True),
    ("wrong-base", True), ("wrong-head", True), ("missing-snapshot", True),
])
def test_assurance_compares_trusted_inputs_before_preparing_analysis(tmp_path, change, analyze):
    job = yaml.safe_load((ROOT / ".github/workflows/proxy-assurance.yml").read_text())["jobs"]["source-drift"]
    steps = job["steps"]
    scope = next(step for step in steps if step.get("id") == "scope")
    checkout = next(step for step in steps if step.get("name") == "Check out exact candidate head")
    assert checkout["with"].get("fetch-depth", 1) == 1
    assert scope["working-directory"] == "candidate"
    assert steps.index(next(step for step in steps if step.get("name") == "Verify both revisions and trusted controls")) < steps.index(scope)
    for name in ("Install pinned analysis tools from trusted base", "Set up Python and Semgrep", "Analyze the candidate as source data"):
        step = next(step for step in steps if step.get("name") == name)
        assert steps.index(scope) < steps.index(step)
        assert step["if"] == "steps.scope.outputs.analyze != 'false'"
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    sentinel = tmp_path / "candidate-executed"
    candidate_code = f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n"
    for path in ("website/index.html", "proxy/src/control.rs", "proxy/src/retained.rs",
                 "cli/src/safeyolo/launcher.py", "proxy/Cargo.toml", "tools/assurance/rules.yml",
                 "tools/assurance/accepted.json", "tools/acceptance/uv.lock", ".github/CODEOWNERS",
                 ".github/workflows/proxy-assurance.yml"):
        target = trusted / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(candidate_code)
    shutil.copyfile(ROOT / "tools/assurance/check.py", trusted / "tools/assurance/check.py")
    git(trusted, "init", "-q")
    git(trusted, "config", "user.name", "Assurance scope test")
    git(trusted, "config", "user.email", "ci-test@example.invalid")
    git(trusted, "add", ".")
    git(trusted, "commit", "-qm", "trusted inputs")
    candidate = tmp_path / "candidate"
    shutil.copytree(trusted, candidate)
    # Isolated Python must not import modules from the candidate working directory.
    (candidate / "runpy.py").write_text(candidate_code)
    (candidate / "pathlib.py").write_text(candidate_code)
    if change == "rename-into-site":
        (candidate / "proxy/src/control.rs").rename(candidate / "website/control.rs")
    elif change == "rename-out-of-site":
        (candidate / "website/index.html").rename(candidate / "proxy/src/website.rs")
    elif change == "deleted-source":
        (candidate / "proxy/src/control.rs").unlink()
    elif change == "deleted-input":
        (candidate / "proxy/Cargo.toml").unlink()
    elif change == "symlink":
        (candidate / "proxy/src/control.rs").unlink()
        (candidate / "proxy/src/control.rs").symlink_to(trusted / "proxy/src/control.rs")
    elif change == "incomplete-source":
        shutil.rmtree(candidate / "cli")
    elif change == "missing-checker":
        (trusted / "tools/assurance/check.py").unlink()
    elif change == "missing-snapshot":
        (trusted / "tools/assurance/accepted.json").unlink()
    elif change in ("broken-checker", "missing-helper"):
        text = "raise RuntimeError('unavailable trusted checker')\n" if change == "broken-checker" else ""
        for root in (trusted, candidate):
            (root / "tools/assurance/check.py").write_text(text)
    elif change == "candidate-checker":
        (candidate / "tools/assurance/check.py").write_text(candidate_code)
    elif change not in ("empty", "wrong-base", "wrong-head"):
        paths = {"both-sites": ["website/index.html", "site/post.md"],
                 "many-sites": [f"website/{index}.html" for index in range(350)],
                 "new-source": ["proxy/src/new.rs"],
                 "mixed": ["website/index.html", "proxy/src/control.rs"]}.get(change, [change])
        for path in paths:
            target = candidate / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("changed\n")
    git(candidate, "add", ".")
    git(candidate, "commit", "--allow-empty", "-qm", "candidate")
    verify = next(step for step in steps if step.get("name") == "Verify both revisions and trusted controls")
    verified = subprocess.run(["bash", "-e", "-c", verify["run"]], cwd=tmp_path,
                              env=dict(os.environ, BASH_ENV=os.devnull,
                                       EXPECTED_BASE="0" * 40 if change == "wrong-base" else git(trusted, "rev-parse", "HEAD"),
                                       EXPECTED_HEAD="f" * 40 if change == "wrong-head" else git(candidate, "rev-parse", "HEAD")),
                              capture_output=True, text=True, timeout=10)
    if change in ("wrong-base", "wrong-head", "missing-checker", "missing-snapshot"):
        assert verified.returncode != 0
        return
    assert verified.returncode == 0, verified.stderr
    output = tmp_path / "scope-output"
    result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", scope["run"]],
                            cwd=candidate, capture_output=True, text=True, timeout=10,
                            env=dict(os.environ, BASH_ENV=os.devnull, PYTHONPATH=str(candidate),
                                     GITHUB_OUTPUT=str(output)))
    assert result.returncode == 0, result.stderr
    assert output.read_text() == f"analyze={str(analyze).lower()}\n"
    assert not sentinel.exists(), "Candidate code must remain data only"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("defect", [None, "baseline", "type", "digest", "missing-map", "malformed"])
def test_map_digest_update_keeps_the_budget_route_and_snapshot_changes_keep_integration(history, event, defect):
    root, _ = history
    snapshot = root / "tools/assurance/accepted.json"
    snapshot.parent.mkdir(parents=True)
    mapping = root / "docs/assurance-map.toml"
    mapping.parent.mkdir()
    mapping.write_text("original map\n")
    original = {"map_sha256": hashlib.sha256(mapping.read_bytes()).hexdigest(), "revision": "accepted", "count": 1}
    snapshot.write_text(json.dumps(original))
    git(root, "add", ".")
    git(root, "commit", "-qm", "accepted inputs")
    base = git(root, "rev-parse", "HEAD")
    mapping.write_text("updated test paths\n")
    after = {**original, "map_sha256": hashlib.sha256(mapping.read_bytes()).hexdigest()}
    if defect == "baseline":
        after["revision"] = "different baseline"
    elif defect == "type":
        after["count"] = True
    elif defect == "digest":
        after["map_sha256"] = "0" * 64
    elif defect == "missing-map":
        mapping.unlink()
    snapshot.write_text("invalid JSON" if defect == "malformed" else json.dumps(after))
    source = root / "proxy/src/policy/budgets.rs"
    source.parent.mkdir(parents=True)
    source.write_text("changed budget implementation\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    selected = run_native(root, base, event)
    if defect is None:
        assert selected == {"policy_tests": "true", "policy": "true", "policy_source": "true"}
        assert run_general(root, base, event)[0]["package_tests"] == "false"
        assert run_native(root, base, event, without_yaml=True) == selected
        assert run_general(root, base, event, without_yaml=True)[0]["package_tests"] == "false"
        assert run_general(root, base, event, comparison_only=True)[0] == {"yaml": "false"}
        guest = root / "guest/command/src/main.rs"
        guest.parent.mkdir(parents=True)
        guest.write_text("changed guest command\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "genuine mixed guest change")
        mixed = run_native(root, base, event)
        assert mixed["rust"] == mixed["guest"] == mixed["policy_tests"] == "true"
    else:
        assert all(selected[key] == "true" for key in ("rust", "guest", "macos", "executor", "policy_tests"))
        assert run_general(root, base, event)[0]["package_tests"] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("additional", [None, "budget", "guest", "executor", "unknown", "rules", "baseline", "wrong-pin"])
def test_checker_changes_keep_their_controls_and_all_affected_mixed_consumers(history, event, additional):
    root, _ = history
    contents = {
        "docs/assurance.md": "checker documentation\n",
        "docs/assurance-map.toml": "accepted map\n",
        "tools/assurance/check.py": "old checker\n",
        "tools/assurance/test_check.py": "old checker controls\n",
    }
    for path, text in contents.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    snapshot = root / "tools/assurance/accepted.json"
    accepted = {"map_sha256": hashlib.sha256(contents["docs/assurance-map.toml"].encode()).hexdigest(),
                "checker_sha256": hashlib.sha256(contents["tools/assurance/check.py"].encode()).hexdigest(),
                "source_revision": "accepted", "functions": {"retained": "digest"}}
    snapshot.write_text(json.dumps(accepted))
    git(root, "add", ".")
    git(root, "commit", "-qm", "accepted controls")
    base = git(root, "rev-parse", "HEAD")
    for path in ("docs/assurance.md", "tools/assurance/check.py", "tools/assurance/test_check.py"):
        (root / path).write_text("changed checker input\n")
    accepted["checker_sha256"] = hashlib.sha256((root / "tools/assurance/check.py").read_bytes()).hexdigest()
    if additional in ("baseline", "wrong-pin"):
        accepted["source_revision" if additional == "baseline" else "checker_sha256"] = "changed"
    snapshot.write_text(json.dumps(accepted))
    extra = {"budget": "proxy/src/policy/budgets.rs", "guest": "guest/command/src/main.rs",
             "executor": "host-executor/src/main.rs", "unknown": "unclassified-input",
             "rules": "tools/assurance/rules.yml"}.get(additional)
    if extra:
        path = root / extra
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("changed affected consumer\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "checker repair and affected consumers")
    selected = run_native(root, base, event, without_yaml=True)
    general, _ = run_general(root, base, event, without_yaml=True)
    assert general["lint"] == "true"
    if additional is None:
        assert selected == {}
        assert general["cli"] == general["addons"] == general["site"] == general["package_tests"] == "false"
    elif additional == "budget":
        assert selected == {"policy_tests": "true", "policy": "true", "policy_source": "true"}
        assert general["cli"] == general["addons"] == general["package_tests"] == "false"
    elif additional == "guest":
        assert selected["guest"] == "true"
        assert selected.get("executor") != "true"
    elif additional == "executor":
        assert selected["executor"] == "true"
    else:
        assert selected["rust"] == selected["guest"] == selected["executor"] == "true"
        assert general["cli"] == general["addons"] == general["package_tests"] == "true"


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("changed", ["validation", "receiver", "test-command", "package-consumer", "guest-inputs", "guest-oci-verifier", "shared", "new-job", "malformed"])
def test_general_workflow_edits_follow_the_actual_native_producers(history, event, changed):
    root, _ = history
    workflow = root / ".github/workflows/ci.yml"
    workflow.parent.mkdir(parents=True)
    original = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    workflow.write_text(yaml.safe_dump(original))
    git(root, "add", ".")
    git(root, "commit", "-qm", "base workflow")
    base = git(root, "rev-parse", "HEAD")
    if changed == "validation":
        original["jobs"]["test-cli"]["if"] = "always()"
        original["jobs"]["test-addons"]["if"] = "always()"
    elif changed == "test-command":
        original["jobs"]["test-addons"]["steps"][-1]["run"] = "changed retained Python selection"
    elif changed == "receiver":
        step = next(step for step in original["jobs"]["test-addons"]["steps"]
                    if step.get("name") == "Download production guest test inputs")
        step["with"]["name"] = "wrong-" + step["with"]["name"]
    elif changed == "package-consumer":
        step = next(step for step in original["jobs"]["test-addons"]["steps"]
                    if step.get("name") == "Restore native test executable permissions")
        step["run"] += "\nchanged package verification"
    elif changed in ("guest-inputs", "guest-oci-verifier"):
        original["jobs"][changed]["if"] = "always()"
    elif changed == "shared":
        original["env"] = {"SHARED_COMPILER_INPUT": "changed"}
    elif changed == "new-job":
        original["jobs"]["unknown-producer"] = {"runs-on": "ubuntu-latest", "steps": [{"run": "build"}]}
    workflow.write_text("invalid: [yaml" if changed == "malformed" else yaml.safe_dump(original))
    (root / "website/index.html").write_text("changed website\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate workflow")
    native = run_native(root, base, event)
    general, _ = run_general(root, base, event)
    assert run_general(root, base, event, comparison_only=True)[0] == {"yaml": "true"}
    assert general["addons"] == general["cli"] == "true"
    if changed == "validation":
        assert native == {}
        assert general["package_tests"] == "false"
        unavailable = run_native(root, base, event, without_yaml=True)
        assert unavailable["rust"] == unavailable["guest"] == "true"
        assert run_general(root, base, event, without_yaml=True)[0]["package_tests"] == "true"
    else:
        assert all(native[key] == "true" for key in ("rust", "guest", "macos", "executor"))
        assert general["package_tests"] == "true"


@pytest.mark.parametrize("path,selected", [
    ("proxy/src/http.rs", False), ("proxy/src/jobs/hyperlight/runtime.rs", True),
    ("jobs/hyperlight-host/src/main.rs", True), ("jobs/hyperlight-host/vendor/dependency.rs", True),
    ("scripts/build_hyperlight_jobs.py", True), (".cargo/config.toml", True),
])
def test_adapter_follows_its_own_inputs_and_protocol_consumer(history, path, selected):
    root, base = history
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed input\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    result = run_native(root, base)
    assert (result.get("hyperlight_adapter") == "true") is selected
    job = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["focused-pr"]
    adapter = next(step for step in job["steps"] if step.get("name") == "Check the Hyperlight host adapter")
    assert adapter["if"] == "needs.native-changes.outputs.hyperlight_adapter == 'true'"


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_ledger_only_changes_select_the_existing_early_source_check(history, event):
    root, base = history
    ledger = root / "docs/proxy-cutover-deletion-map.md"
    ledger.parent.mkdir()
    ledger.write_text("updated current evidence paths\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "ledger only")
    assert run_general(root, base, event, without_yaml=True)[0] == {
        "cli": "false", "addons": "true", "lint": "true", "site": "false", "package_tests": "false",
    }
    assert run_native(root, base, event, without_yaml=True) == {}


@pytest.fixture(scope="module")
def deployed_workflow_reader(tmp_path_factory):
    scratch = tmp_path_factory.mktemp("workflow-reader")
    steps = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["native-changes"]["steps"]
    step = next(step for step in steps if step.get("id") == "workflow_reader")
    output = scratch / "output"
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=ROOT, capture_output=True, text=True,
                            env=dict(os.environ, RUNNER_TEMP=str(scratch), GITHUB_OUTPUT=str(output),
                                     UV_OFFLINE="true", BASH_ENV=os.devnull), timeout=120)
    assert result.returncode == 0, result.stderr
    python = dict(line.split("=", 1) for line in output.read_text().splitlines())["python"]
    packages = json.loads(subprocess.check_output(["uv", "pip", "list", "--python", python, "--format", "json"], text=True))
    assert [package["name"].lower() for package in packages] == ["pyyaml"]
    return python


@pytest.mark.parametrize("entrypoint", ["general", "native"])
@pytest.mark.parametrize("change", ["admission", "receiver", "budget"])
def test_actual_selector_callers_use_only_the_requested_reader(history, deployed_workflow_reader, entrypoint, change):
    root, _ = history
    (root / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts/select_ci_checks.py", root / "scripts/select_ci_checks.py")
    shutil.copy2(ROOT / "uv.lock", root / "uv.lock")
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    ci = root / ".github/workflows/ci.yml"
    ci.parent.mkdir(parents=True)
    ci.write_text(yaml.safe_dump(workflow))
    mapping = root / "docs/assurance-map.toml"
    mapping.parent.mkdir()
    mapping.write_text("original map\n")
    accepted = root / "tools/assurance/accepted.json"
    accepted.parent.mkdir(parents=True)
    accepted.write_text(json.dumps({"map_sha256": hashlib.sha256(mapping.read_bytes()).hexdigest()}))
    git(root, "add", ".")
    git(root, "commit", "-qm", "selector inputs")
    base = git(root, "rev-parse", "HEAD")
    if change == "admission":
        workflow["jobs"]["test-addons"]["if"] = "always()"
        ci.write_text(yaml.safe_dump(workflow))
    elif change == "receiver":
        receiver = next(step for step in workflow["jobs"]["test-addons"]["steps"]
                        if step.get("name") == "Download production guest test inputs")
        receiver["with"]["name"] = "wrong-" + receiver["with"]["name"]
        ci.write_text(yaml.safe_dump(workflow))
    else:
        mapping.write_text("updated test paths\n")
        accepted.write_text(json.dumps({"map_sha256": hashlib.sha256(mapping.read_bytes()).hexdigest()}))
        budget = root / "proxy/src/policy/budgets.rs"
        budget.parent.mkdir(parents=True)
        budget.write_text("changed budget source\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate")
    job = (yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["ci-changes"] if entrypoint == "general"
           else yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["native-changes"])
    detect = next(step for step in job["steps"] if step.get("id") == "comparison_inputs")
    select = next(step for step in job["steps"] if step.get("id") == ("select" if entrypoint == "general" else "changes"))
    for available in (False, True):
        output = root / ".git/caller-output"
        output.unlink(missing_ok=True)
        env = dict(os.environ, EVENT="pull_request", BASE=base, EXPECTED_HEAD=git(root, "rev-parse", "HEAD"),
                   GITHUB_WORKSPACE=str(root), GITHUB_OUTPUT=str(output), RUNNER_TEMP=str(root), BASH_ENV=os.devnull)
        subprocess.run(["bash", "-e", "-c", detect["run"]], cwd=root, env=env, check=True, capture_output=True)
        needed = dict(line.split("=", 1) for line in output.read_text().splitlines())["yaml"]
        assert (needed == "true") is (change != "budget")
        env["WORKFLOW_PYTHON"] = deployed_workflow_reader if needed == "true" and available else ""
        output.unlink()
        result = subprocess.run(["bash", "-e", "-c", select["run"]], cwd=root, env=env, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        selected = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
        broad = change == "receiver" or change == "admission" and not available
        if entrypoint == "native":
            if broad:
                assert selected["rust"] == selected["guest"] == "true"
            elif change == "budget":
                assert selected == {"policy_tests": "true", "policy": "true", "policy_source": "true"}
            else:
                assert selected == {}
        else:
            assert selected["package_tests"] == ("true" if broad else "false")


@pytest.mark.parametrize("paths,expected", [
    (["proxy/src/policy/budgets.rs"], {"policy_tests": "true", "policy": "true", "policy_source": "true"}),
    (["tests/proxy_contracts/test_agent_api_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_connect_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_operator_budgets.py"], {"policy_tests": "true", "policy": "true"}),
    (["tests/proxy_contracts/test_agent_api_status.py"], {"policy_tests": "true", "policy": "true"}),
    (["proxy/coord-client/src/coord_tools.rs"], {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["cli/tests/test_coord_mcp_adapter.py"], {"coord_tests": "true", "coord": "true"}),
    (["tests/proxy_contracts/test_work_timeline.py"], {"timeline_tests": "true", "direct": "true", "direct_source": "false"}),
    (["proxy/coord/src/main.rs", "proxy/coord-client/src/coord_tools.rs"], {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["proxy/src/flow_store/query.rs"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["proxy/src/trace/lib.rs"], {"storage_components_only": "true", "storage_callers": "true"}),
    (["proxy/component-tests/flow-store/flow_store.rs"], {"storage_components_only": "true", "storage_callers": "false"}),
    (["proxy/src/circuits/config.rs"], {"circuits_tests": "true", "direct": "true", "direct_source": "true"}),
    (["proxy/src/policy/circuit_settings.rs"], {"circuits_tests": "true", "direct": "true", "direct_source": "true"}),
    (["tests/proxy_contracts/test_circuit_reload.py"], {"circuits_tests": "true", "direct": "true", "direct_source": "false"}),
    (["proxy/coord-timeline/src/lib.rs"], {"timeline_tests": "true", "direct": "true", "direct_source": "true"}),
    (["proxy/coord-timeline/src/schema.sql"], {"timeline_tests": "true", "direct": "true", "direct_source": "true"}),
    (["proxy/coord-timeline/src/monitor.css"], {"timeline_tests": "true", "direct": "true", "direct_source": "true"}),
    (["proxy/supervisor-report/src/lib.rs"], {"coord_tests": "true", "timeline_tests": "true", "coord": "true", "coord_source": "true"}),
    (["proxy/src/project/reconciliation.rs"], {"project_tests": "true", "direct": "true", "direct_source": "true"}),
    (["tests/proxy_contracts/test_native_project_cli.py"], {"project_tests": "true", "direct": "true", "direct_source": "false"}),
    (["proxy/src/dispatch/site.rs"], {"site_component": "true", "direct": "true", "direct_source": "false"}),
    (["guest/command/Cargo.lock"], dict.fromkeys(("rust", "guest", "macos", "linux", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
    (["proxy/component-tests/circuits/config.rs"], {"circuit_unit_tests":"true", "direct":"true", "direct_source":"false"}),
    (["proxy/component-tests/supervisor-report.rs"], {"report_unit_tests":"true", "direct":"true", "direct_source":"false"}),
    (["website/index.html"], {}),
    (["proxy/src/policy/budgets.rs", "proxy/src/http.rs"], {"rust": "true", "policy_tests": "true"}),
    (["proxy/coord-client/src/coord_tools.rs", "proxy/src/http.rs"], {"rust": "true", "coord_tests": "true", "macos": "true", "coord_source": "true"}),
    (["proxy/src/flow_store/Cargo.toml"], dict.fromkeys(("rust", "guest", "macos", "linux", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
    (["proxy/coord/Cargo.toml"], dict.fromkeys(("rust", "guest", "macos", "linux", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
    (["site/index.md"], {}),
    (["proxy/Cargo.lock"], dict.fromkeys(("rust", "guest", "macos", "linux", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
    (["unclassified-build-input"], dict.fromkeys(("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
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


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("paths,expected", [
    (["proxy/src/policy/budgets.rs", "proxy/coord-client/src/coord_tools.rs"],
     {"policy_tests": "true", "coord_tests": "true", "coord_source": "true", "coord": "true"}),
    (["proxy/src/policy/budgets.rs", "proxy/coord-client/src/coord_tools.rs", "proxy/component-tests/request-trace/tests.rs"],
     {"policy_tests": "true", "coord_tests": "true", "coord_source": "true", "coord": "true",
      "storage_components_only": "true", "storage_callers": "false"}),
    (["proxy/src/policy/budgets.rs", "cli/tests/test_coord_mcp_adapter.py"],
     {"policy_tests": "true", "coord_tests": "true", "coord": "true"}),
    (["proxy/src/policy/budgets.rs", "proxy/component-tests/request-trace/tests.rs"],
     {"policy_tests": "true", "policy": "true", "policy_source": "true",
      "storage_components_only": "true", "storage_callers": "false"}),
    (["proxy/src/policy/budgets.rs", "proxy/src/flow_store/query.rs"],
     {"policy_tests": "true", "policy": "true", "policy_source": "true",
      "storage_components_only": "true", "storage_callers": "true"}),
    (["tests/proxy_contracts/test_agent_api_status.py"], {"policy_tests": "true", "policy": "true"}),
    (["proxy/src/policy/budgets.rs", "tests/proxy_contracts/test_agent_api_status.py"],
     {"policy_tests": "true", "policy": "true", "policy_source": "true"}),
    (["tests/proxy_contracts/test_agent_api_status.py", "proxy/coord-client/src/coord_tools.rs"],
     {"policy_tests": "true", "coord_tests": "true", "coord_source": "true", "coord": "true"}),
    (["tests/proxy_contracts/test_agent_api_status.py", "proxy/component-tests/request-trace/tests.rs"],
     {"policy_tests": "true", "policy": "true", "storage_components_only": "true", "storage_callers": "false"}),
])
def test_mixed_policy_changes_keep_their_focused_producers(history, event, paths, expected):
    root, base = history
    for path in paths:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed policy consumers")
    assert run_native(root, base, event) == expected


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("additional", ["scripts/build_guest_command.sh", "guest/command/src/main.rs",
                                         "proxy/Cargo.lock", ".github/workflows/proxy-rust.yml", "unclassified-input"])
def test_mixed_policy_components_keep_genuine_guest_and_shared_qualification(history, event, additional):
    root, base = history
    for path in ["proxy/src/policy/budgets.rs", "proxy/coord-client/src/coord_tools.rs",
                 "proxy/component-tests/request-trace/tests.rs", additional]:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "shared or guest input")
    selected = run_native(root, base, event)
    assert selected["rust"] == selected["guest"] == selected["policy_tests"] == selected["coord_tests"] == "true"
    assert "policy" not in selected and "coord" not in selected and "storage_components_only" not in selected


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
    assert run_native(root, candidate) == {"coord_tests": "true", "coord": "true", "coord_source": "true"}
    assert run_general(root, candidate)[0]["site"] == "true"


@pytest.mark.parametrize("base", ["", "0" * 40, "missing", "HEAD"])
def test_native_incomplete_change_data_keeps_full_coverage(history, base):
    root, _ = history
    assert run_native(root, base) == dict.fromkeys(
        ("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("paths,expected", [
    (["docs/DEVELOPERS.md"], {}),
    (["docs/host-operations.md"], {"executor": "true"}),
    (["proxy/src/policy/budgets.rs", "docs/DEVELOPERS.md"],
     {"policy_tests": "true", "policy": "true", "policy_source": "true"}),
    (["tests/proxy_contracts/test_agent_api_budgets.py", "docs/DEVELOPERS.md"],
     {"policy_tests": "true", "policy": "true"}),
    (["proxy/coord-client/src/coord_tools.rs", "docs/DEVELOPERS.md"],
     {"coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["cli/tests/test_coord_mcp_adapter.py", "docs/DEVELOPERS.md"],
     {"coord_tests": "true", "coord": "true"}),
    (["proxy/src/policy/budgets.rs", "docs/host-operations.md"],
     {"executor": "true", "policy_tests": "true", "policy": "true", "policy_source": "true"}),
    (["proxy/coord-client/src/coord_tools.rs", "docs/host-operations.md"],
     {"executor": "true", "coord_tests": "true", "coord": "true", "coord_source": "true"}),
    (["proxy/src/policy/budgets.rs", "README.md", "SECURITY.md", "AGENTS.md"],
     {"policy_tests": "true", "policy": "true", "policy_source": "true"}),
    (["proxy/Cargo.lock", "docs/DEVELOPERS.md"], dict.fromkeys(
        ("rust", "guest", "macos", "linux", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
    (["unclassified-build-input", "docs/DEVELOPERS.md"], dict.fromkeys(
        ("rust", "guest", "macos", "linux", "executor", "policy_tests", "coord_tests", "circuits_tests", "timeline_tests", "project_tests", "operator_tests", "hyperlight_adapter"), "true")),
])
def test_documentation_preserves_focused_native_consumers_and_packaged_guide(history, event, paths, expected):
    root, base = history
    for path in paths:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "native and documentation inputs")
    assert run_native(root, base, event) == expected
    assert run_general(root, base, event)[0]["lint"] == "true"


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("input_path", ["host-executor/src/lib.rs", "docs/host-operations.md",
                                       "LICENSE", "unclassified-build-input"])
def test_independent_lock_does_not_hide_mixed_executor_inputs(history, event, input_path):
    root, base = history
    for path in ("proxy/Cargo.lock", input_path):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "independent lock and executor input")
    selected = run_native(root, base, event)
    assert selected["executor"] == selected["rust"] == "true"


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
    assert selected == {"cli": "false", "addons": "false", "lint": "false", "site": "true", "package_tests": "false"}
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    for key in ("test-cli", "test-addons", "lint"):
        job = workflow["jobs"][key]
        if key in ("test-cli", "test-addons"):
            assert job["if"] == "${{ !cancelled() }}"
        steps = job["steps"]
        assert steps[0]["name"] == "Check affected-work selection"
        assert all("needs.ci-changes.outputs." in step["if"] for step in steps[1:])


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("path", [
    "tests/proxy_contracts/test_agent_api_budgets.py",
    "tests/proxy_contracts/test_connect_budgets.py",
    "tests/proxy_contracts/test_operator_budgets.py",
    "tests/proxy_contracts/test_agent_api_status.py",
    "cli/tests/test_coord_mcp_adapter.py",
])
@pytest.mark.parametrize("additional", [None, "cli/tests/test_cli.py", "unclassified-input"])
def test_native_contract_tests_keep_their_owner_without_losing_mixed_general_checks(history, event, path, additional):
    root, base = history
    for changed in [path, *([additional] if additional else [])]:
        target = root / changed
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "policy tests")
    general, _ = run_general(root, base, event)
    if additional:
        assert set(general.values()) == {"true"}
    else:
        assert general == {"cli": "false", "addons": "false", "lint": "true", "site": "false", "package_tests": "false"}
    selected = run_native(root, base, event)
    assert selected["coord_tests" if path.startswith("cli/") else "policy_tests"] == "true"
    if path.startswith("cli/") and not additional:
        budget = root / "proxy/src/policy/budgets.rs"
        budget.parent.mkdir(parents=True)
        budget.write_text("changed budget\n")
        git(root, "add", "proxy/src/policy/budgets.rs")
        git(root, "commit", "-qm", "MCP and budget changes")
        assert run_general(root, base, event)[0] == general
        assert run_native(root, base, event) == {"policy_tests": "true", "coord_tests": "true", "coord": "true"}


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("source,packages", [
    ("proxy/coord-timeline/src/lib.rs", ["safeyolo-coord-timeline", "safeyolo-supervisor-report"]),
    ("proxy/src/project/reconciliation.rs", ["safeyolo-project"]),
])
def test_mixed_component_sources_run_changed_circuit_unit_tests(history, event, source, packages):
    root, base = history
    for changed in ["proxy/component-tests/circuits/config.rs", source]:
        target = root / changed
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("candidate\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed component changes")
    selected = run_native(root, base, event)
    assert selected["direct_source"] == selected["circuit_unit_tests"] == "true"
    job = yaml.safe_load((ROOT / ".github/workflows/proxy-rust.yml").read_text())["jobs"]["consumer-contracts"]
    assert job["env"]["CIRCUIT_UNIT_TESTS"] == "${{ needs.native-changes.outputs.circuit_unit_tests }}"
    step = next(step for step in job["steps"] if step.get("name") == "Test changed circuit and timeline components")
    wrapper = root / "scripts/cargo_with_space.sh"
    wrapper.parent.mkdir()
    wrapper.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    wrapper.chmod(0o755)
    result = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=root, capture_output=True, text=True, check=True,
                            env=dict(os.environ, CIRCUITS=selected.get("circuits_tests", "false"),
                                     CIRCUIT_UNIT_TESTS=selected["circuit_unit_tests"],
                                     TIMELINE=selected.get("timeline_tests", "false"),
                                     PROJECT=selected.get("project_tests", "false"), REPORT_TESTS="false"))
    assert [line for line in result.stdout.splitlines() if line.startswith("safeyolo-")] == ["safeyolo-circuits", *packages]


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
    assert run_general(root, upstream)[0] == {"cli":"false","addons":"false","lint":"false","site":"true", "package_tests":"false"}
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
