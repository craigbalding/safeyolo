"""Exercise CodeQL selection with real Git history and protected scans."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DISPATCH_MANIFEST = "site/_sources/dispatch/2026-08-29.json"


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


def run_codeql(root, base, event="push", expected_head=None, selector_source=None):
    steps = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text())["jobs"]["analyze"]["steps"]
    step = next(step for step in steps if step.get("id") == "select")
    script = root / "scripts/select_codeql_checks.py"
    script.parent.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", script.parent / "select_ci_checks.py")
    if selector_source is None:
        shutil.copyfile(ROOT / "scripts/select_codeql_checks.py", script)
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
    (DISPATCH_MANIFEST, "false"),
    ("site/_sources/dispatch/2026-8-29.json", "true"),
    ("site/_sources/other/2026-08-29.json", "true"),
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
    ("scripts/select_codeql_checks.py", "true"),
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
def test_codeql_failed_exact_tip_fetch_blocks_selection(history, unreadable_origin):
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
    assert result.returncode == 1, result.stderr
    assert "Cannot fetch the before revision" in result.stderr
    assert selected == {}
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


@pytest.mark.parametrize("base", ["", "0" * 40, "unavailable"])
def test_codeql_incomplete_push_diff_blocks_selection(history, base):
    root, _ = history
    result, selected = run_codeql(root, base)
    assert result.returncode == 1, result.stderr
    assert selected == {}


def test_codeql_complete_empty_push_diff_skips_analysis(history):
    root, base = history
    result, selected = run_codeql(root, base)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": "false"}


def test_codeql_push_blocks_a_mixed_change_with_an_unclassified_input(history):
    root, base = history
    (root / "website/index.html").write_text("copy change\n")
    (root / "unclassified-root-input").write_text("unknown\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "mixed change")
    result, selected = run_codeql(root, base)
    assert result.returncode == 1, result.stderr
    assert "unclassified CI input" in result.stderr
    assert selected == {}


@pytest.mark.parametrize("event", ["pull_request", "schedule"])
def test_codeql_pr_and_schedule_keep_full_analysis(history, event):
    root, base = history
    (root / "website/index.html").write_text("copy change\n")
    git(root, "commit", "-qam", "static update")
    result, selected = run_codeql(root, base, event)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": "true"}


@pytest.mark.parametrize(("event", "extra", "analyze"), [
    ("push", None, "false"),
    ("pull_request", None, "true"),
    ("push", "python", "true"),
    ("push", "symlink", "true"),
])
def test_dispatch_publication_keeps_python_and_nonregular_inputs_in_scope(history, event, extra, analyze):
    root, base = history
    manifest = root / DISPATCH_MANIFEST
    manifest.parent.mkdir(parents=True)
    if extra == "symlink":
        manifest.symlink_to("source.py")
    else:
        shutil.copyfile(ROOT / DISPATCH_MANIFEST, manifest)
    page = root / "site/dispatch/2026-08-29.md"
    page.parent.mkdir()
    shutil.copyfile(ROOT / "site/dispatch/2026-08-29.md", page)
    if extra == "python":
        (root / "site/source.py").write_text("print('Python input')\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "dispatch publication")
    result, selected = run_codeql(root, base, event)
    assert result.returncode == 0, result.stderr
    assert selected == {"analyze": analyze}


@pytest.mark.parametrize("change,static_only", [
    ("publication", "true"),
    ("python", "false"),
    ("symlink", "false"),
    ("missing-head", None),
    ("unknown-mixed", None),
    ("older-base", "false"),
    ("changed-control", "false"),
])
def test_proxy_drift_scope_reads_only_trusted_code_and_exact_checkout_trees(history, tmp_path_factory, change, static_only):
    root, _ = history
    checkouts = tmp_path_factory.mktemp("drift-checkouts")
    tools = root / "scripts"
    tools.mkdir()
    module = tools / "select_codeql_checks.py"
    shutil.copyfile(ROOT / "scripts/select_ci_checks.py", tools / "select_ci_checks.py")
    if change == "older-base":
        module.write_text("def select_codeql(diff, event):\n    return True\n")
    else:
        shutil.copyfile(ROOT / "scripts/select_codeql_checks.py", module)
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted controls")
    base = git(root, "rev-parse", "HEAD")
    # Independent shallow stores, as used by the real workflow.
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkouts / "trusted"))
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkouts / "candidate"))
    candidate = checkouts / "candidate"
    # Change the source repo, then fetch the new tree into its separate candidate checkout.
    page = root / "website/index.html"
    if change == "symlink":
        page.unlink()
        page.symlink_to("source.py")
    else:
        page.write_text("copy update\n")
    if change == "python":
        (root / "website/source.py").write_text("print('Python input')\n")
    if change == "unknown-mixed":
        (root / "unclassified-root-input").write_text("unknown\n")
    if change == "changed-control":
        module.write_text("raise AssertionError('candidate code must never run')\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "candidate source")
    head = git(root, "rev-parse", "HEAD")
    git(candidate, "fetch", "--quiet", "--depth=1", "origin", head)
    git(candidate, "checkout", "--quiet", "--detach", head)
    workflow = yaml.safe_load((ROOT / ".github/workflows/proxy-assurance.yml").read_text())
    steps = workflow["jobs"]["source-drift"]["steps"]
    scope = next(step for step in steps if step.get("id") == "scope")
    output = checkouts / "scope-output"
    result = subprocess.run(
        ["bash", "-e", "-c", scope["run"]], cwd=checkouts, capture_output=True, text=True,
        env=dict(os.environ, GITHUB_WORKSPACE=str(checkouts), GITHUB_OUTPUT=str(output),
                 EXPECTED_BASE=base, EXPECTED_HEAD="f" * 40 if change == "missing-head" else head,
                 BASH_ENV=os.devnull),
    )
    if static_only is None:
        assert result.returncode == 1, result.stderr
        assert not output.exists()
        assert "Cannot select CI checks" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert output.read_text() == f"static_only={static_only}\nskip_analysis={static_only}\n"
    assert all(steps[i]["if"] == "steps.scope.outputs.skip_analysis != 'true'" for i in (-4, -3, -2))
    assert steps[-1]["if"] == "always() && steps.scope.outputs.skip_analysis == 'false'"


@pytest.mark.parametrize("rel_path,expected_skip", [
    ("tests/proxy_contracts/test_doctor_cli.py", "true"),
    ("proxy/src/http_support.rs", "false"),
    ("proxy/data/inspection/unicode.json", "false"),
    ("tools/acceptance/uv.lock", "false"),
    ("tools/assurance/accepted.json", "false"),
    (".github/workflows/proxy-assurance.yml", "false"),
])
def test_proxy_drift_scope_skips_only_when_no_assurance_paths_changed(history, tmp_path_factory, rel_path, expected_skip):
    root, _ = history
    checkouts = tmp_path_factory.mktemp("assurance-scope")
    for rel in ("scripts/select_ci_checks.py", "scripts/select_codeql_checks.py", "tools/assurance/check.py", "tools/assurance/accepted.json"):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted assurance checker")
    base = git(root, "rev-parse", "HEAD")
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkouts / "trusted"))
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkouts / "candidate"))
    changed = root / rel_path
    changed.parent.mkdir(parents=True, exist_ok=True)
    if rel_path == "tools/assurance/accepted.json":
        snapshot = json.loads(changed.read_text())
        snapshot["workflow_sha256"] = "1" * 64
        changed.write_text(json.dumps(snapshot) + "\n")
    else:
        changed.write_text("# candidate change\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", f"touch {rel_path}")
    head = git(root, "rev-parse", "HEAD")
    candidate = checkouts / "candidate"
    git(candidate, "fetch", "--quiet", "--depth=1", "origin", head)
    git(candidate, "checkout", "--quiet", "--detach", head)
    workflow = yaml.safe_load((ROOT / ".github/workflows/proxy-assurance.yml").read_text())
    scope = next(step for step in workflow["jobs"]["source-drift"]["steps"] if step.get("id") == "scope")
    output = checkouts / "scope-output"
    result = subprocess.run(
        ["bash", "-e", "-c", scope["run"]], cwd=checkouts, capture_output=True, text=True,
        env=dict(os.environ, GITHUB_WORKSPACE=str(checkouts), GITHUB_OUTPUT=str(output),
                 EXPECTED_TRUSTED=base, EXPECTED_BASE=base, EXPECTED_HEAD=head, BASH_ENV=os.devnull),
    )
    assert result.returncode == 0, result.stderr
    assert output.read_text() == f"static_only=false\nskip_analysis={expected_skip}\n"


@pytest.mark.parametrize("case", ["symlink-outside-scope", "deleted-assurance-file", "lagging-base-revert"])
def test_proxy_drift_scope_fails_closed_on_symlinks_deletions_and_trusted_lag(history, tmp_path_factory, case):
    root, _ = history
    checkouts = tmp_path_factory.mktemp(f"assurance-{case}")
    for rel in ("scripts/select_ci_checks.py", "scripts/select_codeql_checks.py", "tools/assurance/check.py", "tools/assurance/accepted.json"):
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)
    proxy_file = root / "proxy/src/http_support.rs"
    proxy_file.parent.mkdir(parents=True, exist_ok=True)
    proxy_file.write_text("// baseline v0\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "base t0")
    base = git(root, "rev-parse", "HEAD")

    trusted_sha = base
    if case == "lagging-base-revert":
        # master advances with a security fix in proxy/src/http_support.rs (T1), while PR base lags at T0.
        proxy_file.write_text("// security fix v1\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "master security fix t1")
        trusted_sha = git(root, "rev-parse", "HEAD")
        # Adversarial PR branch based on T0 keeps http.rs at v0 and edits only a test file.
        git(root, "checkout", "-q", "-b", "candidate-pr", base)
        test_file = root / "tests/proxy_contracts/test_doctor_cli.py"
        test_file.parent.mkdir(parents=True, exist_ok=True)
        test_file.write_text("# test edit\n")
    elif case == "symlink-outside-scope":
        link = root / "tests/proxy_contracts/link.py"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("../../proxy/src/http_support.rs")
    else:
        proxy_file.unlink()

    git(root, "add", "-A")
    git(root, "commit", "-qm", f"candidate {case}")
    head = git(root, "rev-parse", "HEAD")

    git(root, "clone", "--quiet", root.as_uri(), str(checkouts / "trusted"))
    git(checkouts / "trusted", "checkout", "--quiet", "--detach", trusted_sha)
    git(root, "clone", "--quiet", "--depth=1", root.as_uri(), str(checkouts / "candidate"))
    candidate = checkouts / "candidate"
    git(candidate, "fetch", "--quiet", "--depth=1", "origin", head)
    git(candidate, "checkout", "--quiet", "--detach", head)

    workflow = yaml.safe_load((ROOT / ".github/workflows/proxy-assurance.yml").read_text())
    scope = next(step for step in workflow["jobs"]["source-drift"]["steps"] if step.get("id") == "scope")
    output = checkouts / "scope-output"
    result = subprocess.run(
        ["bash", "-e", "-c", scope["run"]], cwd=checkouts, capture_output=True, text=True,
        env=dict(os.environ, GITHUB_WORKSPACE=str(checkouts), GITHUB_OUTPUT=str(output),
                 EXPECTED_TRUSTED=trusted_sha, EXPECTED_BASE=base, EXPECTED_HEAD=head, BASH_ENV=os.devnull),
    )
    assert result.returncode == 0, result.stderr
    assert output.read_text() == "static_only=false\nskip_analysis=false\n"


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


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("unknown", [False, True])
def test_assurance_snapshot_keeps_codeql_analysis_and_unknown_input_failure(history, event, unknown):
    root, _ = history
    path = root / "tools/assurance/accepted.json"
    path.parent.mkdir(parents=True)
    snapshot = json.loads((ROOT / "tools/assurance/accepted.json").read_text())
    path.write_text(json.dumps(snapshot))
    git(root, "add", ".")
    git(root, "commit", "-qm", "trusted snapshot")
    base = git(root, "rev-parse", "HEAD")
    snapshot["checker_sha256"] = "0" * 64
    if unknown:
        snapshot["unclassified_authority"] = True
    path.write_text(json.dumps(snapshot))
    git(root, "add", ".")
    git(root, "commit", "-qm", "proposed snapshot")
    result, selected = run_codeql(root, base, event)
    if event == "push" and unknown:
        assert result.returncode != 0 and not selected
        assert "unclassified assurance snapshot fields" in result.stderr
    else:
        # Required PR analysis still runs, including for an unknown input.
        # Its success cannot clear the separate failed general selection.
        assert result.returncode == 0, result.stderr
        assert selected == {"analyze": "true"}
