"""Tests for the mechanical Dispatch publication boundary."""

from __future__ import annotations

import fnmatch
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.legacy_dispatch import check_site as check_dispatch_site

REPO_ROOT = Path(__file__).resolve().parents[1]


def publication_admits(patterns: list[str], changed_paths: tuple[str, ...]) -> bool:
    for path in changed_paths:
        selected = False
        for pattern in patterns:
            if fnmatch.fnmatchcase(path, pattern.removeprefix("!")):
                selected = not pattern.startswith("!")
        if selected:
            return True
    return False


def copy_site(tmp_path: Path) -> Path:
    destination = tmp_path / "site"
    shutil.copytree(REPO_ROOT / "site", destination)
    return destination


def test_committed_site_is_fully_reproducible_and_linked() -> None:
    check_dispatch_site.validate_site(REPO_ROOT / "site")


def test_stale_generated_bytes_fail(tmp_path: Path) -> None:
    site = copy_site(tmp_path)
    page = site / "dispatch" / "2026-08-29.md"
    page.write_text(page.read_text() + "\nchanged\n")
    with pytest.raises(check_dispatch_site.SiteValidationError, match="generated content is stale"):
        check_dispatch_site.validate_site(site)


def test_obvious_secret_and_broken_local_link_fail(tmp_path: Path) -> None:
    site = copy_site(tmp_path)
    index = site / "index.md"
    index.write_text(index.read_text() + "\n`github_pat_abcdefghijklmnop`\n")
    with pytest.raises(Exception, match="credential or secret"):
        check_dispatch_site.validate_site(site)

    site = copy_site(tmp_path / "links")
    index = site / "index.md"
    index.write_text(index.read_text() + "\n[Missing](/not-present/)\n")
    with pytest.raises(check_dispatch_site.SiteValidationError, match="broken local link"):
        check_dispatch_site.validate_site(site)

    site = copy_site(tmp_path / "private-link")
    index = site / "index.md"
    index.write_text(index.read_text() + "\n[Private](https://localhost/status)\n")
    with pytest.raises(check_dispatch_site.SiteValidationError, match="public HTTPS"):
        check_dispatch_site.validate_site(site)

    site = copy_site(tmp_path / "inline-code-links")
    index = site / "index.md"
    original = index.read_text()
    index.write_text(original + "\n`[Example](missing)`\n")
    check_dispatch_site.validate_site(site)
    index.write_text(original + "\n`[Example](missing)` [Missing](/not-present/)\n")
    with pytest.raises(check_dispatch_site.SiteValidationError, match="broken local link"):
        check_dispatch_site.validate_site(site)


@pytest.mark.parametrize("link", [
    "[Missing](`a`)",
    "[Missing](pre`a`post)",
    "[Missing](<`a`>)",
    "[`Missing`](`a`)",
    "`文` [Missing](`a`)",
    "[`Missing`](/not-present/)",
    "[Section](#`a) [Missing](/not-present/`)",
])
def test_link_destinations_keep_backticks(tmp_path: Path, link: str) -> None:
    site = copy_site(tmp_path)
    index = site / "index.md"
    index.write_text(index.read_text() + f"\n{link}\n")
    with pytest.raises(check_dispatch_site.SiteValidationError, match="broken local link"):
        check_dispatch_site.validate_site(site)


def test_backtick_fragment_and_code_example_pass(tmp_path: Path) -> None:
    site = copy_site(tmp_path)
    index = site / "index.md"
    index.write_text(index.read_text() + "\n[Section](#`a`)\n``[Example](`missing`)``\n")
    check_dispatch_site.validate_site(site)


def test_publication_branch_scope_is_fixed_to_content_paths() -> None:
    check_dispatch_site.validate_publication_scope(
        (
            "site/_sources/dispatch/2026-08-30.json",
            "site/dispatch/2026-08-30.md",
            "site/snapshots/2026-W35.md",
            "site/topics/coord.md",
        )
    )
    with pytest.raises(check_dispatch_site.SiteValidationError, match="outside"):
        check_dispatch_site.validate_publication_scope(
            ("site/dispatch/2026-08-30.md", ".github/workflows/pages.yml")
        )


def test_workflows_keep_manual_publication_default_and_deploy_separate() -> None:
    publication = (REPO_ROOT / ".github/workflows/dispatch-publication.yml").read_text()
    pages = (REPO_ROOT / ".github/workflows/pages.yml").read_text()
    assert "pull_request:" in publication
    assert "pull_request_target" not in publication
    assert "contents: write" not in publication
    assert "merge" not in publication.lower()
    assert "startsWith(github.head_ref, 'dispatch/')" in publication
    assert "workflow_dispatch:" in pages
    assert "environment:\n      name: github-pages" in pages
    assert "pull_request:" not in pages


@pytest.mark.parametrize(("workflow_name", "job_name", "event"), [
    ("dispatch-publication.yml", "validate", "pull_request"),
    ("pages.yml", "build", "push"),
])
@pytest.mark.parametrize("build_status", [0, 23])
def test_publication_build_profile_matches_consumers_and_preserves_failures(
    tmp_path: Path, workflow_name: str, job_name: str, event: str, build_status: int,
) -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows" / workflow_name).read_text())
    paths = workflow[True][event]["paths"]
    for source in (
        "scripts/cargo_with_space.sh", "scripts/rust_cache_command.sh",
        f".github/workflows/{workflow_name}", "website/index.html",
        "site/_sources/dispatch/example.json", "proxy/src/dispatch/lib.rs",
        "proxy/src/dispatch/site.rs", "proxy/src/dispatch/site_tool.rs",
        "proxy/python-json/src/document.rs", "proxy/src/inspection/src/host_names.rs",
        "proxy/data/host_names/nameprep.json", "proxy/operator-cli.json",
        "proxy/operator_cli_codegen.rs", "proxy/src/operator_cli/build.rs",
        "proxy/src/operator_cli/src/cli_spec.rs", "tools/site/Cargo.toml",
        "tools/site/Cargo.lock", "proxy/rust-toolchain.toml",
    ):
        assert publication_admits(paths, (source,)), source
    for unrelated in ("proxy/Cargo.toml", "proxy/Cargo.lock", "proxy/src/policy/budgets.rs"):
        assert not publication_admits(paths, (unrelated,)), unrelated
    assert publication_admits(paths, ("tests/test_check_dispatch_site.py",)) == (workflow_name == "dispatch-publication.yml")
    job = workflow["jobs"][job_name]
    steps = job["steps"]
    cache = next(step for step in steps if step.get("uses", "").startswith("Swatinem/rust-cache@"))
    assert cache["with"]["shared-key"] == "development-dispatch"
    assert "key" not in cache["with"]
    assert cache["with"]["workspaces"] == "tools/site -> target"
    build = next(step for step in steps if step.get("name") == "Build the site validation and reference tool")
    contracts = next((step for step in steps if step.get("name") == "Test site publication contracts"), None)
    assert (contracts is not None) == (workflow_name == "dispatch-publication.yml")
    if contracts:
        assert steps.index(contracts) < steps.index(build)
        assert shlex.split(contracts["run"]) == [
            "uv", "run", "--frozen", "--python", "3.12", "--only-group", "guest-tests",
            "--only-group", "ci-selection", "pytest", "-q", "tests/test_check_dispatch_site.py",
            "tests/test_workflow_action_pins.py::test_workflows_parse_as_yaml",
            "tests/test_workflow_action_pins.py::test_external_actions_use_documented_full_sha_pins",
        ]
        assert not contracts.get("if")
        assert not contracts.get("continue-on-error")
    assert steps.index(cache) < steps.index(build)
    environment = {**job.get("env", {}), **build.get("env", {})}
    assert "CARGO_BUILD_JOBS" not in environment
    assert "--release" not in build["run"]
    arguments = shlex.split(build["run"])
    assert arguments[arguments.index("--profile") + 1] == "dev"
    assert "--locked" in arguments
    assert arguments[arguments.index("--bin") + 1] == "safeyolo-site"
    assert arguments[arguments.index("--manifest-path") + 1] == "tools/site/Cargo.toml"
    consumers = [step for step in steps if "safeyolo-site check-site" in step.get("run", "")]
    assert consumers
    for consumer in consumers:
        assert shlex.split(consumer["run"])[0] == "tools/site/target/debug/safeyolo-site"
        assert steps.index(build) < steps.index(consumer)
        assert not consumer.get("continue-on-error")

    # Exercise the stored build shell after rust-cache has exported zero.
    wrapper = tmp_path / "scripts/cargo_with_space.sh"
    wrapper.parent.mkdir()
    wrapper.write_text('#!/bin/bash\nset -eu\n'
                       'test "$CARGO_INCREMENTAL" = 1\ntest "$CARGO_PROFILE_DEV_DEBUG" = 0\n'
                       'test "$SAFEYOLO_CARGO_SPACE_POLL_SECONDS" = 1\n'
                       'exit "$BUILD_STATUS"\n')
    wrapper.chmod(0o755)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", build["run"]],
        cwd=tmp_path, capture_output=True, text=True,
        env={**os.environ, "CARGO_INCREMENTAL": "0", "BUILD_STATUS": str(build_status), **environment},
    )
    assert result.returncode == build_status, result.stderr
    assert not build.get("continue-on-error")

    if contracts:
        uv = tmp_path / "bin/uv"
        uv.parent.mkdir()
        uv.write_text('#!/bin/sh\nexit "$BUILD_STATUS"\n')
        uv.chmod(0o755)
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", contracts["run"]],
            cwd=tmp_path, capture_output=True, text=True,
            env={**os.environ, "PATH": f"{uv.parent}{os.pathsep}{os.environ['PATH']}",
                 "BUILD_STATUS": str(build_status), "BASH_ENV": os.devnull},
        )
        assert result.returncode == build_status, result.stderr


@pytest.mark.parametrize("workflow_name,event", [
    ("dispatch-publication.yml", "pull_request"),
    ("pages.yml", "push"),
])
@pytest.mark.parametrize("other,expected", [
    (None, False),
    ("website/how-it-works/coord/index.html", True),
    ("proxy/src/operator_cli/src/cli_spec.rs", True),
    ("proxy/src/operator_cli/Cargo.toml", True),
    ("proxy/src/operator_cli/build.rs", True),
    ("proxy/src/policy/budgets.rs", False),
])
def test_publication_skips_renderer_and_direct_tests_but_keeps_consumed_inputs(
    workflow_name: str, event: str, other: str | None, expected: bool,
) -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows" / workflow_name).read_text())
    paths = ("proxy/src/operator_cli/src/operator_output.rs", "proxy/src/operator_cli/tests/coord_output.rs")
    if other:
        paths = (*paths, other)
    assert publication_admits(workflow[True][event]["paths"], paths) == expected


@pytest.mark.parametrize(("workflow_name", "job_name"), [
    ("dispatch-publication.yml", "validate"),
    ("pages.yml", "build"),
])
@pytest.mark.parametrize("tool_status", [0, 29])
def test_site_workflow_consumers_propagate_tool_failures(
    tmp_path: Path, workflow_name: str, job_name: str, tool_status: int,
) -> None:
    workflow = yaml.safe_load((REPO_ROOT / ".github/workflows" / workflow_name).read_text())
    job = workflow["jobs"][job_name]
    tool = tmp_path / "tools/site/target/debug/safeyolo-site"
    tool.parent.mkdir(parents=True)
    tool.write_text('#!/bin/bash\nset -eu\n'
                    'printf "%s\\n" "$*" >> "$TOOL_CALLS"\n'
                    'exit "$TOOL_STATUS"\n')
    tool.chmod(0o755)
    assembly = tmp_path / "scripts/assemble_site.sh"
    assembly.parent.mkdir()
    assembly.write_text('#!/bin/bash\ntouch "$ASSEMBLED"\n')
    assembly.chmod(0o755)
    consumers = [step for step in job["steps"] if "safeyolo-site " in step.get("run", "")]
    assert any("cli-reference" in step["run"] for step in consumers)
    for number, step in enumerate(consumers):
        calls, assembled = tmp_path / f"calls-{number}", tmp_path / f"assembled-{number}"
        command = step["run"].replace("${{ github.event.pull_request.base.sha }}", "a" * 40)
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", command],
            cwd=tmp_path, capture_output=True, text=True,
            env={**os.environ, "RUNNER_TEMP": str(tmp_path), "TOOL_CALLS": str(calls),
                 "TOOL_STATUS": str(tool_status), "ASSEMBLED": str(assembled)},
        )
        assert result.returncode == tool_status, result.stderr
        assert calls.read_text().startswith(("check-site", "cli-reference"))
        if "assemble_site.sh" in command:
            assert assembled.exists() == (tool_status == 0)
        assert not step.get("continue-on-error")
