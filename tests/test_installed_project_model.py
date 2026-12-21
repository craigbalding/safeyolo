"""Keep a timed-out installed model invocation inspectable without replay."""

import json
import subprocess

import pytest

from tests.blackbox import installed_project_model as model_probe


def test_model_timeout_retains_partial_events_and_refuses_unchanged_replay(tmp_path, monkeypatch):
    model = "gpt-5.3-codex"
    before = {"status": "ready", "agents": [{"name": "reviewer",
              "configuration": {"user_default_args": ["--model", model]},
              "readiness": {"ready": True}, "pending_restart": False}],
              "factories": [{"readiness": {"status": "ready"}}]}
    brief = {"revision": 2, "content_hash": "current", "markdown": "Live operator direction."}
    calls = []

    def invoke(command, **kwargs):
        calls.append(command)
        if len(calls) <= 2:
            value = before if len(calls) == 1 else brief
            return subprocess.CompletedProcess(command, 0, json.dumps(value), "")
        raise subprocess.TimeoutExpired(command, kwargs["timeout"],
            output=b'guest transport ready\n{"type":"thread.started","thread_id":"started-turn"}\n',
            stderr=b"response stream incomplete\n")

    monkeypatch.setattr(model_probe.subprocess, "run", invoke)
    output = tmp_path / "result.json"
    args = (tmp_path / "safeyolo", tmp_path / "instance", "project", "reviewer", model, "work", output)
    with pytest.raises(AssertionError):
        model_probe.run(*args)
    report = json.loads(output.read_text())
    assert len(calls) == 3 and report["model_invocations"] == 1
    observed = report["model_result"]
    assert observed["exit"] is None and observed["timed_out"] is True
    assert observed["events"] == [{"type": "thread.started", "thread_id": "started-turn"}]
    assert observed["transport_output"] == ["guest transport ready"]
    assert observed["stderr"] == "response stream incomplete\n"
    assert "passed" not in report
    retained = output.read_bytes()
    with pytest.raises(AssertionError, match="inspect the original result"):
        model_probe.run(*args)
    assert len(calls) == 3 and output.read_bytes() == retained
