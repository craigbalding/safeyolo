"""Check content validation before Cargo source timestamps are restored."""

import json
import os
import subprocess

import pytest

from scripts import cargo_cache_source_times


def tracked_sources(tmp_path):
    repository = tmp_path / "checkout"
    repository.mkdir()
    subprocess.run(["git", "init", "-q", str(repository)], check=True)
    source = repository / "source file.rs"
    source.write_text("old source")
    os.utime(source, ns=(1_000_000_000, 1_000_000_001))
    subprocess.run(["git", "add", "."], cwd=repository, check=True)
    return repository, source, tmp_path / "target"


def test_identical_contents_keep_the_cached_nanosecond_timestamp(tmp_path):
    repository, source, target = tracked_sources(tmp_path)
    assert cargo_cache_source_times.save_source_times(repository, target) == 1
    os.utime(source, None)
    assert cargo_cache_source_times.restore_source_times(repository, target) == 1
    assert source.stat().st_mtime_ns == 1_000_000_001
    assert source.read_text() == "old source"


def test_changed_new_and_deleted_files_do_not_reuse_source_timestamps(tmp_path):
    repository, source, target = tracked_sources(tmp_path)
    cargo_cache_source_times.save_source_times(repository, target)
    source.write_text("new source")
    os.utime(source, ns=(1_000_000_000, 1_000_000_001))
    new = repository / "new.rs"
    new.write_text("new file")
    subprocess.run(["git", "add", "."], cwd=repository, check=True)
    assert cargo_cache_source_times.restore_source_times(repository, target) == 0
    assert source.stat().st_mtime_ns > 1_000_000_001
    assert source.read_text() == "new source" and new.read_text() == "new file"
    source.unlink()
    assert cargo_cache_source_times.restore_source_times(repository, target) == 0
    assert not source.exists()


def test_cold_cache_and_tracked_symlinks_leave_external_files_unchanged(tmp_path):
    repository, source, target = tracked_sources(tmp_path)
    assert cargo_cache_source_times.restore_source_times(repository, target) == 0
    assert source.stat().st_mtime_ns == 1_000_000_001
    external = tmp_path / "external"
    external.write_text("external input")
    before = external.stat().st_mtime_ns
    (repository / "link.rs").symlink_to(external)
    subprocess.run(["git", "add", "."], cwd=repository, check=True)
    assert cargo_cache_source_times.save_source_times(repository, target) == 1
    assert cargo_cache_source_times.restore_source_times(repository, target) == 1
    assert external.stat().st_mtime_ns == before


def test_invalid_cache_metadata_and_unexpected_read_failures_are_reported(tmp_path, monkeypatch):
    repository, _, target = tracked_sources(tmp_path)
    cargo_cache_source_times.save_source_times(repository, target)
    record = target / ".safeyolo-source-times.json"
    record.write_text("invalid JSON")
    with pytest.raises(json.JSONDecodeError):
        cargo_cache_source_times.restore_source_times(repository, target)

    def denied_read(*_args, **_kwargs):
        raise PermissionError("cache read denied")

    monkeypatch.setattr(type(record), "read_text", denied_read)
    with pytest.raises(PermissionError, match="cache read denied"):
        cargo_cache_source_times.restore_source_times(repository, target)
