import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import publish_nightly_host as nightly

SOURCE = 'a' * 40
PREVIOUS = 'b' * 40


@pytest.mark.parametrize(('status', 'should_publish'), [('ahead', True), ('behind', False)])
def test_latest_moves_only_forward(monkeypatch, status, should_publish):
    monkeypatch.setattr(nightly, 'latest', lambda: {'tag_name': f'host-{PREVIOUS}'})
    monkeypatch.setattr(nightly, 'command', lambda *args: json.dumps({'status': status}))
    assert nightly.newer_than_latest(SOURCE) is should_publish


def test_same_commit_does_not_publish_again(monkeypatch):
    monkeypatch.setattr(nightly, 'latest', lambda: {'tag_name': f'host-{SOURCE}'})
    assert nightly.newer_than_latest(SOURCE) is False


def test_incomplete_or_different_draft_asset_is_not_published(tmp_path):
    archive = tmp_path / 'host.tar.gz'
    archive.write_bytes(b'host archive')
    assets = {archive.name: archive}
    assert nightly.missing_assets([], assets) == [archive.name]
    published = {'name': archive.name, 'state': 'uploaded', 'size': archive.stat().st_size,
                 'digest': f'sha256:{nightly.sha256(archive)}'}
    assert not nightly.missing_assets([published], assets)
    with pytest.raises(ValueError, match='differs'):
        nightly.missing_assets([{**published, 'digest': 'sha256:' + '0' * 64}], assets)


def test_existing_nightly_is_the_only_automatic_publisher():
    workflow = Path(__file__).resolve().parents[1] / '.github/workflows/proxy-rust.yml'
    job = yaml.safe_load(workflow.read_text())['jobs']['publish-nightly-host']
    assert job['needs'] == 'guest-inputs'
    assert "github.event_name == 'schedule'" in job['if']
    assert 'github.event.repository.default_branch' in job['if']
    assert job['permissions'] == {'actions': 'read', 'contents': 'write'}


def test_owned_draft_resumes_original_nightly():
    draft = {'isDraft': True, 'isPrerelease': False, 'targetCommitish': SOURCE,
             'body': nightly.release_notes(SOURCE, 123)}
    assert nightly.pending_run(draft, SOURCE, 456) == 123
    with pytest.raises(ValueError, match='not created'):
        nightly.pending_run({**draft, 'body': 'Manual draft'}, SOURCE, 456)


def test_a_push_build_cannot_publish_a_nightly(monkeypatch):
    run = {'event': 'push', 'head_branch': 'master', 'head_sha': SOURCE,
           'path': nightly.packages.HOST_WORKFLOW}
    monkeypatch.setattr(nightly.packages, 'gh', lambda _: run)
    with pytest.raises(ValueError, match='scheduled default-branch'):
        nightly.producer_for_source(42, 'master', SOURCE)
    run['event'] = 'schedule'
    nightly.producer_for_source(42, 'master', SOURCE)


def test_publish_verifies_all_assets_before_making_release_latest(tmp_path, monkeypatch):
    path = tmp_path / 'host.tar.gz'
    path.write_bytes(b'host archive')
    tag = f'host-{SOURCE}'
    asset = {'name': path.name, 'state': 'uploaded', 'size': path.stat().st_size,
             'digest': f'sha256:{nightly.sha256(path)}'}
    draft = {'isDraft': True, 'isPrerelease': False, 'targetCommitish': SOURCE,
             'body': nightly.release_notes(SOURCE, 42), 'assets': []}
    views = iter((None, draft, {**draft, 'assets': [asset]}))
    monkeypatch.setattr(nightly, 'release_view', lambda _: next(views))
    monkeypatch.setattr(nightly, 'newer_than_latest', lambda _: True)
    monkeypatch.setattr(nightly, 'latest', lambda: {'tag_name': tag, 'draft': False, 'prerelease': False,
                                                    'assets': [asset], 'html_url': 'https://example.test/release'})
    commands = []
    monkeypatch.setattr(nightly, 'command', lambda *args, **kwargs: commands.append(args))
    nightly.publish(tag, SOURCE, 42, {path.name: path})
    assert [args[1] for args in commands if args[0] == 'release'] == ['create', 'upload', 'edit']
    assert '--draft' in commands[0]
    assert '--latest' in commands[-1]
