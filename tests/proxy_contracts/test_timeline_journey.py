"""Installed timeline navigation with frozen producer replies and real Work controls.

The frozen replies test rendering, not supervisor scheduling or live acceptance.
The real producer and private historical input remain in test_work_timeline.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import tomlkit

from tests.proxy_contracts import test_work_timeline
from tests.proxy_contracts.test_native_coord_operator import terminal
from tests.proxy_contracts.test_native_policy_cli import NativeInstance, native_inputs
from tests.proxy_contracts.test_work_timeline import ALICE, ROOM, api, create, mutation

instance = test_work_timeline.instance

REPO = Path(__file__).resolve().parents[2]
ROOT = 'work-00000000000000000000000000000127'
BLOCKER = 'work-00000000000000000000000000000128'
NEW = 'work-00000000000000000000000000000001'
CUTOFF = 1796124000000  # 2026-12-01 11:20 UTC
PRIVATE = 'PRIVATE-WORK-BODY-DO-NOT-EXPORT'


def frozen_timeline(identifier, snapshot):
    root = identifier == ROOT
    event = {'event_id': f'revision:{identifier}:00000000000000000001',
             'at': CUTOFF - 3600000, 'work_id': identifier, 'work_version': 1,
             'claim_generation': 1, 'target_generation': 0, 'source': 'revision',
             'operation': 'coord.work.create', 'actor': {'kind': 'operator', 'id': 'operator'},
             'boundaries': {'state': 'open'}, 'ended_handoff': {'ready_to_access_ms': 60000}}
    return {'schema_version': 1, 'room_id': 'rm-fixture', 'room_name': 'backlog',
            'origin_instance_id': 'sy-fixture', 'work_id': identifier, 'observed_at': CUTOFF,
            'source': {'recorder': 'frozen-synthetic-coord', 'clock': 'unix_ms', 'precision_ms': 1,
                       'freshness': 'current'},
            'current': {'title': 'Installed policy fixtures' if root else 'Optional share diagnostic',
                        'state': 'open' if root else 'done', 'version': 1, 'claim_generation': 1, 'target_generation': 0,
                        'factory': {'name': 'backlog', 'snapshot_id': snapshot}, 'read_at': CUTOFF,
                        'acceptance_status': {'state': 'pending', 'reason': 'no_output'}},
            'coverage': {'status': 'partial', 'observed_execution': 'unavailable',
                         'root_revisions': {'complete': True}},
            'pending': [{'action': {'key': 'action-fixture', 'work_id': identifier,
                                   'participant': {'kind': 'agent', 'id': 'lens'},
                                   'kind': 'answer_check', 'claim_generation': 1},
                         'ready_at': CUTOFF - 1380000, 'open_age_ms': 1380000,
                         'ready_to_access_ms': None, 'observed_execution': None,
                         'cause': {'status': 'observed', 'kind': 'supervisor_deferred',
                                   'source': 'frozen-synthetic-supervisor',
                                   'blocking_work': {'room_name': 'backlog', 'work_id': BLOCKER}}
                         if root else 'unknown'}],
            'events': [event], 'next_after': None, 'private_body': PRIVATE}


@pytest.fixture
def frozen(tmp_path):
    artifacts = native_inputs()[0]
    root = tmp_path / 'frozen-instance'
    environment = dict(os.environ, SAFEYOLO_NATIVE_CONFIG_DIR=str(root))
    initialized = subprocess.run([str(artifacts / 'safeyolo'), '--instance-dir', str(root),
                                  '--json', 'init'], capture_output=True, text=True,
                                 env=environment, timeout=15)
    assert initialized.returncode == 0, initialized.stderr
    (root / 'bin').mkdir()
    (root / 'bin/safeyolo').symlink_to(artifacts / 'safeyolo')
    # NativeInstance's command helper reads a marker. This fixture has a
    # frozen HTTP producer, not a running product or a readiness witness.
    (root / 'data/ready.json').write_text(json.dumps({'admin_port': 9090}))
    selected = NativeInstance(root, None, {}, environment)
    approved = selected.cli('factory', 'approve', str(REPO / 'docs/factories/backlog-native/backlog.toml'), '--yes')
    assert approved.returncode == 0, approved.stderr
    snapshot = json.loads(approved.stdout)['snapshot_id']
    state = {'arrivals': False, 'status': 200, 'requests': [], 'empty': False, 'extra_rows': 0, 'labels': True, 'broken_work': None, 'access_delay': None, 'new_attempt': False}

    class Reply(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # The fixture has no request log; assertions use selected paths.

        def do_GET(self):
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query)
            state['requests'].append(self.path)
            failed_status = state['status'] if state['status'] != 200 else (503 if query.get('work_id') == [state['broken_work']] else 200)
            if failed_status != 200:
                self.send_response(failed_status)
                self.end_headers()
                self.wfile.write(b'{"error":"fixture source unavailable"}')
                return
            def selected_timeline(identifier):
                reply = frozen_timeline(identifier, snapshot)
                if not state['labels']:
                    reply['current'].pop('title')
                reply['current']['private_body'] = PRIVATE
                reply['events'][0]['private_body'] = PRIVATE
                if identifier != ROOT:
                    reply['pending'] = []
                elif state['new_attempt']:
                    reply['current']['claim_generation'] = 2
                    reply['pending'][0]['action']['claim_generation'] = 2
                    reply['events'].append(dict(reply['events'][0], claim_generation=2,
                                                event_id=f'revision:{ROOT}:00000000000000000002'))
                if reply['pending'] and state['access_delay'] is not None:
                    reply['pending'][0]['ready_to_access_ms'] = state['access_delay']
                    reply['pending'][0]['first_participant_access'] = {'at': CUTOFF - 1380000 + state['access_delay'],
                                                                     'source': 'frozen-synthetic-coord', 'operation': 'read_work'}
                if reply['pending'] and isinstance(reply['pending'][0]['cause'], dict):
                    reply['pending'][0]['cause']['private_body'] = PRIVATE
                if identifier == ROOT:
                    reply['pending'].extend(state.get('related_pending', []))
                return reply

            if 'timeline_ids' in query:
                ids = json.loads(query['timeline_ids'][0])
                reply = {'items': [{'work_id': wid, 'status': 403, 'error': 'restricted'}
                                   if wid == state.get('restricted_work') else
                                   {'work_id': wid, 'timeline': selected_timeline(wid)} for wid in ids]}
            elif query.get('timeline') == ['true']:
                reply = selected_timeline(query['work_id'][0])
            else:
                rows = [{'work_id': ROOT, 'title': 'Installed policy fixtures', 'state': 'open',
                         'version': 1, 'claim_generation': 1, 'target_generation': 0,
                         'factory': {'reference': {'name': 'backlog', 'snapshot_id': snapshot}},
                         'output': {'summary': PRIVATE}},
                        {'work_id': BLOCKER, 'title': 'Optional share diagnostic', 'state': 'done',
                         'factory': {'reference': {'name': 'other', 'snapshot_id': snapshot}}}]
                if state['extra_rows']:
                    rows.extend(dict(rows[0], work_id=f'work-{0x129 + i:032x}',
                                     title=f'Installed policy fixture {i}') for i in range(state['extra_rows']))
                if state['arrivals']:
                    rows.insert(0, dict(rows[0], work_id=NEW, title='New arrival'))
                after = query.get('after', [''])[0]
                rows = [row for row in rows if row['work_id'] > after]
                limit = int(query.get('limit', ['10'])[0])
                next_after = rows[limit - 1]['work_id'] if len(rows) > limit else None
                reply = {'items': [] if state['empty'] else rows[:limit], 'next_after': next_after, 'observed_at': CUTOFF,
                         'source': {'recorder': 'frozen-synthetic-coord'}}
                if state.get('serve_batch') and query.get('factory_report') == ['true']:
                    reply['supports_timeline_batch'] = True
                if state.get('serve_summaries') and query.get('timeline_summaries') == ['true']:
                    for work in reply['items']:
                        detail = frozen_timeline(work['work_id'], snapshot)
                        work['timeline_summary'] = {field: detail[field] for field in ('current', 'pending', 'observed_at', 'source')}
                        work['timeline_summary']['status'] = 'partial'
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(('127.0.0.1', int(os.environ.get('SAFEYOLO_TEST_ADMIN_PORT', '0'))), Reply)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    document = tomlkit.parse((root / 'config.toml').read_text())
    document['admin_port'] = server.server_port
    (root / 'config.toml').write_text(tomlkit.dumps(document))
    try:
        yield selected, state, snapshot
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def human(selected, *args, stdin=None):
    return subprocess.run([str(native_inputs()[0] / 'safeyolo'), '--instance-dir', str(selected.root), *args],
                          env=selected.environment, capture_output=True, text=True,
                          input=stdin, timeout=15)


def test_ten_timeline_rows_use_one_admin_request(frozen):
    selected, state, _ = frozen
    state.update(serve_summaries=True, extra_rows=10)
    read = selected.cli('coord', 'work', 'timeline', 'backlog')
    assert read.returncode == 0, read.stderr
    page = json.loads(read.stdout)
    assert len(page['items']) == 10
    assert len(state['requests']) == 1
    assert parse_qs(urlsplit(state['requests'][0]).query)['timeline_summaries'] == ['true']
    assert all(row['status'] == 'partial' for row in page['items'])


def test_factory_batches_selected_work_and_follows_only_observed_blocker(frozen):
    selected, state, _ = frozen
    state.update(serve_batch=True, extra_rows=10)
    read = selected.cli('factory', 'report', 'backlog')
    assert read.returncode == 0, read.stderr
    report = json.loads(read.stdout)
    ids = [row['work_id'] for row in report['timelines']]
    assert len(ids) == 10 and ROOT in ids and ids[-1] == BLOCKER
    queries = [parse_qs(urlsplit(path).query) for path in state['requests']]
    assert len(queries) == 3
    assert json.loads(queries[1]['timeline_ids'][0]) == ids[:-1]
    assert queries[2]['work_id'] == [BLOCKER]

    state.update(serve_batch=False, requests=[])
    legacy = selected.cli('factory', 'report', 'backlog')
    assert legacy.returncode == 0, legacy.stderr
    previous = json.loads(legacy.stdout)
    assert report['timelines'] == previous['timelines']
    assert len(state['requests']) == 11

    state.update(serve_batch=True, requests=[], restricted_work=ids[1])
    restricted = selected.cli('factory', 'report', 'backlog')
    assert restricted.returncode == 0, restricted.stderr
    private = next(row for row in json.loads(restricted.stdout)['timelines'] if row['work_id'] == ids[1])
    assert private['status'] == 'restricted' and not private.get('pending') and not private.get('events')
    assert len(state['requests']) == 3


def test_admin_signal_batch_returns_exact_revisions_after_a_signal_changes(instance):
    route = f'/api/coord/rooms/{ROOM}/signals'
    for i in range(3):
        instance.agent_api('alice', route, method='POST', body={
            'action': 'create', 'kind': 'blocker', 'basis': 'observed',
            'summary': f'Pending {i}', 'operation_id': f'pending-{i}'})
    page = instance.admin('GET', '/admin/coord/signals?limit=2')
    assert page['supports_revision_batch'] and page['total'] == 3
    after = instance.admin('GET', '/admin/coord/signals?limit=2&after=' + page['next_after'])
    assert len(after['items']) == 1 and after['total'] == 3
    keys = [{k: row[k] for k in ('room_id', 'signal_id', 'revision')} for row in page['items']]
    test_work_timeline.cli(instance, 'signal', 'resolve', ROOM, keys[0]['signal_id'],
                           '--expected-revision', '1', '--operation-id', 'resolve-during-attach')
    exact = instance.admin('POST', '/admin/coord/signals/revisions', list(reversed(keys)))
    assert [row['signal']['signal_id'] for row in exact] == [key['signal_id'] for key in reversed(keys)]
    assert [row['content_hash'] for row in exact] == [row['content_hash'] for row in reversed(page['items'])]
    assert all(row['signal']['state'] == 'current' for row in exact)
    assert instance.admin('GET', '/admin/coord/signals?limit=2')['total'] == 2
    keys[0]['room_id'] = 'another-room'
    instance.admin('POST', '/admin/coord/signals/revisions', keys, expected_status=404)


def test_native_list_waits_match_the_same_current_work(instance):
    work = create(instance)
    route = f'/admin/coord/rooms/{ROOM}/work'
    page = instance.admin('GET', route + '?timeline_summaries=true')
    row = next(item for item in page['items'] if item['work_id'] == work['work_id'])
    summary = row['timeline_summary']
    detail = instance.admin('GET', route + '?timeline=true&limit=1&work_id=' + work['work_id'])
    assert summary['current'] == {key: detail['current'][key] for key in summary['current']}
    assert summary['source'] == detail['source']
    assert summary['status'] == detail['coverage']['status']
    # Ages advance between reads. The action, its authorization and timing basis must agree.
    for waits in (summary['pending'], detail['pending']):
        for wait in waits:
            wait.pop('open_age_ms')
            wait.pop('age_cutoff')
    assert summary['pending'] == detail['pending']


def test_frozen_explicit_and_redirected_reads_never_prompt(frozen):
    selected, state, _ = frozen
    for stdin in (None, '', 'not a selection\n'):
        result = human(selected, 'coord', 'work', 'timeline', 'backlog', stdin=stdin)
        assert result.returncode == 0, result.stderr
        assert 'Select a row' not in result.stdout
        assert 'Installed policy fixtures' in result.stdout
    result = human(selected, 'coord', 'work', 'timeline', 'backlog', ROOT)
    assert result.returncode == 0, result.stderr
    assert 'supervisor_deferred' in result.stdout and BLOCKER in result.stdout
    assert 'Cause: unknown;' not in result.stdout
    machine = selected.cli('coord', 'work', 'timeline', 'backlog', ROOT)
    value = json.loads(machine.stdout)
    assert value['schema_version'] == 1 and value['status'] == 'partial'
    assert value['pending'][0]['ready_to_access_ms'] is None
    assert value['events'][0]['event_id'] in result.stdout
    state['empty'] = True
    empty = json.loads(selected.cli('coord', 'work', 'timeline', 'backlog').stdout)
    assert empty['status'] == 'empty' and empty['items'] == []


def test_frozen_terminal_selection_blocker_and_refresh_continuity(frozen):
    selected, state, _ = frozen
    with terminal(selected, arguments=['coord', 'work', 'timeline', 'backlog']) as (process, master, until):
        initial = until(b'Select a row,')
        assert b'1  Installed policy fixtures' in initial
        os.write(master, b'/policy\n')
        until(b'Select a row,')
        state['arrivals'] = True
        os.write(master, b'r\n')
        refreshed = until(b'Select a row,')
        assert b'1  Installed policy fixtures' in refreshed
        os.write(master, b'1\n')
        until(b'a GENERATION attempt')
        os.write(master, b'a 1\n')
        assert b'Selected attempt: claim generation 1' in until(b'a GENERATION attempt')
        os.write(master, b'b\n')
        assert b'Optional share diagnostic' in until(b'a GENERATION attempt')
        os.write(master, b'back\n')
        assert b'Selected attempt: claim generation 1' in until(b'a GENERATION attempt')
        state['status'] = 503
        os.write(master, b'r\n')
        retained = until(b'a GENERATION attempt')
        assert b'Refresh failed' in retained and b'2026-12-01T11:20:00Z' in retained
        os.write(master, b'back\n')
        restored = until(b'Select a row,')
        assert b'Filter: policy' in restored and b'position 1' in restored
        os.write(master, b'q\n')
        assert process.wait(timeout=5) == 0
    assert any(parse_qs(urlsplit(path).query).get('work_id') == [ROOT] for path in state['requests'])
    assert any(parse_qs(urlsplit(path).query).get('work_id') == [BLOCKER] for path in state['requests'])


def test_frozen_report_projection_formats_and_generated_reference(frozen, tmp_path):
    selected, _, snapshot = frozen
    machine = selected.cli('factory', 'report', 'backlog')
    assert machine.returncode == 0, machine.stderr
    report = json.loads(machine.stdout)
    assert report['audience'] == 'operator_only' and report['factory']['snapshot_id'] == snapshot
    assert [page['work_id'] for page in report['timelines']] == [ROOT, BLOCKER]
    assert report['largest_delay_ms'] == 60000
    assert PRIVATE not in machine.stdout
    artifact = human(selected, 'factory', 'report', 'backlog', '--html')
    assert artifact.returncode == 0 and artifact.stderr == ''
    assert artifact.stdout.startswith('<!doctype html>')
    assert PRIVATE not in artifact.stdout and 'operator only' in artifact.stdout
    assert f'revision:{ROOT}:00000000000000000001' in artifact.stdout
    assert f'href="#{report["timelines"][0]["local_ref"]}"' in artifact.stdout
    assert 'Optional share diagnostic' in artifact.stdout
    refused = selected.cli('factory', 'report', 'backlog', '--html')
    assert refused.returncode == 2 and refused.stdout == ''
    assert 'Choose one of --html, --json.' in refused.stderr
    missing = human(selected, 'factory', 'report', 'missing', '--html')
    assert missing.returncode == 1 and missing.stdout == ''
    reference = human(selected, 'cli', 'reference')
    assert reference.returncode == 0
    assert 'timeline-fixed-clock' in reference.stdout
    assert 'id="factory-report"' in reference.stdout
    assert 'ROOM [WORK_ID]' in reference.stdout
    (tmp_path / 'factory-report.html').write_text(artifact.stdout)
    (tmp_path / 'cli-reference.html').write_text(reference.stdout)


def test_live_journey_reuses_historical_show_and_freezes_stale_ages(instance):
    work = mutation(instance, 'alice', 'claim', create(instance))
    identifier = work['work_id']
    for args in (('work', 'timeline', ROOM), ('work', 'timeline', ROOM, identifier),
                 ('work', 'show', ROOM, identifier, '--version', '1')):
        result = instance.cli('coord', *args)
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)
    before = json.loads(instance.cli('coord', 'work', 'timeline', ROOM, identifier).stdout)
    with terminal(instance, arguments=['coord', 'work', 'timeline', ROOM]) as (process, master, until):
        until(b'Select a row,')
        os.write(master, b'1\n')
        until(b'a GENERATION attempt')
        os.write(master, b'back\n')
        until(b'Select a row,')
        os.write(master, b'q\n')
        assert process.wait(timeout=5) == 0
    instance.process.terminate()
    assert instance.process.wait(timeout=15) == 0
    stale = json.loads(instance.cli('coord', 'work', 'timeline', ROOM, identifier).stdout)
    assert stale['status'] == 'stale'
    again = json.loads(instance.cli('coord', 'work', 'timeline', ROOM, identifier).stdout)
    assert stale['observed_at'] == again['observed_at'] <= before['observed_at']
    assert stale['pending'] == again['pending']


@pytest.mark.parametrize(('status', 'expected'), [(403, 'restricted'), (404, 'unavailable'), (503, 'failed')])
def test_frozen_machine_failure_preserves_selected_target(frozen, status, expected):
    selected, state, _ = frozen
    state['status'] = status
    result = selected.cli('coord', 'work', 'timeline', 'backlog', ROOT)
    assert result.returncode == 1
    value = json.loads(result.stdout)
    assert value['schema_version'] == 1 and value['ok'] is False
    assert value['status'] == expected
    assert value['room_name'] == 'backlog' and value['work_id'] == ROOT
    assert value['instance_dir'] == str(selected.root)
    assert value['error']['retry'] and result.stderr


def test_fixed_clock_transcript_comes_from_spec(frozen):
    selected, _, _ = frozen
    spec = json.loads((REPO / 'proxy/operator-cli.json').read_text())
    expected = next(e['transcript'] for e in spec['examples'] if e['id'] == 'timeline-fixed-clock')
    expected = expected.split('\n', 1)[1]
    with terminal(selected, arguments=['coord', 'work', 'timeline', 'backlog']) as (process, master, until):
        output = until(b'or q to leave: ')
        os.write(master, b'q\n')
        output += until(b'q\r\n')
        assert process.wait(timeout=5) == 0
    assert output.decode().replace('\r\n', '\n') == expected


def test_terminal_returns_to_filtered_source_page_and_position(frozen):
    selected, state, _ = frozen
    state['extra_rows'] = 18
    with terminal(selected, arguments=['coord', 'work', 'timeline', 'backlog']) as (process, master, until):
        until(b'Select a row,')
        os.write(master, b'/policy\n')
        until(b'Select a row,')
        os.write(master, b'n\n')
        page = until(b'Select a row,')
        assert b'position 11' in page
        os.write(master, b'11\n')
        selected_work = until(b'a GENERATION attempt')
        assert f'work-{0x131:032x}'.encode() in selected_work
        os.write(master, b'back\n')
        back = until(b'Select a row,')
        assert b'Filter: policy' in back and b'position 11' in back
        os.write(master, b'r\n')
        assert b'position 11' in until(b'Select a row,')
        os.write(master, b'q\n')
        assert process.wait(timeout=5) == 0


def test_terminal_keeps_rows_after_200_selectable_and_stable(frozen):
    selected, state, _ = frozen
    state['extra_rows'] = 200
    with terminal(selected, arguments=['coord', 'work', 'timeline', 'backlog', '--limit', '50']) as (process, master, until):
        until(b'Select a row,')
        os.write(master, b'/policy\n')
        until(b'Select a row,')
        for _ in range(19):
            os.write(master, b'n\n')
            page = until(b'Select a row,')
        assert b'position 191' in page
        assert b'200  Installed policy fixture 197' in page
        os.write(master, b'200\n')
        assert f'work-{0x127 + 199:032x}'.encode() in until(b'a GENERATION attempt')
        os.write(master, b'back\n')
        assert b'position 191' in until(b'Select a row,')
        os.write(master, b'n\n')
        later = until(b'Select a row,')
        assert b'position 201' in later and b'201  Installed policy fixture 198' in later
        os.write(master, b'201\n')
        identifier = f'work-{0x127 + 200:032x}'.encode()
        assert identifier in until(b'a GENERATION attempt')
        os.write(master, b'back\n')
        back = until(b'Select a row,')
        assert b'Filter: policy' in back and b'position 201' in back
        os.write(master, b'r\n')
        assert b'position 201' in until(b'Select a row,')
        os.write(master, b'p\n')
        assert b'position 191' in until(b'Select a row,')
        os.write(master, b'201\n')
        assert identifier in until(b'a GENERATION attempt')
        os.write(master, b'back\n')
        assert b'position 191' in until(b'Select a row,')
        os.write(master, b'q\n')
        assert process.wait(timeout=5) == 0
    source_reads = [parse_qs(urlsplit(path).query) for path in state['requests']
                    if parse_qs(urlsplit(path).query).get('timeline') != ['true']]
    assert len(source_reads) == 6
    assert all(query['limit'] == ['50'] for query in source_reads)


def test_missing_operator_labels_preserves_timeline_evidence(frozen):
    selected, state, _ = frozen
    state['labels'] = False
    result = selected.cli('coord', 'work', 'timeline', 'backlog', ROOT)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert value['work_id'] == ROOT and value['events']
    assert value['current']['title'] is None
    assert value['metadata']['status'] == 'unavailable'
    assert value['status'] == 'partial'


def test_live_factory_report_from_retained_selection_has_no_pickup(instance, tmp_path):
    contract = tmp_path / 'factory.toml'
    (tmp_path / 'role.md').write_text('Read canonical Work and retain independent review.\n')
    contract.write_text(f"""schema = 'safeyolo.factory/v1'
name = 'journey'
room = '{ROOM}'
[operator_input]
to = 'owner'
types = ['DIRECTION']
[roles.owner]
agent = 'alice'
contract = 'role.md'
[roles.reviewer]
agent = 'bob'
contract = 'role.md'
[work]
creators = ['owner']
authorities = ['owner']
deciders = ['reviewer']
independent = true
[[work.checks]]
reviewer = 'reviewer'
criterion = 'Independently inspect the exact output.'
independent = true
""")
    approved = instance.cli('factory', 'approve', str(contract), '--yes')
    assert approved.returncode == 0, approved.stderr
    snapshot = json.loads(approved.stdout)['snapshot_id']
    work = test_work_timeline.cli(instance, 'work', 'create', ROOM, 'Live factory report fixture',
                                  '--assignee', json.dumps(ALICE),
                                  '--factory', json.dumps({'name': 'journey', 'snapshot_id': snapshot}))['work']
    identifier = work['work_id']
    before = api(instance, 'alice', identifier, timeline='true')
    assert 'title' not in before['current']
    machine = instance.cli('factory', 'report', 'journey')
    assert machine.returncode == 0, machine.stderr
    report = json.loads(machine.stdout)
    assert report['factory'] == {'name': 'journey', 'snapshot_id': snapshot}
    assert report['page']['source']['freshness'] == 'current'
    assert [page['work_id'] for page in report['timelines']] == [identifier]
    assert report['timelines'][0]['current']['title'] == 'Live factory report fixture'
    assert report['timelines'][0]['source']['freshness'] == 'current'
    assert report['timelines'][0]['pending'][0]['action']['kind'] == 'execute_work'
    human_report = human(instance, 'factory', 'report', 'journey')
    assert human_report.returncode == 0 and ALICE['id'] in human_report.stdout
    artifact = human(instance, 'factory', 'report', 'journey', '--html')
    assert artifact.returncode == 0 and artifact.stderr == ''
    assert identifier in artifact.stdout and 'operator only' in artifact.stdout
    after = api(instance, 'alice', identifier, timeline='true')
    assert after['pending'][0]['first_participant_access'] is None
    assert after['current']['version'] == before['current']['version']
    (tmp_path / 'live-factory-report.html').write_text(artifact.stdout)
    reference = human(instance, 'cli', 'reference')
    assert reference.returncode == 0
    (tmp_path / 'cli-reference.html').write_text(reference.stdout)

    # A canonical Factory publication adds the independent check to the root's
    # timeline. Selecting the root does not disclose that check's pending facts.
    work = test_work_timeline.mutation(instance, 'alice', 'claim', work)
    work = test_work_timeline.mutation(
        instance, 'alice', 'publish_output', work, expected_target_generation=0,
        target_ref='opaque:monitor-audience-fixture', execution_outcome='succeeded',
        summary='Controlled audience projection regression')
    check_id = work['factory']['current_checks'][0]
    canonical = api(instance, 'alice', identifier, timeline='true')
    assert {row['action']['work_id'] for row in canonical['pending']} == {identifier, check_id}
    audience = tmp_path / 'audience.json'
    audience.write_text(json.dumps({'schema_version': 1, 'work': [
        {'room_name': ROOM, 'work_id': identifier}]}))
    arguments = ('factory', 'report', 'journey', '--audience', str(audience))
    selected = instance.cli(*arguments)
    assert selected.returncode == 0, selected.stderr
    root_only = json.loads(selected.stdout)
    pending = root_only['timelines'][0]['pending']
    assert len(pending) == 1 and pending[0]['action']['kind'] == 'execute_work'
    assert root_only['oldest_wait']['kind'] == 'execute_work'

    work = test_work_timeline.mutation(instance, 'alice', 'complete', work)
    canonical = api(instance, 'alice', identifier, timeline='true')
    assert len(canonical['pending']) == 1
    assert canonical['pending'][0]['action']['kind'] == 'answer_check'
    owner = instance.cli('factory', 'report', 'journey')
    assert owner.returncode == 0, owner.stderr
    assert json.loads(owner.stdout)['oldest_wait']['kind'] == 'answer_check'
    selected = instance.cli(*arguments)
    assert selected.returncode == 0, selected.stderr
    root_only = json.loads(selected.stdout)
    assert root_only['timelines'][0]['pending'] == []
    assert root_only['oldest_wait'] is None
    for rendered in (selected, human(instance, *arguments), human(instance, *arguments, '--html')):
        assert rendered.returncode == 0, rendered.stderr
        assert check_id not in rendered.stdout and 'answer_check' not in rendered.stdout
    (tmp_path / 'root-only-factory-report.html').write_text(human(instance, *arguments, '--html').stdout)

    audience.write_text(json.dumps({'schema_version': 1, 'work': [
        {'room_name': ROOM, 'work_id': selected_id} for selected_id in (identifier, check_id)]}))
    selected = instance.cli(*arguments)
    assert selected.returncode == 0, selected.stderr
    disclosed = json.loads(selected.stdout)
    assert len(disclosed['timelines'][0]['pending']) == 1
    action = disclosed['timelines'][0]['pending'][0]['action']
    assert action['kind'] == 'answer_check'
    assert action['work_id'] != disclosed['timelines'][0]['work_id']
    assert check_id not in selected.stdout
    assert disclosed['oldest_wait']['kind'] == 'answer_check'


def test_report_includes_observed_access_for_still_pending_action(frozen):
    selected, state, _ = frozen
    state['access_delay'] = 90000
    result = selected.cli('factory', 'report', 'backlog')
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report['timelines'][0]['events'][0]['ended_handoff']['ready_to_access_ms'] == 60000
    assert report['largest_delay_ms'] == 90000


def test_partial_row_refresh_keeps_the_last_successful_wait(frozen):
    selected, state, _ = frozen
    with terminal(selected, arguments=['coord', 'work', 'timeline', 'backlog']) as (process, master, until):
        until(b'Select a row,')
        state['broken_work'] = ROOT
        os.write(master, b'r\n')
        retained = until(b'Select a row,')
        assert b'Work timeline' in retained and b'partial' in retained
        assert b'1380000 ms' in retained and b'retained; refresh' in retained
        os.write(master, b'q\n')
        assert process.wait(timeout=5) == 0
    failure = selected.cli('coord', 'work', 'timeline', 'backlog')
    assert failure.returncode == 0
    value = json.loads(failure.stdout)
    assert value['status'] == 'partial'
    row = next(item for item in value['items'] if item['work_id'] == ROOT)
    assert row['status'] == 'failed' and row['error']['retry']


def test_blocker_navigation_stays_with_the_selected_attempt(frozen):
    selected, state, _ = frozen
    state['new_attempt'] = True
    with terminal(selected, arguments=['coord', 'work', 'timeline', 'backlog']) as (process, master, until):
        until(b'Select a row,')
        os.write(master, b'1\n')
        until(b'a GENERATION attempt')
        os.write(master, b'a 1\n')
        until(b'a GENERATION attempt')
        os.write(master, b'b\n')
        older = until(b'a GENERATION attempt')
        assert b'no permitted observed blocker' in older
        assert b'Optional share diagnostic' not in older
        os.write(master, b'a 2\n')
        until(b'a GENERATION attempt')
        os.write(master, b'b\n')
        assert b'Optional share diagnostic' in until(b'a GENERATION attempt')
        os.write(master, b'q\n')
        assert process.wait(timeout=5) == 0
