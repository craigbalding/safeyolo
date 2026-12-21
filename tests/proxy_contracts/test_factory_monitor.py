"""Installed read-only monitor, retained CI joins and independent identities.

Public CI facts are historical. The frozen Work producer is synthetic. The
separate live fixture exercises actual room authority and native mutations.
None of these cases compiles Rust or dispatches CI.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import threading
from datetime import datetime
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

import pytest
import websockets

from tests.proxy_contracts import test_timeline_journey as journey
from tests.proxy_contracts.test_native_coord_operator import agent_send
from tests.proxy_contracts.test_work_timeline import (
    ALICE,
    BOB,
    OPERATOR,
    ROOM,
    api,
    cli,
    mutation,
    stored_counts,
)

frozen = journey.frozen
instance = journey.instance
REPO = Path(__file__).resolve().parents[2]
EVIDENCE = REPO / 'tests/fixtures/work-monitor-evidence.json'


def test_retained_attempts_and_audience_bytes(frozen, tmp_path):
    selected, _, _ = frozen
    result = selected.cli('factory', 'report', 'backlog', '--evidence', str(EVIDENCE))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert [c['steps'][0]['provider_wall_ms'] for c in report['ci']] == [332000, 1000]
    assert report['ci'][0]['phases'][1]['elapsed_ms'] == 60
    assert report['ci'][1]['phases'][0]['elapsed_ms'] is None
    assert report['ci'][0]['run_attempt'] == 1
    assert [h['elapsed_ms'] for h in report['timelines'][0]['historical_handoffs']] == [60100, 781700, 284700, 29200]
    assert all(h['started_at'] is None for h in report['timelines'][0]['historical_handoffs'])
    assert report['investigations'][0]['comparison'].startswith('matched workload')
    assert report['investigations'][0]['experiment_cost_ms'] == 0
    assert report['investigations'][0]['allowance']['kind'] == 'advisory'
    assert isinstance(report['exported_at'], int)
    assert report['oldest_wait']['work_ref'] == report['timelines'][0]['local_ref']

    audience = tmp_path / 'audience.json'
    audience.write_text(json.dumps({'schema_version': 1, 'work': [
        {'room_name': 'backlog', 'work_id': journey.ROOT}]}))
    arguments = ('factory', 'report', 'backlog', '--evidence', str(EVIDENCE), '--audience', str(audience))
    projected = selected.cli(*arguments)
    assert projected.returncode == 0, projected.stderr
    data = json.loads(projected.stdout)
    assert data['audience'] == 'selected_report'
    assert len(data['timelines']) == 1
    assert data['timelines'][0]['pending'][0]['cause'] == 'unknown'
    assert data['ci'] == [] and data['investigations'] == [] and data['next_investigation'] is None
    for result in (projected, journey.human(selected, *arguments),
                   journey.human(selected, *arguments, '--html')):
        assert result.returncode == 0, result.stderr
        for private in (journey.ROOT, journey.BLOCKER, journey.PRIVATE, str(selected.root), 'Optional share diagnostic'):
            assert private not in result.stdout
    empty = tmp_path / 'empty-audience.json'
    empty.write_text('{"schema_version":1,"work":[]}')
    result = selected.cli('factory', 'report', 'backlog', '--audience', str(empty))
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data['oldest_wait'] is None and data['largest_delay_ms'] is None
    assert data['timelines'] == []


def test_two_identities_report_effect_and_revocation(instance):
    # Alice can read the source and report elsewhere. Bob owns one scoped
    # experiment assignment. The recipient has only the disclosure room.
    destination = 'monitor-findings'
    cli(instance, 'room', 'create', destination)
    cli(instance, 'grant', destination, 'alice', 'receive', 'send')
    cli(instance, 'grant', destination, 'outsider', 'receive')
    source = cli(instance, 'work', 'create', ROOM, 'Source outcome', '--assignee', json.dumps(ALICE))['work']
    experiment = cli(instance, 'work', 'create', ROOM, 'Compare retained diagnostics attempts', '--assignee', json.dumps(BOB))['work']
    source = cli(instance, 'work', 'set-requirements', ROOM, source['work_id'],
                 '--expected-version', str(source['version']), '--expected-generation', '0',
                 '--expected-requirements-version', '0', '--authorities', json.dumps([OPERATOR]),
                 '--deciders', json.dumps([BOB]), '--independent', 'true',
                 '--reason', 'Keep source acceptance separate from the experiment')['work']
    cli(instance, 'grant', ROOM, 'alice', 'receive')
    before = stored_counts(instance)
    first = api(instance, 'alice', source['work_id'], timeline='true', limit=1)
    assert stored_counts(instance) == before
    assert first['pending'][0]['first_participant_access'] is None
    assert first['next_after']
    assert api(instance, 'alice', experiment['work_id'], timeline='true')['work_id'] == experiment['work_id']
    for agent, work in [('alice', source), ('bob', source)]:
        instance.agent_api(agent, f'/api/coord/rooms/{ROOM}/work', method='POST', status=403, body={
            'action': 'claim', 'work_id': work['work_id'], 'expected_version': work['version'],
            'expected_generation': work['claim_generation'], 'operation_id': f'forbidden-{agent}'})
    retained = json.loads(EVIDENCE.read_text())['ci']
    walls = []
    for attempt in retained:
        step = next(s for s in attempt['job']['steps'] if s['name'] == attempt['workload'])
        walls.append((datetime.fromisoformat(step['completed_at']) -
                      datetime.fromisoformat(step['started_at'])).total_seconds())
    assert walls == [332, 1]
    finding = json.dumps({'origin': 'historical', 'provider_step_wall_seconds': walls,
                          'attempts': [{k: attempt['job'][k] for k in ('run_id', 'run_attempt', 'id')}
                                       for attempt in retained], 'extra_ci_dispatches': 0,
                          'limit': 'Retained comparison. A current next-run comparison still requires its ordinary CI result.'})
    sent = agent_send(instance, finding, room=destination, sender='alice')
    assert sent['sequence'] > 0
    disclosed = instance.agent_api('outsider', f'/api/coord/rooms/{destination}/messages?since=0&limit=10')
    messages = [m for m in disclosed['messages'] if m['body'] == finding]
    assert len(messages) == 1 and messages[0]['sender_agent_id'] == ALICE['id']
    instance.agent_api('outsider', f'/api/coord/rooms/{ROOM}/work?' + urlencode({
        'work_id': source['work_id'], 'timeline': 'true'}), status=404)
    assert api(instance, 'bob', source['work_id'], timeline='true')['current']['version'] == source['version']
    assert api(instance, 'bob', source['work_id'], timeline='true')['pending'][0]['first_participant_access'] is None

    experiment = mutation(instance, 'bob', 'claim', experiment)
    experiment = mutation(instance, 'bob', 'publish_output', experiment,
                          expected_target_generation=0, target_ref=EVIDENCE.as_uri(),
                          execution_outcome='succeeded', summary=finding)
    experiment = mutation(instance, 'bob', 'complete', experiment)
    assert experiment['state'] == 'done'
    assert experiment['output']['producer'] == BOB
    assert api(instance, 'bob', experiment['work_id'])['acceptance_status']['state'] != 'accepted'

    # Revoke Alice independently. Both another page and a Work drill-down
    # recheck access. Bob's grant and the deliberately disclosed report remain.
    cli(instance, 'revoke', ROOM, 'alice')
    for query in ({'work_id': experiment['work_id'], 'timeline': 'true'},
                  {'work_id': source['work_id'], 'timeline': 'true', 'after': first['next_after'], 'limit': 1}):
        instance.agent_api('alice', f'/api/coord/rooms/{ROOM}/work?' + urlencode(query), status=404)
    assert api(instance, 'bob', experiment['work_id'], timeline='true')['current']['state'] == 'done'
    retained_report = instance.agent_api('outsider', f'/api/coord/rooms/{destination}/messages?since=0&limit=10')
    assert any(m['body'] == finding for m in retained_report['messages'])


def test_static_monitor_browser_navigation(frozen, tmp_path):
    selected, state, _ = frozen
    chromium = os.environ.get('SAFEYOLO_TEST_CHROMIUM') or shutil.which('chromium')
    if not chromium:
        pytest.skip('requires installed Chromium for the static browser journey')
    state['related_pending'] = [{'action': {'work_id': journey.NEW, 'kind': 'respond_challenge'},
                                 'open_age_ms': 999999999, 'ready_to_access_ms': 999999999}]
    audience = tmp_path / 'audience.json'
    attachments = json.loads(EVIDENCE.read_text())
    external = [c['job']['html_url'] for c in attachments['ci']]
    external += [i['reference'] for i in attachments['investigations']]
    external += [h['source'] for h in attachments['handoffs']]
    audience.write_text(json.dumps({'schema_version': 1, 'external_refs': external, 'work': [
        {'room_name': 'backlog', 'work_id': identifier} for identifier in (journey.ROOT, journey.BLOCKER)]}))
    generated = journey.human(selected, 'factory', 'report', 'backlog', '--evidence', str(EVIDENCE),
                              '--audience', str(audience), '--html')
    assert generated.returncode == 0, generated.stderr
    delivered = generated.stdout.encode()
    assert all(value.encode() not in delivered for value in (
        journey.PRIVATE, journey.ROOT, journey.BLOCKER, journey.NEW, 'respond_challenge', str(selected.root)))
    artifact = tmp_path / 'factory-report.html'
    artifact.write_bytes(delivered)
    handler = partial(SimpleHTTPRequestHandler, directory=str(tmp_path))
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    profile = tmp_path / 'browser-profile'
    profile.mkdir()
    with (tmp_path / 'browser.log').open('w') as log:
        process = subprocess.Popen([
            chromium, '--headless', '--disable-gpu', '--disable-background-networking',
            '--no-first-run', '--no-default-browser-check', '--remote-debugging-port=0',
            '--remote-debugging-address=127.0.0.1',
            *([f'--proxy-server={os.environ["HTTPS_PROXY"]}'] if os.environ.get('HTTPS_PROXY') else []),
            f'--user-data-dir={profile}', 'about:blank'], stdout=log, stderr=log, start_new_session=True)
        try:
            url = f'http://127.0.0.1:{server.server_port}/factory-report.html'
            with urlopen(url, timeout=5) as response:
                assert response.read() == delivered
            asyncio.run(inspect_monitor(process, profile, url))
        finally:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass  # The owned browser group already exited.
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


async def inspect_monitor(process, profile, url):
    """Use Chromium's existing DevTools interface; no browser framework needed."""
    port_file = profile / 'DevToolsActivePort'
    for _ in range(100):
        if port_file.exists():
            break
        assert process.poll() is None, (profile.parent / 'browser.log').read_text()[-2000:]
        await asyncio.sleep(.05)
    port = port_file.read_text().splitlines()[0]
    with urlopen(f'http://127.0.0.1:{port}/json', timeout=5) as response:
        page = next(p for p in json.load(response) if p['type'] == 'page')
    async with websockets.connect(page['webSocketDebuggerUrl'], max_size=8 * 1024 * 1024) as ws:
        sequence = 0

        async def command(method, **params):
            nonlocal sequence
            sequence += 1
            await ws.send(json.dumps({'id': sequence, 'method': method, 'params': params}))
            while True:
                message = json.loads(await asyncio.wait_for(ws.recv(), 10))
                if message.get('id') == sequence:
                    assert 'error' not in message, message
                    return message.get('result', {})

        async def evaluate(expression):
            result = await command('Runtime.evaluate', expression=expression, returnByValue=True)
            assert 'exceptionDetails' not in result, result
            return result['result'].get('value')

        async def visible(text, *, detail_only=False):
            for _ in range(100):
                expression = 'document.getElementById("detail").hidden ? "" : document.getElementById("detail").innerText' if detail_only else 'document.body ? document.body.innerText : ""'
                if text in await evaluate(expression):
                    return
                await asyncio.sleep(.03)
            raise AssertionError(f'Visible browser text missing: {text}')

        await command('Page.enable')
        await command('Emulation.setDeviceMetricsOverride', width=1280, height=900, deviceScaleFactor=1, mobile=False)
        await command('Page.navigate', url=url)
        await visible('Oldest actionable wait')
        await visible('answer_check')
        assert 'respond_challenge' not in await evaluate('document.body.innerText')
        assert await evaluate('document.documentElement.scrollWidth <= window.innerWidth')
        await command('Input.dispatchKeyEvent', type='keyDown', key='/', code='Slash', text='/')
        assert await evaluate('document.activeElement.id') == 'filter'
        await command('Input.insertText', text='Installed')
        await evaluate('document.querySelector("#list a").click()')
        await visible('Build and test evidence')
        stable = await evaluate('location.hash')
        await evaluate('Array.from(document.querySelectorAll("#detail a")).find(a => a.textContent === "Trace the blocker").click()')
        await visible('Optional share diagnostic', detail_only=True)
        await command('Input.dispatchKeyEvent', type='keyDown', key='Escape', code='Escape')
        await asyncio.sleep(.05)
        assert await evaluate('document.getElementById("filter").value') == 'Installed'
        await command('Page.navigate', url=url + stable)
        await visible('Build and test evidence')
        await evaluate('Array.from(document.querySelectorAll("#detail a")).find(a => a.textContent.includes("open build/test split")).click()')
        await visible('Provider steps')
        assert '332 s (332000 ms)' in await evaluate('document.getElementById("detail").innerText')
        assert '0.06 s (60 ms)' in await evaluate('document.getElementById("detail").innerText')
        assert journey.PRIVATE not in await evaluate('document.body.innerText')
        findings = {'browser': await command('Browser.getVersion'), 'stable_work_fragment': stable,
                    'checks': ['delivered bytes equal selected artifact', 'keyboard filter and Back',
                               'confirmed blocker navigation', 'stable detail URL', 'provider/runner split',
                               'unselected challenge wait absent from bytes and visible headlines']}
        (profile.parent / 'browser-result.json').write_text(json.dumps(findings, indent=2) + '\n')
