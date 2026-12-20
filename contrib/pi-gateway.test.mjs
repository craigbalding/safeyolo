import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, mkdirSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { configure, services, select, bindingFor, request } from './pi-gateway.mjs';

const catalogue = token => ({ authorized: { local: { host: 'fixture.test:8001', token,
    capability: 'inference', endpoints: { api: { origin: 'http://fixture.test:8001', credential: 'inject' } } } }, available: [] });
const models = { status: 200, value: { data: [{ id: 'exact/a', reasoning: true, contextWindow: 8192, maxTokens: 512 }, { id: 'other' }] } };

function fixture(t) {
    const root = mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'pi-gateway-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    return root;
}

test('discovery exposes offered inference services without tokens', () => {
    const value = catalogue('sgw_fixture');
    value.available.push({ name: 'next', capabilities: [{ name: 'inference' }] },
        { name: 'mail', capabilities: [{ name: 'reader' }] });
    assert.deepEqual(services(value), [{ name: 'local', authorized: true },
        { name: 'next', authorized: false, description: undefined }]);
    assert.throws(() => services({}), /catalogue unavailable/);
});

test('exact selection preserves native settings, other models and configured limits', async t => {
    const directory = fixture(t);
    writeFileSync(join(directory, 'settings.json'), JSON.stringify({ theme: 'dark', retry: { enabled: false } }));
    writeFileSync(join(directory, 'models.json'), JSON.stringify({ providers: {
        retained: { models: [{ id: 'keep' }] }, 'safeyolo-local': { models: [{ id: 'exact/a', maxTokens: 100, contextWindow: 4096 }] },
    } }));
    const messages = [];
    const result = await select({ service: 'local', model: 'exact/a' }, {
        callApi: () => catalogue('sgw_private'), callProvider: () => models, directory, output: text => messages.push(text),
    });
    assert.equal(result.model, 'exact/a');
    const saved = JSON.parse(readFileSync(join(directory, 'models.json')));
    assert.deepEqual(saved.providers.retained, { models: [{ id: 'keep' }] });
    const selected = saved.providers['safeyolo-local'];
    assert.equal(selected.api, 'openai-responses');
    assert.equal(selected.models[0].contextWindow, 4096);
    assert.equal(selected.models[0].maxTokens, 100);
    assert.equal(selected.models[0].reasoning, true);
    assert.ok(selected.apiKey.startsWith('!'));
    assert.ok(!readFileSync(join(directory, 'models.json'), 'utf8').includes('sgw_private'));
    assert.deepEqual(JSON.parse(readFileSync(join(directory, 'settings.json'))), {
        theme: 'dark', retry: { enabled: false }, defaultProvider: 'safeyolo-local', defaultModel: 'exact/a',
    });
    assert.ok(!messages.join().includes('sgw_private'));
});

test('no first-model selection, unavailable model and provider errors leave settings intact', async t => {
    const directory = fixture(t);
    const run = (options, response = models) => select({ service: 'local', ...options }, {
        callApi: () => catalogue('sgw_private'), callProvider: () => response, directory, output: () => {},
    });
    await assert.rejects(run({}), /exact model/);
    await assert.rejects(run({ model: 'not-offered' }), /Model unavailable/);
    await assert.rejects(run({ model: 'exact/a' }, { status: 500 }), /Provider catalogue failed/);
    await assert.rejects(run({ model: 'exact/a' }, { status: 403 }), /authorization refused/);
    assert.throws(() => readFileSync(join(directory, 'settings.json')), /ENOENT/);
    await run({ model: 'manual' }, { status: 404 });
    assert.equal(JSON.parse(readFileSync(join(directory, 'settings.json'))).defaultModel, 'manual');
});

test('request access uses existing approval and stops without inference or saved defaults', async t => {
    const directory = fixture(t);
    const offered = { authorized: {}, available: [{ name: 'local', capabilities: [{ name: 'inference' }] }] };
    const calls = [];
    const callApi = (path, body) => {
        calls.push({ path, body });
        return path === '/gateway/services' ? offered : { status: 'pending', approval_id: 'approval-fixture' };
    };
    const result = await select({ service: 'local', requestAccess: true }, {
        callApi, callProvider: () => assert.fail('No inference before authorization'), directory, output: () => {},
    });
    assert.equal(result, null);
    assert.equal(calls[1].path, '/gateway/request-access');
    assert.equal(calls[1].body.capability, 'inference');
    assert.throws(() => readFileSync(join(directory, 'settings.json')), /ENOENT/);
});

test('interactive choices bind exact rows, cancel cleanly and never select the first model', async t => {
    const directory = fixture(t);
    const answers = ['1', '2'];
    const result = await select({}, { callApi: () => catalogue('sgw_fixture'), callProvider: () => models,
        directory, ask: async () => answers.shift(), output: () => {} });
    assert.equal(result.model, 'other');
    const before = readFileSync(join(directory, 'settings.json'), 'utf8');
    assert.equal(await select({}, { callApi: () => catalogue('sgw_fixture'), directory,
        ask: async () => 'q', output: () => {} }), null);
    assert.equal(readFileSync(join(directory, 'settings.json'), 'utf8'), before);
});

test('fresh bindings renew credentials, revocation fails closed and unrelated origins get no credential', () => {
    assert.equal(bindingFor(catalogue('sgw_first'), 'local', 'http://fixture.test:8001/v1').token, 'sgw_first');
    assert.equal(bindingFor(catalogue('sgw_second'), 'local', 'http://fixture.test:8001/v1').token, 'sgw_second');
    const defaultHost = { authorized: { local: { host: 'FIXTURE.TEST', capability: 'inference', token: 'sgw_host' } } };
    assert.equal(bindingFor(defaultHost, 'local', 'http://fixture.test:8001/v1').token, 'sgw_host');
    assert.throws(() => bindingFor({ authorized: {} }, 'local', 'http://fixture.test:8001/v1'), /Missing authorization/);
    assert.throws(() => bindingFor(catalogue('sgw_secret'), 'local', 'http://other.test/v1'), /does not match/);
    assert.throws(() => bindingFor(catalogue('sgw_secret'), 'local', 'http://user:password@fixture.test:8001/v1'), /without credentials/);
});

test('invalid saved auth and conflicting native auth cannot leak or shadow scoped credentials', t => {
    const directory = fixture(t);
    writeFileSync(join(directory, 'auth.json'), '{"secret":"never-print-this"');
    assert.throws(() => configure(directory, 'local', 'http://fixture.test:8001/v1', { id: 'one' }), error =>
        /Invalid JSON/.test(error.message) && !error.message.includes('never-print-this'));
    writeFileSync(join(directory, 'auth.json'), '{"safeyolo-local":{"type":"api_key","key":"private"}}');
    assert.throws(() => configure(directory, 'local', 'http://fixture.test:8001/v1', { id: 'one' }), /Pi \/logout/);
});

test('curl transport keeps credentials off argv and never follows provider redirects', t => {
    const root = fixture(t);
    const bin = join(root, 'curl');
    writeFileSync(bin, '#!/usr/bin/env node\nlet body="";for await(const chunk of process.stdin)body+=chunk;\n' +
        'if(process.argv.join(" ").includes("sgw_private"))process.exit(4);\n' +
        'if(!body.includes("Authorization: Bearer sgw_private"))process.exit(5);\n' +
        'process.stdout.write(\'{"data":[]}\\n302\');\n');
    chmodSync(bin, 0o700);
    const previous = process.env.PATH;
    process.env.PATH = root + ':' + previous;
    try { assert.deepEqual(request('http://fixture.test/v1/models', 'sgw_private'), { status: 302, value: { data: [] } }); }
    finally { process.env.PATH = previous; }
});

// Test-only loader: the production helper still reads its fixed Agent API/token.
// Native Pi inherits this loader and a synthetic curl. No live grant is used.
function nativeAuthFixture(root) {
    const loader = join(root, 'loader.mjs');
    writeFileSync(loader, `import fs from 'node:fs';import{syncBuiltinESMExports}from'node:module';
const read=fs.readFileSync;fs.readFileSync=function(path,...args){if(path==='/app/agent_token')return 'fixture-agent-token';return read.call(this,path,...args)};syncBuiltinESMExports();`);
    const bin = join(root, 'bin'); mkdirSync(bin);
    writeFileSync(join(bin, 'curl'), `#!/usr/bin/env node
import fs from 'node:fs';let header='';for await(const chunk of process.stdin)header+=chunk;
fs.appendFileSync(process.env.TEST_PI_GRANT+'.calls','called\\n');
if(!header.includes('Bearer fixture-agent-token'))process.exit(9);
process.stdout.write(fs.readFileSync(process.env.TEST_PI_GRANT,'utf8')+'\\n200');`);
    chmodSync(join(bin, 'curl'), 0o700);
    return { NODE_OPTIONS: `--import=${loader}`, PATH: bin + ':' + process.env.PATH, TEST_PI_GRANT: join(root, 'grant.json') };
}

test('request-time credential subprocess renews and refuses revoked access without printing tokens on error', t => {
    const root = fixture(t);
    const env = { ...process.env, ...nativeAuthFixture(root) };
    const command = [resolve('contrib/pi-gateway.mjs'), 'credential', 'local', 'http://fixture.test:8001/v1'];
    for (const token of ['sgw_first', 'sgw_second']) {
        writeFileSync(env.TEST_PI_GRANT, JSON.stringify(catalogue(token)));
        const result = spawnSync(process.execPath, command, { env, encoding: 'utf8' });
        assert.equal(result.status, 0, result.stderr);
        assert.equal(result.stdout, token);
    }
    writeFileSync(env.TEST_PI_GRANT, JSON.stringify({ authorized: {}, available: [] }));
    const result = spawnSync(process.execPath, command, { env, encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /Missing authorization/);
});

test('native Pi streams thinking, executes one tool, restarts and changes models through the selected proxy', {
    skip: !process.env.SAFEYOLO_PI_TEST_BINARY, timeout: 60000,
}, async t => {
    const root = process.env.SAFEYOLO_PI_TEST_OUTPUT || fixture(t);
    mkdirSync(root, { recursive: true });
    const state = join(root, 'state'); mkdirSync(state);
    const fixtureEnv = nativeAuthFixture(root);
    const requests = [];
    let rotate = true;
    let revoke = false;
    const server = createServer(async (req, res) => {
        let body = ''; for await (const chunk of req) body += chunk;
        const value = JSON.parse(body); requests.push({ url: req.url, auth: req.headers.authorization, value });
        assert.equal(value.stream, true);
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        const send = event => res.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
        const response = { id: `resp_${requests.length}`, object: 'response', status: 'in_progress', output: [] };
        send({ type: 'response.created', response });
        const toolDone = value.input.some(item => item.type === 'function_call_output');
        if (!toolDone) {
            if (rotate) {
                writeFileSync(fixtureEnv.TEST_PI_GRANT, JSON.stringify(catalogue('sgw_native_renewed')));
                rotate = false;
            }
            if (revoke) writeFileSync(fixtureEnv.TEST_PI_GRANT, JSON.stringify({ authorized: {}, available: [] }));
            const reason = { type: 'reasoning', id: 'reason_1', summary: [] };
            send({ type: 'response.output_item.added', output_index: 0, item: reason });
            send({ type: 'response.reasoning_summary_part.added', item_id: reason.id, output_index: 0, summary_index: 0, part: { type: 'summary_text', text: '' } });
            send({ type: 'response.reasoning_summary_text.delta', item_id: reason.id, output_index: 0, summary_index: 0, delta: 'Read the harmless fixture.' });
            reason.summary = [{ type: 'summary_text', text: 'Read the harmless fixture.' }];
            send({ type: 'response.output_item.done', output_index: 0, item: reason });
            const call = { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'read', arguments: JSON.stringify({ path: join(root, 'input.txt') }) };
            send({ type: 'response.output_item.added', output_index: 1, item: { ...call, arguments: '' } });
            send({ type: 'response.function_call_arguments.delta', output_index: 1, item_id: call.id, delta: call.arguments });
            send({ type: 'response.output_item.done', output_index: 1, item: call });
            response.output = [reason, call];
        } else {
            const item = { type: 'message', id: 'msg_1', role: 'assistant', content: [{ type: 'output_text', text: 'Fixture read complete.', annotations: [] }] };
            send({ type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } });
            send({ type: 'response.content_part.added', output_index: 0, content_index: 0, part: { type: 'output_text', text: '', annotations: [] } });
            send({ type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'Fixture read complete.' });
            send({ type: 'response.output_item.done', output_index: 0, item });
            response.output = [item];
        }
        response.status = 'completed'; response.usage = { input_tokens: 100, output_tokens: 10, total_tokens: 110, output_tokens_details: { reasoning_tokens: 3 } };
        send({ type: 'response.completed', response }); res.end();
    });
    server.on('connect', (req, socket, head) => {
        writeFileSync(join(root, 'connect.txt'), req.url);
        if (req.url !== 'fixture.test:8001') { socket.destroy(); return; }
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) socket.unshift(head);
        server.emit('connection', socket);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => { server.closeAllConnections(); server.close(); });
    writeFileSync(join(root, 'input.txt'), 'harmless fixture bytes\n');
    const grant = catalogue('sgw_native_first');
    writeFileSync(fixtureEnv.TEST_PI_GRANT, JSON.stringify(grant));
    configure(state, 'local', 'http://fixture.test:8001/v1', { id: 'exact/a', reasoning: true, contextWindow: 8192, maxTokens: 512 });
    const settings = JSON.parse(readFileSync(join(state, 'settings.json')));
    settings.retry = { enabled: false };
    writeFileSync(join(state, 'settings.json'), JSON.stringify(settings));
    const env = { ...process.env, ...fixtureEnv, PI_CODING_AGENT_DIR: state,
        HTTP_PROXY: `http://127.0.0.1:${server.address().port}`, HTTPS_PROXY: `http://127.0.0.1:${server.address().port}`,
        http_proxy: `http://127.0.0.1:${server.address().port}`, https_proxy: `http://127.0.0.1:${server.address().port}` };
    async function run(succeeds = true) {
        const child = spawn(process.execPath, [process.env.SAFEYOLO_PI_TEST_BINARY, '--offline', '--approve', '--no-extensions', '--no-mcp', '--no-skills', '--no-context-files',
            '--mode', 'json', '--print', '--thinking', 'low', '--tools', 'read', '--no-session', 'Read the fixture once.'], { env, cwd: root, timeout: 20000, killSignal: 'SIGKILL' });
        child.stdin.end();
        let stdout = '', stderr = '';
        child.stdout.on('data', data => { stdout += data; }); child.stderr.on('data', data => { stderr += data; });
        const status = await new Promise(resolve => child.on('close', resolve));
        writeFileSync(join(root, `native-${requests.length}.stdout`), stdout);
        writeFileSync(join(root, `native-${requests.length}.stderr`), stderr);
        t.diagnostic(`Native exit=${status}; requests=${requests.length}; stdout=${stdout.length}; stderr=${stderr.length}`);
        assert.equal(status, 0, stderr + stdout);
        const events = stdout.trim().split('\n').map(line => JSON.parse(line));
        assert.ok(events.some(event => event.type === 'tool_execution_end' && event.isError === false));
        assert.ok(events.some(event => event.type === 'message_update' && JSON.stringify(event).includes('thinking_delta')));
        assert.ok(events.some(event => event.type === 'agent_end' && event.willRetry !== true));
        assert.ok(events.some(event => event.type === 'message_end' && event.message?.role === 'assistant' && event.message.stopReason === (succeeds ? 'stop' : 'error')));
        return events;
    }
    await run();
    assert.equal(requests[0].auth, 'Bearer sgw_native_first');
    assert.equal(requests[1].auth, 'Bearer sgw_native_renewed');
    assert.ok(requests.every(row => row.value.model === 'exact/a' && row.value.max_output_tokens <= 512));
    assert.equal(requests[0].value.reasoning.effort, 'low');
    requests.length = 0;
    writeFileSync(fixtureEnv.TEST_PI_GRANT, JSON.stringify(catalogue('sgw_native_second')));
    configure(state, 'local', 'http://fixture.test:8001/v1', { id: 'other', reasoning: true, contextWindow: 8192, maxTokens: 256 });
    await run();
    assert.ok(requests.every(row => row.auth === 'Bearer sgw_native_second' && row.value.model === 'other'));
    requests.length = 0;
    revoke = true;
    await run(false);
    assert.equal(requests.length, 1, 'revocation must stop the next provider request after the harmless tool');
});
