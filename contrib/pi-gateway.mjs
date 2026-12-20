#!/usr/bin/env node
// Pi's native models.json owns the route. The gateway owns authorization.
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, renameSync, unlinkSync, mkdirSync, lstatSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline/promises';

const agentApi = 'http://_safeyolo.proxy.internal';
const helper = fileURLToPath(import.meta.url);
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
const fail = message => { throw new Error(message); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const display = value => String(value).replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '?');

export function request(url, token, body) {
    // Keep both the agent token and scoped token off argv and out of diagnostics.
    const args = ['--silent', '--show-error', '--max-time', '20', '--max-redirs', '0',
        '--header', '@-', '--write-out', '\n%{http_code}', url];
    let input = `Authorization: Bearer ${token}\n`;
    if (body !== undefined) {
        args.push('--header', 'Content-Type: application/json', '--data-binary', JSON.stringify(body));
    }
    let raw;
    try { raw = execFileSync('curl', args, { input, encoding: 'utf8', maxBuffer: 2 * 1024 * 1024,
        stdio: ['pipe', 'pipe', 'pipe'], timeout: 25000 }); }
    catch { fail('Connection unavailable. Check this agent’s proxy and service diagnostics; no request was retried.'); }
    const split = raw.lastIndexOf('\n');
    const status = Number(raw.slice(split + 1));
    let value;
    try { value = JSON.parse(raw.slice(0, split)); }
    catch { value = null; }
    return { status, value };
}

export function api(path, body) {
    const token = readFileSync('/app/agent_token', 'utf8').trim();
    const result = request(agentApi + path, token, body);
    if (result.status < 200 || result.status >= 300) {
        fail(`Agent API unavailable (HTTP ${result.status}). Inspect this agent’s diagnostics; no request was retried.`);
    }
    return result.value;
}

export function services(catalogue) {
    if (!object(catalogue?.authorized) || !Array.isArray(catalogue?.available)) {
        fail('Service catalogue unavailable. Refresh gateway services for this agent.');
    }
    const rows = new Map();
    for (const [name, binding] of Object.entries(catalogue.authorized)) {
        if (binding.capability === 'inference') rows.set(name, { name, authorized: true });
    }
    for (const entry of catalogue.available) {
        if (entry.capabilities?.some(capability => capability.name === 'inference')) {
            rows.set(entry.name, { name: entry.name, authorized: false, description: entry.description });
        }
    }
    return [...rows.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export function bindingFor(catalogue, service, baseUrl) {
    const binding = catalogue?.authorized?.[service];
    if (!binding || binding.capability !== 'inference') {
        fail(`Missing authorization for ${display(service)}/inference. Use --gateway to request access, then review the existing approval.`);
    }
    const url = new URL(baseUrl);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
        fail('Use an HTTP(S) base URL without credentials, a query or a fragment.');
    }
    const endpoints = Object.values(binding.endpoints ?? {});
    const matches = endpoints.length ? endpoints.some(endpoint => endpoint.origin === url.origin)
        : [url.host, url.hostname].includes(binding.host?.toLowerCase());
    if (!matches) fail('The base URL does not match the selected service binding. Refresh services and select its endpoint.');
    if (typeof binding.token !== 'string' || !binding.token.startsWith('sgw_') || /\s/.test(binding.token)) {
        fail('The selected inference binding has no scoped gateway credential. Inspect its service authorization.');
    }
    return binding;
}

function nativeFile(path) {
    let text = null;
    try {
        const stat = lstatSync(path);
        if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) fail(`Unsafe Pi state file: ${path}`);
        text = readFileSync(path, 'utf8');
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    let value;
    try { value = text === null ? {} : JSON.parse(text); }
    catch { fail(`Invalid JSON in Pi state: ${path}. Repair that file before selecting a gateway.`); }
    if (!object(value)) fail(`Pi state must contain an object: ${path}`);
    return { path, text, value };
}

function save(file) {
    // Check for edits made during selection before publishing the native file.
    const current = nativeFile(file.path);
    if (current.text !== file.text) fail('Pi settings changed during selection. Run --gateway again to refresh.');
    const temporary = `${file.path}.${process.pid}.tmp`;
    try {
        writeFileSync(temporary, JSON.stringify(file.value, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
        renameSync(temporary, file.path);
    } finally {
        try { unlinkSync(temporary); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
}

export function configure(directory, service, baseUrl, model, options = {}) {
    const provider = `safeyolo-${service}`;
    const models = nativeFile(join(directory, 'models.json'));
    const settings = nativeFile(join(directory, 'settings.json'));
    const auth = nativeFile(join(directory, 'auth.json'));
    if (auth.value[provider]) fail(`Pi has saved credentials for ${display(provider)}. Use Pi /logout for that provider before selecting gateway credentials.`);
    models.value.providers ??= {};
    if (!object(models.value.providers)) fail('Pi models.json providers must contain an object.');
    const previous = models.value.providers[provider] ?? {};
    const entries = previous.models ?? [];
    if (!object(previous) || !Array.isArray(entries)) fail('The selected Pi provider has invalid native configuration.');
    const priorModel = entries.find(entry => entry.id === model.id) ?? {};
    const selected = { ...model, ...priorModel, id: model.id, baseUrl, api: 'openai-responses' };
    for (const key of ['contextWindow', 'maxTokens']) {
        if (options[key] !== undefined) selected[key] = options[key];
        if (selected[key] !== undefined && (!Number.isSafeInteger(selected[key]) || selected[key] <= 0)) {
            fail(`${key} must be a positive integer.`);
        }
    }
    if (options.reasoning !== undefined) selected.reasoning = options.reasoning;
    const command = '!' + [process.execPath, helper, 'credential', service, baseUrl].map(quote).join(' ');
    models.value.providers[provider] = { ...previous, baseUrl, api: 'openai-responses',
        apiKey: command, authHeader: true,
        models: [...entries.filter(entry => entry.id !== model.id), selected] };
    settings.value.defaultProvider = provider;
    settings.value.defaultModel = model.id;
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    save(models);
    try { save(settings); }
    catch { fail('Pi provider saved, but startup selection could not be saved. Run --gateway again; the previous startup selection remains in settings.json.'); }
    return { provider, model: model.id, baseUrl, contextWindow: selected.contextWindow, maxTokens: selected.maxTokens };
}

export async function select(options, { callApi = api, callProvider = request,
    directory = process.env.PI_CODING_AGENT_DIR || join(homedir(), '.pi/agent'),
    ask, output = message => process.stderr.write(message + '\n') } = {}) {
    const catalogue = callApi('/gateway/services');
    const rows = services(catalogue);
    if (!rows.length) fail('No inference service is offered to this agent. Ask the service owner for its existing definition and inference binding.');
    let service = options.service;
    if (!service) {
        if (!ask) fail('Select a service and model explicitly with --gateway-service and --gateway-model, or use --gateway in a terminal.');
        rows.forEach((row, i) => output(`${i + 1}. ${display(row.name)} — ${row.authorized ? 'configured inference binding' : 'inference approval required'}`));
        const choice = await ask('Service number (q cancels): ');
        if (choice === 'q' || choice === '') return null;
        service = rows[Number(choice) - 1]?.name;
        if (!service) fail('Choose a displayed service number.');
    }
    if (!rows.some(row => row.name === service)) fail('The selected service does not offer inference to this agent. Refresh gateway services.');
    if (!catalogue.authorized[service]) {
        output(`Access to ${display(service)}/inference needs the existing service approval. The request proposes session access; review its actual scope and lifetime in that approval. Upstream credentials stay on the host. Selection grants no access.`);
        if (!options.requestAccess && (!ask || await ask('Request this inference capability? (y/N): ') !== 'y')) {
            fail('Missing authorization. Use --gateway-request-access to submit the existing service request.');
        }
        const approval = callApi('/gateway/request-access', { service, capability: 'inference', reason: 'Use the operator-selected Pi model through this inference service' });
        if (approval?.decision === 'needs_contract_binding') fail('The service needs a contract binding. Complete the existing service binding approval before selecting the model.');
        if (approval?.decision === 'contract_not_enforceable') fail('The existing service contract cannot be enforced. Ask its service owner to correct the binding; no broader access was requested.');
        if (approval?.status !== 'pending') fail('The service request did not report a pending approval. Inspect its canonical result before retrying.');
        output(`Service request recorded${approval?.approval_id ? `: ${display(approval.approval_id)}` : ''}. Review it in safeyolo inspect for this instance. Read the approval and effective access before retrying --gateway. No inference was sent.`);
        return null;
    }
    const binding = catalogue.authorized[service];
    const origins = Object.values(binding.endpoints ?? {}).map(endpoint => endpoint.origin);
    let baseUrl = options.baseUrl;
    if (!baseUrl && origins.length === 1) baseUrl = origins[0] + '/v1';
    if (!baseUrl && ask) baseUrl = await ask(`OpenAI Responses base URL for ${display(service)} (q cancels): `);
    if (baseUrl === 'q' || baseUrl === '') return null;
    if (!baseUrl) fail('The service does not identify one endpoint. Supply --gateway-base-url for the selected service.');
    baseUrl = baseUrl.replace(/\/+$/, '');
    const token = bindingFor(catalogue, service, baseUrl).token;
    const result = callProvider(baseUrl + '/models', token);
    let available;
    if (result.status === 401 || result.status === 403 || result.status === 428) {
        fail(`Service authorization refused (HTTP ${result.status}). Inspect the pending approval and effective access; no inference was sent.`);
    }
    if ([404, 405, 501].includes(result.status)) {
        output('Model catalogue unavailable. Enter the exact model ID; availability remains unverified.');
    } else if (result.status !== 200 || !Array.isArray(result.value?.data)) {
        fail(`Provider catalogue failed (HTTP ${result.status}). Check the selected provider; no model was selected.`);
    } else {
        available = result.value.data.filter(model => typeof model.id === 'string' && model.id.length);
    }
    let id = options.model;
    if (!id && ask) {
        available?.forEach((model, i) => output(`${i + 1}. ${display(model.id)}`));
        const choice = await ask(available ? 'Model number (q cancels): ' : 'Exact model ID (q cancels): ');
        if (choice === 'q' || choice === '') return null;
        id = available ? available[Number(choice) - 1]?.id : choice;
        if (!id) fail('Choose a displayed model number.');
    }
    if (!id) fail('Select an exact model with --gateway-model. No catalogue model is selected automatically.');
    const found = available?.find(model => model.id === id);
    if (available && !found) fail(`Model unavailable: ${display(id)}. Refresh the catalogue or select an offered model.`);
    const model = { id };
    // Use known native metadata only. The OpenAI catalogue may provide IDs alone.
    for (const key of ['name', 'contextWindow', 'maxTokens', 'reasoning', 'input']) {
        if (found?.[key] !== undefined) model[key] = found[key];
    }
    const selected = configure(directory, service, baseUrl, model, options);
    output(`Pi saved ${display(selected.provider)}/${display(id)} at ${display(baseUrl)}. New Pi processes use this selection. Scoped credentials are acquired for each request. Inference is not yet verified.`);
    return selected;
}

export async function main(args) {
    if (args[0] === 'credential') {
        const [, service, url] = args;
        // This stdout is consumed only by Pi's request-time credential command.
        process.stdout.write(bindingFor(api('/gateway/services'), service, url).token);
        return;
    }
    if (args[0] === 'selection') {
        const nativeArgs = args.slice(1);
        const explicit = ['--agent-dir', '--provider', '--model', '--session', '--session-id', '--continue', '-c', '--resume', '-r', '--list-models', '--help', '-h', '--version', '-v', '--export'];
        const command = ['auth', 'mcp', 'install', 'remove', 'uninstall', 'update', 'list', 'config'].includes(nativeArgs[0]);
        if (command || nativeArgs.slice(0, nativeArgs.includes('--') ? nativeArgs.indexOf('--') : undefined).some(arg => explicit.includes(arg))) {
            process.stdout.write('\0\0');
            return;
        }
        const directory = process.env.PI_CODING_AGENT_DIR || join(homedir(), '.pi/agent');
        const settings = nativeFile(join(directory, 'settings.json')).value;
        const provider = settings.defaultProvider;
        if (typeof provider !== 'string' || !provider.startsWith('safeyolo-')) {
            process.stdout.write('\0\0');
            return;
        }
        const entry = nativeFile(join(directory, 'models.json')).value.providers?.[provider];
        if (!entry?.models?.some(model => model.id === settings.defaultModel) || !entry.apiKey?.startsWith('!')) {
            fail('The saved Pi gateway model is unavailable. Run --gateway to select it again. No fallback was selected.');
        }
        process.stdout.write(`${provider}\0${settings.defaultModel}\0`);
        return;
    }
    if (args[0] === 'offer') {
        const directory = process.env.PI_CODING_AGENT_DIR || join(homedir(), '.pi/agent');
        const settings = nativeFile(join(directory, 'settings.json')).value;
        if (settings.defaultProvider || Object.keys(nativeFile(join(directory, 'auth.json')).value).length) return;
    }
    if (args.includes('--help')) {
        console.log('Pi gateway: --gateway [--gateway-service NAME --gateway-model ID]\n  --gateway-base-url URL   Selected service OpenAI Responses base URL\n  --gateway-request-access Submit its existing inference approval request\n  --gateway-context-window N  --gateway-max-tokens N  --gateway-thinking true|false\nChoices are saved in native Pi state. Tokens and upstream secrets are not saved.');
        return;
    }
    if (!['configure', 'offer'].includes(args[0])) fail('Use --gateway through the generated Pi launcher.');
    const options = {};
    const keys = { '--gateway-service': 'service', '--gateway-model': 'model', '--gateway-base-url': 'baseUrl',
        '--gateway-context-window': 'contextWindow', '--gateway-max-tokens': 'maxTokens', '--gateway-thinking': 'reasoning' };
    for (let i = 1; i < args.length; i++) {
        if (args[i] === '--gateway-request-access') options.requestAccess = true;
        else if (keys[args[i]]) {
            const key = keys[args[i]];
            const value = args[++i];
            if (!value || value.startsWith('--')) fail(`Missing value for ${key}.`);
            if (['contextWindow', 'maxTokens'].includes(key)) options[key] = Number(value);
            else if (key === 'reasoning') {
                if (!['true', 'false'].includes(value)) fail('Use true or false for --gateway-thinking.');
                options[key] = value === 'true';
            } else options[key] = value;
        } else fail('Unknown gateway option. Use --gateway --help.');
    }
    let terminal;
    try {
        if (process.stdin.isTTY && process.stderr.isTTY) {
            terminal = createInterface({ input: process.stdin, output: process.stderr });
            if (args[0] === 'offer') {
                const choice = await terminal.question('Pi connection: 1. SafeYOLO inference service  2. Pi login  q. Cancel\nChoice: ');
                if (choice === '2') return;
                if (choice !== '1') process.exitCode = 130;
                if (choice !== '1') return;
            }
        }
        const selected = await select(options, { ask: terminal ? prompt => terminal.question(prompt) : undefined });
        if (!selected && args[0] === 'offer') process.exitCode = 130;
    } finally { terminal?.close(); }
}

if (process.argv[1] && resolve(process.argv[1]) === helper) {
    main(process.argv.slice(2)).catch(error => { console.error(`Pi gateway: ${error.message}`); process.exitCode = 1; });
}
