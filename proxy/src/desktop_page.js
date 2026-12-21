/* This outer page owns connection attempts. noVNC owns only the current viewer. */
(() => {
    'use strict';
    const base = '/_safeyolo_desktop/';
    const byId = id => document.getElementById(id);
    const log = [];
    let rfb = null, channel = null, RFB = null, viewerId = null;
    let epoch = 0, controller = null, timer = null, handshakeTimer = null;
    let busy = false, queued = false, closed = false, terminal = false;
    let connected = false, connecting = false, loading = false;
    let failures = 0, retryAt = 0, lastTick = Date.now(), lastContact = null;
    let lastObservation = null, noGreetingCount = 0, failedStage = null;
    let disagreement = false, pageActive = true;
    let desktopClipboard = null;
    let clipboardRequest = 0;
    const dock = byId('desktop-controls');
    const panelButtons = [...dock.querySelectorAll('button[aria-controls]')];
    let openPanel = null;
    const dockPositionKey = 'safeyolo.desktop.controls-position';
    const defaultDockPosition = {x: 0.5, y: 1};
    let dockPosition = defaultDockPosition;
    try {
        const saved = JSON.parse(localStorage.getItem(dockPositionKey));
        if (Number.isFinite(saved?.x) && Number.isFinite(saved.y)) {
            dockPosition = {x: clampFraction(saved.x), y: clampFraction(saved.y)};
        }
    } catch (_) { /* A preview can run with storage disabled. */ }

    function showPanel(button) {
        openPanel = button;
        for (const toggle of panelButtons) {
            const active = toggle === button;
            toggle.setAttribute('aria-expanded', String(active));
            const panel = byId(toggle.getAttribute('aria-controls'));
            panel.hidden = !active;
            if (active) panel.querySelector('h2').focus();
        }
    }
    function hidePanel() {
        const opener = openPanel;
        showPanel(null);
        opener?.focus();
    }
    for (const button of panelButtons) {
        button.onclick = () => openPanel === button ? hidePanel() : showPanel(button);
    }
    for (const button of dock.querySelectorAll('.hide-panel')) button.onclick = hidePanel;
    function clampFraction(value) {
        return Math.max(0, Math.min(1, value));
    }
    function dockBounds() {
        const {width, height} = dock.getBoundingClientRect();
        const margin = 8;
        return {
            width, height, margin,
            travelX: Math.max(0, window.innerWidth - width - 2 * margin),
            travelY: Math.max(0, window.innerHeight - height - 2 * margin),
        };
    }
    function placeDock(position = dockPosition) {
        if (dock.hidden) return;
        const {width, height, margin, travelX, travelY} = dockBounds();
        const left = travelX ? margin + position.x * travelX : (window.innerWidth - width) / 2;
        const top = margin + position.y * travelY;
        const below = window.innerHeight - top - height;
        dock.style.setProperty('--dock-center', `${left + width / 2}px`);
        dock.style.setProperty('--dock-bottom', `${below}px`);
        dock.style.setProperty('--panel-height', `${Math.max(0, Math.max(top, below) - 6 - margin)}px`);
        dock.dataset.panelSide = below > top ? 'below' : 'above';
    }
    function offsetDock(position, x, y) {
        const {travelX, travelY} = dockBounds();
        return {
            x: travelX ? clampFraction(position.x + x / travelX) : position.x,
            y: travelY ? clampFraction(position.y + y / travelY) : position.y,
        };
    }
    function saveDockPosition(position) {
        dockPosition = position;
        placeDock();
        try { localStorage.setItem(dockPositionKey, JSON.stringify(position)); }
        catch (_) { /* The position still works for the current page. */ }
    }
    byId('reset-controls-position').onclick = () => saveDockPosition(defaultDockPosition);
    const grip = byId('move-controls');
    let barDrag = null;
    grip.onkeydown = event => {
        const step = {ArrowLeft: [-24, 0], ArrowRight: [24, 0], ArrowUp: [0, -24], ArrowDown: [0, 24]}[event.key];
        if (!Array.isArray(step)) return;
        event.preventDefault();
        saveDockPosition(offsetDock(dockPosition, ...step));
    };
    grip.onpointerdown = event => {
        if (event.button !== 0 || !event.isPrimary) return;
        barDrag = {id: event.pointerId, x: event.clientX, y: event.clientY};
        grip.setPointerCapture(event.pointerId);
    };
    function draggedPosition(event) {
        return offsetDock(dockPosition, event.clientX - barDrag.x, event.clientY - barDrag.y);
    }
    grip.onpointermove = event => {
        if (barDrag?.id === event.pointerId) placeDock(draggedPosition(event));
    };
    grip.onpointerup = event => {
        if (barDrag?.id === event.pointerId) saveDockPosition(draggedPosition(event));
    };
    grip.onlostpointercapture = () => {
        barDrag = null;
        placeDock();
    };
    window.addEventListener('resize', () => placeDock());
    placeDock();
    function exitExpanded() {
        byId('exit-expanded').hidden = true;
        dock.hidden = false;
        placeDock();
        byId('fullscreen').focus();
    }
    byId('exit-expanded').onclick = exitExpanded;
    document.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        if (!byId('exit-expanded').hidden) {
            event.preventDefault();
            event.stopPropagation();
            exitExpanded();
        } else if (openPanel && dock.contains(event.target)) {
            event.preventDefault();
            hidePanel();
        }
    }, true);

    function attemptId() {
        // getRandomValues also works on existing HTTP Tailnet previews.
        // randomUUID is available only in secure browser contexts.
        return Array.from(crypto.getRandomValues(new Uint8Array(16)), value => value.toString(16).padStart(2, '0')).join('');
    }

    function record(stage, outcome, duration = null) {
        // All text comes from the fixed checks below. Never copy guest error
        // strings, URLs, credentials, clipboard content or pixels into this log.
        const elapsed = Number.isFinite(duration) ? ` (${Math.round(duration)} ms)` : '';
        log.push(`${new Date().toISOString()}  ${stage}: ${outcome}${elapsed}`);
        if (log.length > 120) log.shift();
        byId('log').textContent = log.join('\n');
    }
    function status(title, explanation = '') {
        byId('status').textContent = title;
        byId('explanation').textContent = explanation;
        byId('explanation').hidden = !explanation;
        byId('connection').hidden = title === 'Desktop connected';
        if (!byId('connection').hidden) {
            if (!byId('exit-expanded').hidden) exitExpanded();
            if (document.fullscreenElement === byId('screen')) document.exitFullscreen().catch(() => {});
        }
    }
    function controls() {
        for (const id of ['fullscreen', 'ctrlaltdelete', 'escape', 'tab', 'ctrl', 'alt', 'super', 'send-clipboard']) {
            byId(id).disabled = !connected;
        }
        byId('copy-clipboard').disabled = !connected;
    }
    function settings() {
        if (!rfb) return;
        rfb.scaleViewport = byId('scale').checked;
        rfb.resizeSession = byId('resize').checked;
        rfb.viewOnly = byId('viewonly').checked;
        rfb.clipViewport = byId('drag').checked;
        rfb.dragViewport = byId('drag').checked;
    }
    function dispose() {
        cancelClipboardWait();
        epoch++;
        clearTimeout(handshakeTimer);
        handshakeTimer = null;
        const old = rfb, oldChannel = channel;
        rfb = null; channel = null; viewerId = null;
        connected = false; connecting = false;
        desktopClipboard = null;
        byId('clipboard').value = '';
        byId('clipboard-feedback').textContent = '';
        for (const id of ['ctrl', 'alt', 'super']) byId(id).setAttribute('aria-pressed', 'false');
        byId('credentials').hidden = true;
        byId('verification').hidden = true;
        byId('password').value = '';
        if (old) { try { old.disconnect(); } catch (_) { /* close the channel below */ } }
        if (oldChannel) { try { oldChannel.close(); } catch (_) { /* already closed */ } }
        byId('screen').replaceChildren();
        controls();
    }
    function fail(stage) {
        if (closed || terminal || !pageActive) return;
        failedStage = stage;
        record(stage, 'failed; old viewer closed');
        dispose();
        failures++;
        const seconds = Math.min(30, 2 ** Math.min(failures - 1, 5));
        retryAt = Date.now() + seconds * 1000;
        record('Retry', failures >= 8 ? 'paused after 8 failed attempts; use Check again' : `fresh checks required; backoff ${seconds} seconds`);
        status('Desktop disconnected', failures >= 8
            ? 'Choose Check again to retry.' : 'SafeYolo will try to reconnect.');
        wake();
    }
    function accessFailure(code) {
        terminal = true;
        dispose();
        if (code === 401) {
            status('Unlock this preview', 'Choose Unlock preview to renew access.');
            byId('unlock').hidden = false;
        } else if (code === 410) {
            status('This preview is out of date', 'The agent was removed or replaced. Open a new preview from SafeYolo.');
        } else {
            status('Access to this preview was denied');
        }
        byId('retry').disabled = true;
        byId('session-retry').disabled = true;
        record('Preview access', `authoritative HTTP ${code}; retries stopped`);
        clearTimeout(timer);
    }
    async function get(path, signal, timeout = 14000) {
        const own = new AbortController();
        const abort = () => own.abort();
        signal.addEventListener('abort', abort, {once: true});
        const deadline = setTimeout(abort, timeout);
        const began = performance.now();
        let replied = false;
        try {
            const response = await fetch(base + path, {credentials: 'same-origin', cache: 'no-store', signal: own.signal});
            if (signal.aborted || closed || !pageActive) return null;
            replied = true;
            lastContact = Date.now();
            record('Browser → SafeYolo', `intended endpoint replied HTTP ${response.status}`, performance.now() - began);
            if ([401, 403, 410].includes(response.status)) { accessFailure(response.status); return null; }
            if (!response.ok || !(response.headers.get('content-type') || '').startsWith('application/json')) {
                throw new Error('diagnostic response unavailable');
            }
            const value = await response.json();
            if (signal.aborted) return null;
            byId('contact').textContent = `Last SafeYolo contact: ${new Date(lastContact).toLocaleTimeString()}. Server observations are current.`;
            return value;
        } catch (error) {
            if (replied) {
                const unavailable = new Error('origin replied without a usable observation');
                unavailable.originReplied = true;
                throw unavailable;
            }
            throw error;
        } finally {
            clearTimeout(deadline);
            signal.removeEventListener('abort', abort);
        }
    }
    async function loadViewer(signal) {
        if (RFB) return true;
        loading = true;
        // An attempt prefix also versions relative imports. A failed module
        // fetch must not poison later asset recovery in the browser module map.
        let deadline;
        try {
            const attempt = attemptId();
            const module = await Promise.race([
                import(`${base}assets/${attempt}/core/rfb.js`),
                new Promise((_, reject) => { deadline = setTimeout(() => reject(new Error('asset deadline')), 20000); }),
            ]);
            if (signal.aborted || closed || terminal || !pageActive) return false;
            RFB = module.default;
            record('Viewer assets', 'noVNC RFB library loaded');
            return true;
        } catch (_) {
            if (!signal.aborted) fail('Viewer assets or initialization');
            return false;
        } finally { clearTimeout(deadline); loading = false; }
    }
    async function connect(signal) {
        if (connected || connecting || loading || closed || terminal || failures >= 8 || Date.now() < retryAt) return;
        if (!await loadViewer(signal)) return;
        if (signal.aborted) return;
        dispose();
        const attemptEpoch = epoch;
        connecting = true;
        failedStage = 'WebSocket/relay establishment';
        status('Connecting to desktop…');
        record('Viewer', 'new shared connection; handshake deadline 20 seconds');
        const current = () => attemptEpoch === epoch && pageActive && !closed && !terminal;
        const handshakeDeadline = () => {
            clearTimeout(handshakeTimer);
            handshakeTimer = setTimeout(() => { if (current() && !connected) fail(failedStage || 'RFB handshake'); }, 20000);
        };
        try {
            viewerId = attemptId();
            const url = new URL(base + 'viewer?' + viewerId, location.href);
            url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
            channel = new WebSocket(url, ['binary']);
            channel.binaryType = 'arraybuffer';
            channel.addEventListener('open', () => {
                if (current()) { failedStage = 'RFB handshake'; record('WebSocket/relay', 'upgrade completed; handshake still required'); }
            });
            rfb = new RFB(byId('screen'), channel, {shared: true});
            settings();
            rfb.addEventListener('connect', () => {
                if (!current()) return;
                connected = true; connecting = false; failedStage = null; failures = 0;
                clearTimeout(handshakeTimer);
                record('RFB handshake', 'connected; application responsiveness is unverified');
                status(disagreement ? 'Desktop connected. Agent status differs.' : 'Desktop connected',
                    disagreement ? 'Open Diagnostics to see what SafeYolo found.' : '');
                controls();
            });
            rfb.addEventListener('disconnect', () => { if (current()) fail(failedStage || 'Existing viewer connection'); });
            rfb.addEventListener('securityfailure', () => { if (current()) fail('RFB security negotiation'); });
            rfb.addEventListener('credentialsrequired', () => {
                if (!current()) return;
                clearTimeout(handshakeTimer);
                byId('credentials').hidden = false;
                record('RFB security', 'credentials requested; no credential content recorded');
                status('Sign in to the desktop');
            });
            rfb.addEventListener('serververification', async event => {
                if (!current()) return;
                clearTimeout(handshakeTimer);
                status('Confirm the desktop server');
                record('RFB security', 'server identity needs user verification');
                try {
                    if (event.detail.type !== 'RSA' || event.detail.publickey.byteLength > 4096) throw new Error('unsupported server key');
                    // Match the fingerprint shown by the shipped noVNC UI.
                    const digest = await crypto.subtle.digest('SHA-1', event.detail.publickey);
                    if (!current()) return;
                    byId('fingerprint').textContent = Array.from(new Uint8Array(digest).slice(0, 8), value => value.toString(16).padStart(2, '0')).join('-');
                    byId('verification').hidden = false;
                } catch (_) { if (current()) fail('RFB server verification unavailable'); }
            });
            rfb.addEventListener('clipboard', event => {
                if (!current()) return;
                desktopClipboard = {text: event.detail.text, unicode: unicodeClipboardAvailable()};
                byId('clipboard').value = desktopClipboard.text;
                byId('clipboard-feedback').textContent = desktopClipboard.unicode ? '' : legacyClipboardNotice;
            });
            byId('credentials').onsubmit = event => {
                event.preventDefault();
                if (!current()) return;
                rfb.sendCredentials({username: byId('username').value, password: byId('password').value, target: byId('credential-target').value});
                byId('password').value = ''; byId('credentials').hidden = true;
                handshakeDeadline();
            };
            byId('approve-server').onclick = () => {
                if (!current()) return;
                byId('verification').hidden = true; rfb.approveServer(); handshakeDeadline();
            };
            byId('reject-server').onclick = () => { if (current()) byId('close').click(); };
            handshakeDeadline();
        } catch (_) { if (current()) fail('Viewer initialization'); }
    }
    function assess(value) {
        const runtime = value.runtime, guest = value.guest;
        disagreement = runtime.disagreement === true;
        if (lastObservation !== value.observed_at) {
            lastObservation = value.observed_at;
            const allowedStates = ['running', 'stopped', 'starting', 'degraded', 'unknown'];
            record('Agent runtime', allowedStates.includes(runtime.state) ? runtime.state : 'unknown', runtime.duration_ms);
            const launchStates = ['running', 'starting', 'launching', 'exited', 'failed', 'stopped', 'stopping', 'finishing'];
            if (launchStates.includes(value.recorded_agent_state)) record('Saved coding agent launch', value.recorded_agent_state + '; separate from sandbox runtime');
            if (disagreement) record('Saved runtime record', 'does not match the independently observed live runtime');
            if (['missing_or_unreadable', 'unverified'].includes(value.saved_run)) record('Saved runtime record', 'missing or unverified; no disagreement inferred');
            if (guest.tcp === 'accepted') {
                record('Guest-local :5900', 'TCP connection accepted', guest.duration_ms);
                const greeting = ['valid', 'timeout', 'invalid', 'closed', 'unknown'].includes(guest.greeting) ? guest.greeting : 'unknown';
                record('Guest-local VNC greeting', greeting, guest.duration_ms);
            } else if (guest.tcp === 'refused') record('Guest-local :5900', 'connection refused', guest.duration_ms);
            else if (guest.tcp === 'timeout') record('Guest-local :5900', 'TCP connection timed out; service cause unverified', guest.duration_ms);
            else record('Host → guest inspection', 'unavailable or unverified', guest.duration_ms);
            noGreetingCount = guest.tcp === 'accepted' && guest.greeting === 'timeout' ? noGreetingCount + 1 : 0;
        }
        if (connected && runtime.state !== 'running') {
            status(runtime.state === 'stopped' ? 'The agent has stopped' : 'Can’t confirm agent status',
                'The desktop connection is still open. Open Diagnostics for details.');
        } else if (connected) {
            status(disagreement ? 'Desktop connected. Agent status differs.' : 'Desktop connected',
                disagreement ? 'Open Diagnostics to see what SafeYolo found.' : '');
        } else if (runtime.state === 'unknown') {
            status('Can’t confirm agent status', 'SafeYolo will check again.');
        } else if (runtime.state === 'stopped') {
            status('The agent has stopped', 'Start the agent in SafeYolo, then choose Check again.');
        } else if (runtime.state === 'starting') {
            status('Waiting for the agent to start…');
        } else if (runtime.state !== 'running') {
            status('The agent is unavailable', 'SafeYolo will check again.');
        } else if (guest.tcp === 'refused') {
            status('Waiting for the desktop…', 'The agent is running. SafeYolo will check again for its desktop.');
        } else if (guest.tcp === 'timeout') {
            status('The desktop took too long to respond', 'SafeYolo will try again.');
        } else if (noGreetingCount >= 2) {
            status('The desktop isn’t responding', 'Present this agent again to repair its desktop transport, then choose Check again.');
        } else if (guest.tcp === 'accepted' && guest.greeting !== 'valid') {
            status('The desktop didn’t finish connecting', 'SafeYolo will try again.');
        } else if (guest.greeting !== 'valid') {
            status('Checking whether the desktop is ready…');
        } else if (!connecting) {
            status(failures >= 8 ? 'Desktop connection paused' : 'Connecting to desktop…',
                failures >= 8 ? 'Choose Check again to retry.' : failedStage ? 'SafeYolo will try again.' : '');
        }
        // Failed inspection is unknown. Let the bounded viewer attempt supply
        // evidence when the runtime is verified but the guest check failed.
        return runtime.state === 'running' && (guest.greeting === 'valid' || guest.tcp === 'unknown');
    }
    async function check() {
        if (busy) { queued = true; return; }
        if (closed || terminal || !pageActive) return;
        busy = true; queued = false;
        controller = new AbortController();
        const signal = controller.signal;
        const began = Date.now();
        let originReplied = false;
        if (began - lastTick > 30000) {
            noGreetingCount = 0;
            record('Page resume', 'long execution gap; requesting fresh observations');
        }
        lastTick = began;
        try {
            const value = await get('diagnostics', signal);
            if (!value || signal.aborted || closed || terminal) return;
            originReplied = true;
            const instance = typeof value.instance_name === 'string' && value.instance_name.trim() ? value.instance_name : 'SafeYolo';
            const agent = typeof value.agent === 'string' && value.agent.trim() ? value.agent : 'Desktop';
            const target = `${instance} / ${agent}`;
            for (const id of ['identity', 'connection-identity', 'diagnostic-target']) {
                byId(id).textContent = target;
                byId(id).hidden = false;
            }
            document.title = `SafeYolo Desktop — ${instance} — ${agent}`;
            const ids = [];
            if (typeof value.instance_id === 'string' && value.instance_id) ids.push(`Instance ID: ${value.instance_id}`);
            if (typeof value.agent_id === 'string' && value.agent_id) ids.push(`Agent ID: ${value.agent_id}`);
            byId('diagnostic-identity').textContent = ids.join(' · ');
            const ready = assess(value);
            if (connected && viewerId) {
                const health = await get('session?' + viewerId, signal, 5000);
                if (health && !signal.aborted) {
                    if (health.state !== 'open' || (health.age_ms > 20000 &&
                        (health.browser_pong_age_ms === null || health.relay_pong_age_ms === null ||
                         health.browser_pong_age_ms > 20000 || health.relay_pong_age_ms > 20000))) {
                        fail('Existing viewer Ping/Pong');
                    } else record('Existing viewer transport', 'browser and guest WebSocket Ping/Pong checks active; VNC stream, rendering and application health are unverified');
                }
            }
            if (ready && !signal.aborted) await connect(signal);
        } catch (error) {
            if (!signal.aborted && !terminal && !closed) {
                noGreetingCount = 0;
                const replied = originReplied || error.originReplied;
                record('Browser → SafeYolo', replied ? 'origin replied; current diagnostic result unavailable' : 'request failed or timed out; server observations stale');
                byId('contact').textContent = lastContact ? `Server observations are stale. Last contact: ${new Date(lastContact).toLocaleTimeString()}.` : 'Server observations are unavailable.';
                status(replied ? 'Can’t check desktop status' : navigator.onLine ? 'Can’t reach SafeYolo' : 'You appear to be offline',
                    replied || navigator.onLine ? 'SafeYolo will check again.' : 'Check your internet connection, then choose Check again.');
            }
        } finally {
            busy = false; controller = null;
            clearTimeout(timer);
            if (!closed && !terminal && pageActive) timer = setTimeout(check, queued ? 250 : 5000);
        }
    }
    function wake() {
        if (closed || terminal || !pageActive) return;
        clearTimeout(timer);
        if (busy) { queued = true; controller?.abort(); }
        else timer = setTimeout(check, 100);
    }
    for (const event of ['online', 'offline']) window.addEventListener(event, () => {
        noGreetingCount = 0;
        record('Browser connectivity hint', navigator.onLine ? 'online; actual origin check required' : 'offline; actual origin check required');
        wake();
    });
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') { record('Visible page', 'fresh checks requested'); wake(); }
    });
    window.addEventListener('pagehide', () => {
        pageActive = false; noGreetingCount = 0; controller?.abort(); clearTimeout(timer); dispose();
    });
    window.addEventListener('pageshow', event => {
        pageActive = true;
        if (event.persisted) { record('Page restored', 'fresh checks requested'); wake(); }
    });
    byId('close').onclick = () => {
        closed = true; controller?.abort(); clearTimeout(timer); dispose();
        status('Preview closed', 'Choose Check again to reconnect.');
        record('Viewer', 'closed by user; retries stopped');
    };
    byId('retry').onclick = byId('session-retry').onclick = () => {
        if (terminal) return;
        closed = false; failures = 0; retryAt = 0; failedStage = null;
        record('Retry', 'user requested fresh checks'); wake();
    };
    for (const id of ['scale', 'resize', 'viewonly', 'drag']) byId(id).onchange = settings;
    byId('fullscreen').onclick = async () => {
        try {
            await byId('screen').requestFullscreen();
        } catch (_) {
            if (!connected) return;
            dock.hidden = true;
            byId('exit-expanded').hidden = false;
            byId('exit-expanded').focus();
        }
    };
    byId('ctrlaltdelete').onclick = () => rfb?.sendCtrlAltDel();
    byId('escape').onclick = () => rfb?.sendKey(0xff1b, 'Escape');
    byId('tab').onclick = () => rfb?.sendKey(0xff09, 'Tab');
    for (const [id, keysym, code] of [['ctrl', 0xffe3, 'ControlLeft'], ['alt', 0xffe9, 'AltLeft'], ['super', 0xffeb, 'MetaLeft']]) {
        byId(id).onclick = () => {
            if (!connected) return;
            const down = byId(id).getAttribute('aria-pressed') !== 'true';
            byId(id).setAttribute('aria-pressed', String(down));
            rfb.sendKey(keysym, code, down);
            rfb.focus();
        };
    }
    function desktopHasFocus() {
        return connected && !byId('viewonly').checked && byId('screen').contains(document.activeElement);
    }
    function writeBrowserClipboard(text) {
        // A copy event inside a user action works on HTTP previews as well.
        let copied = false;
        const copy = event => {
            if (!event.clipboardData) return;
            event.clipboardData.setData('text/plain', text);
            event.preventDefault();
            copied = true;
        };
        document.addEventListener('copy', copy);
        try { document.execCommand('copy'); }
        catch (_) { /* The clipboard panel offers manual copy. */ }
        finally { document.removeEventListener('copy', copy); }
        return copied;
    }
    const legacyClipboardNotice = 'This connection received a legacy clipboard. Characters outside Latin-1 may have been replaced by the VNC server.';
    function unicodeClipboardAvailable() {
        // noVNC 1.6 exposes the negotiated clipboard formats and actions only
        // on the RFB instance. Missing capability data is the legacy path.
        const actions = rfb?._clipboardServerCapabilitiesActions;
        return Boolean(rfb?._clipboardServerCapabilitiesFormats?.[1] &&
            actions?.[1 << 25] && actions?.[1 << 27] && actions?.[1 << 28]);
    }
    function showClipboard(message, text) {
        showPanel(byId('controls-toggle'));
        const field = byId('clipboard');
        if (text !== undefined) field.value = text;
        field.focus();
        field.select();
        byId('clipboard-feedback').textContent = message;
    }
    function cancelClipboardWait() {
        clipboardRequest++;
    }
    async function sendDesktopClipboard(text, pasteIntoDesktop = false) {
        const request = ++clipboardRequest;
        if (!connected || byId('viewonly').checked) return;
        if (/[^\u0000-\u00ff]/u.test(text) && !unicodeClipboardAvailable()) {
            const focus = document.activeElement;
            const deadline = performance.now() + 750;
            while (!unicodeClipboardAvailable() && performance.now() < deadline) {
                await new Promise(resolve => setTimeout(resolve, 25));
                // Never finish a delayed paste after the user has retargeted
                // input or this viewer has been replaced.
                if (request !== clipboardRequest || document.activeElement !== focus ||
                    !document.hasFocus() || !connected || byId('viewonly').checked) return;
            }
            if (!unicodeClipboardAvailable()) {
                showClipboard('This connection has not negotiated UTF-8 clipboard support. Your full text is still here.', text);
                return;
            }
        }
        rfb.clipboardPasteFrom(text);
        if (pasteIntoDesktop) {
            // Shift+Insert pastes from the X11 selection in xterm and GTK terminals.
            rfb.sendKey(0xffe1, 'ShiftLeft', true);
            rfb.sendKey(0xff63, 'Insert');
            rfb.sendKey(0xffe1, 'ShiftLeft', false);
        } else {
            byId('clipboard-feedback').textContent = 'Sent to desktop clipboard.';
        }
    }
    function copyToHost(text) {
        const warning = desktopClipboard && !desktopClipboard.unicode && text === desktopClipboard.text
            ? ' ' + legacyClipboardNotice : '';
        if (text && writeBrowserClipboard(text)) {
            byId('clipboard-feedback').textContent = 'Copied to host clipboard.' + warning;
            return;
        }
        showClipboard(text
            ? 'Use your browser’s copy command to copy the selected text.' + warning
            : 'Select or copy text in the desktop first.');
    }
    window.addEventListener('blur', cancelClipboardWait);
    document.addEventListener('focusout', cancelClipboardWait, true);
    document.addEventListener('pointerdown', cancelClipboardWait, true);
    document.addEventListener('keydown', event => {
        if (!event.isTrusted) return;
        if (!['Control', 'Shift', 'Alt', 'Meta'].includes(event.key)) cancelClipboardWait();
        if (!desktopHasFocus()) return;
        if (event.ctrlKey && !event.metaKey && event.shiftKey && !event.altKey && event.code === 'KeyV') {
            // Let the browser dispatch its normal paste event. noVNC would
            // otherwise consume the key before the browser reads its clipboard.
            event.stopImmediatePropagation();
        } else if (event.ctrlKey && event.altKey && !event.metaKey && !event.shiftKey &&
                   !event.getModifierState('AltGraph') && event.code === 'KeyC') {
            event.preventDefault();
            event.stopImmediatePropagation();
            if (event.repeat) return;
            if (desktopClipboard && !desktopClipboard.unicode) {
                showClipboard(legacyClipboardNotice, desktopClipboard.text);
            } else {
                copyToHost(desktopClipboard?.text);
            }
        }
    }, true);
    document.addEventListener('paste', event => {
        if (!event.isTrusted || !desktopHasFocus()) return;
        const text = event.clipboardData?.getData('text/plain');
        if (!text) return;
        event.preventDefault();
        void sendDesktopClipboard(text, true);
    }, true);
    byId('send-clipboard').onclick = () => {
        void sendDesktopClipboard(byId('clipboard').value);
    };
    byId('copy-clipboard').onclick = () => copyToHost(byId('clipboard').value);
    byId('copy').onclick = async () => {
        const text = 'SafeYolo desktop diagnostics\n' + log.join('\n');
        try {
            await navigator.clipboard.writeText(text);
            byId('copy-result').textContent = ' Diagnostics copied.';
        } catch (_) {
            // Clipboard APIs can be unavailable on an HTTP Tailnet origin.
            const copied = writeBrowserClipboard(text);
            byId('copy-result').textContent = copied ? ' Diagnostics copied.' : ' Select and copy the diagnostic text below.';
        }
    };
    record('Page', 'persistent desktop page opened; no service or agent restart');
    check();
})();
