"use strict";

const voiceStatus = byId("voice-status");
const talk = byId("talk");
const pttWrap = byId("ptt-wrap");
const audio = byId("audio");
const autoSpeakToggle = byId("auto-speak");
const reviewDraftToggle = byId("review-draft");
const rawMicToggle = byId("raw-mic");
const voiceModeSelect = byId("voice-mode");
const stopVoiceBtn = byId("stop-voice");
const muteVoiceBtn = byId("mute-voice");

let voice = null;
let wantVoice = false;
let voiceMuted = false;
let reconnectTimer = null;
let voiceSequence = 0;
let chatSequence = 0;
let cursor = null;
let olderCursor = null;
let chatBusy = false;
let chatPending = false;
let sendingChat = false;
let chatWatch = null;
let speechQueue = [];
let wakeLock = null;

function setVoiceState(message, state = "idle") {
    voiceStatus.textContent = message;
    voiceStatus.dataset.state = state;
}

function isHandsFree() {
    return voiceModeSelect.value === "handsfree";
}

function loadVoicePrefs() {
    try {
        const saved = JSON.parse(localStorage.getItem("safeyolo.coord.voice_prefs") || "{}");
        if (typeof saved.autoSpeak === "boolean") autoSpeakToggle.checked = saved.autoSpeak;
        if (typeof saved.reviewDraft === "boolean") reviewDraftToggle.checked = saved.reviewDraft;
        if (typeof saved.rawMic === "boolean" && rawMicToggle) rawMicToggle.checked = saved.rawMic;
        if (saved.mode === "handsfree" || saved.mode === "ptt") voiceModeSelect.value = saved.mode;
    } catch {}
    syncModeUi();
}

function saveVoicePrefs() {
    try {
        localStorage.setItem("safeyolo.coord.voice_prefs", JSON.stringify({
            autoSpeak: autoSpeakToggle.checked,
            reviewDraft: reviewDraftToggle.checked,
            rawMic: rawMicToggle ? rawMicToggle.checked : true,
            mode: voiceModeSelect.value,
        }));
    } catch {}
}

function syncModeUi() {
    const ptt = !isHandsFree();
    pttWrap.hidden = !ptt;
    if (voice && voice.channel?.readyState === "open") {
        if (ptt) {
            mediaMessage(voice, "handsfree", {enabled: false});
            voice.track.enabled = !!voice.recording;
        } else {
            voice.track.enabled = !voiceMuted;
            mediaMessage(voice, "handsfree", {enabled: true});
            mediaMessage(voice, "mute", {muted: voiceMuted});
        }
    }
    voiceButtons();
}

loadVoicePrefs();
autoSpeakToggle.addEventListener("change", saveVoicePrefs);
reviewDraftToggle.addEventListener("change", saveVoicePrefs);
if (rawMicToggle) {
    rawMicToggle.addEventListener("change", () => {
        saveVoicePrefs();
        if (voice) {
            closeVoice("Applying mic audio mode…");
            connectVoice();
        }
    });
}
voiceModeSelect.addEventListener("change", () => {
    saveVoicePrefs();
    syncModeUi();
});

async function acquireWakeLock() {
    try {
        if ("wakeLock" in navigator && !wakeLock) {
            wakeLock = await navigator.wakeLock.request("screen");
            wakeLock.addEventListener("release", () => { wakeLock = null; });
        }
    } catch {}
}

function releaseWakeLock() {
    if (wakeLock) {
        wakeLock.release().catch(() => {});
        wakeLock = null;
    }
}

function syncMediaSession() {
    if (!("mediaSession" in navigator)) return;
    try {
        navigator.mediaSession.playbackState = voice ? (voiceMuted ? "paused" : "playing") : "none";
        navigator.mediaSession.setActionHandler("play", () => { if (voice && voiceMuted) toggleMute(); });
        navigator.mediaSession.setActionHandler("pause", () => { if (voice && !voiceMuted) toggleMute(); });
    } catch {}
}

function mediaMessage(connection, type, fields = {}) {
    if (connection?.channel?.readyState !== "open") return false;
    connection.channel.send(JSON.stringify({type, ...fields}));
    return true;
}

function voiceButtons() {
    const connected = voice?.channel?.readyState === "open";
    byId("connect-voice").disabled = !!voice;
    byId("close-voice").hidden = !voice;
    byId("speak-output").hidden = !connected;
    muteVoiceBtn.hidden = !(connected && isHandsFree());
    muteVoiceBtn.textContent = voiceMuted ? "Unmute mic" : "Mute mic";
    stopVoiceBtn.hidden = !(connected && (voice.speaking || speechQueue.length > 0));
    talk.disabled = !connected || voice.speaking || voice.transcribing || isHandsFree();
    talk.dataset.recording = voice?.recording ? "true" : "false";
}

function clearMic(connection, finish) {
    if (!connection?.pending && !connection?.recording) return;
    const commit = finish && connection.recording;
    connection.pending = false;
    connection.recording = false;
    if (!isHandsFree()) connection.track.enabled = false;
    connection.transcribing = commit;
    mediaMessage(connection, commit ? "finish" : "cancel");
    talk.textContent = "Hold to talk";
    if (commit) setVoiceState("Transcribing…", "transcribing");
    voiceButtons();
}

function closeVoice(message = "Voice disconnected.", {userInitiated = false} = {}) {
    if (userInitiated) {
        wantVoice = false;
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
    }
    voiceSequence++;
    speechQueue = [];
    releaseWakeLock();
    const connection = voice;
    voice = null;
    if (connection) {
        clearMic(connection, false);
        connection.track?.stop();
        connection.peer?.close();
        if (connection.call) {
            call("voice", {action: "close", room: connection.room, call: connection.call}).catch(() => {});
        }
    }
    audio.srcObject = null;
    setVoiceState(message, "idle");
    syncMediaSession();
    voiceButtons();
    if (!userInitiated && wantVoice && !document.hidden) {
        clearTimeout(reconnectTimer);
        reconnectTimer = setTimeout(() => {
            if (wantVoice && !voice && !document.hidden) connectVoice();
        }, 2500);
    }
}

function toggleMute() {
    if (!voice || !isHandsFree()) return;
    voiceMuted = !voiceMuted;
    if (voice.track) voice.track.enabled = !voiceMuted;
    mediaMessage(voice, "mute", {muted: voiceMuted});
    setVoiceState(voiceMuted ? "Mic muted. Tap Unmute or press earbud button to resume." : "Listening hands-free…", "connected");
    syncMediaSession();
    voiceButtons();
}

function drainSpeechQueue() {
    if (!voice || voice.channel?.readyState !== "open") return;
    if (voice.speaking || voice.pending || voice.recording || voice.transcribing) return;
    while (speechQueue.length) {
        const next = speechQueue.shift();
        if (next && next.trim()) {
            speak(next);
            return;
        }
    }
    voiceButtons();
}

function enqueueSpeech(text) {
    if (!text || !text.trim()) return;
    if (!voice || voice.channel?.readyState !== "open") return;
    speechQueue.push(text);
    drainSpeechQueue();
}

function stopSpeaking() {
    speechQueue = [];
    if (voice && voice.speaking) {
        // Wait for host "spoken" confirmation before unlocking mic/next speech.
        mediaMessage(voice, "stop_speaking");
        setVoiceState("Stopping audio…", "connected");
    }
    voiceButtons();
}

async function sendRoomMessage(text) {
    if (sendingChat || !room.value) return false;
    if (!text.trim()) return false;
    if (text.trim().startsWith("/") && command(text)) {
        setVoiceState("Use Prepare task action to review and confirm this command.", "idle");
        return false;
    }
    sendingChat = true;
    try {
        await call("message", {room: room.value, text});
        byId("message-text").value = "";
        setVoiceState(
            voice?.channel?.readyState === "open"
                ? (isHandsFree() ? (voiceMuted ? "Mic muted." : "Listening hands-free…") : "Voice is connected.")
                : "Message sent.",
            voice?.channel?.readyState === "open" ? "connected" : "idle",
        );
        await refreshChat();
        return true;
    } catch (error) {
        setVoiceState((error.message || "Message delivery is unknown.") +
            " Check room chat before sending again.", "idle");
        return false;
    } finally {
        sendingChat = false;
    }
}

function idleConnectedStatus() {
    if (!isHandsFree()) return "Voice is connected. Hold to talk.";
    return voiceMuted ? "Mic muted." : "Listening hands-free — just speak.";
}

function voiceMessage(connection, raw) {
    if (voice !== connection) return;
    const event = JSON.parse(raw);
    switch (event.type) {
        case "handsfree_state":
            setVoiceState(idleConnectedStatus(), "connected");
            break;
        case "recording":
            if (event.auto) {
                connection.recording = true;
                connection.transcript = "";
                setVoiceState("Hearing you…", "recording");
            } else if (connection.pending) {
                connection.recording = true;
                connection.track.enabled = true;
                talk.textContent = "Recording…";
                setVoiceState("Release to transcribe.", "recording");
            } else {
                mediaMessage(connection, "cancel");
            }
            break;
        case "transcribing":
            connection.recording = false;
            connection.transcribing = true;
            setVoiceState("Transcribing…", "transcribing");
            break;
        case "transcript": {
            connection.recording = false;
            connection.transcribing = false;
            const fullText = ((connection.transcript || "") + (event.text || "")).trim();
            connection.transcript = "";
            if (fullText) {
                const draft = byId("message-text");
                const isTaskCmd = fullText.startsWith("/") || !!command(fullText);
                if (!reviewDraftToggle.checked && !draft.value.trim() && !isTaskCmd) {
                    sendRoomMessage(fullText);
                } else {
                    draft.value += (draft.value.trim() ? "\n" : "") + fullText;
                    setVoiceState(
                        isTaskCmd
                            ? "Spoken task command held for review — tap Prepare task action."
                            : "Review the transcript before sending or preparing a task.",
                        "connected",
                    );
                }
            } else {
                setVoiceState(event.auto ? idleConnectedStatus() : "No speech was transcribed.", "connected");
            }
            drainSpeechQueue();
            break;
        }
        case "transcript_part":
            connection.transcript = (connection.transcript || "") + event.text;
            break;
        case "speaking":
            if (!isHandsFree()) clearMic(connection, false);
            connection.speaking = true;
            setVoiceState("Playing audio from the host.", "speaking");
            break;
        case "spoken":
            connection.speaking = false;
            setVoiceState(idleConnectedStatus(), "connected");
            drainSpeechQueue();
            break;
        case "error":
            if (!isHandsFree()) clearMic(connection, false);
            connection.recording = false;
            connection.transcribing = false;
            connection.speaking = false;
            setVoiceState(event.message, "idle");
            break;
    }
    voiceButtons();
}

function iceComplete(peer) {
    if (peer.iceGatheringState === "complete") return Promise.resolve();
    return new Promise((resolve, reject) => {
        const deadline = setTimeout(() => {
            peer.removeEventListener("icegatheringstatechange", changed);
            reject(new Error("Chrome did not gather a network candidate."));
        }, 5000);
        function changed() {
            if (peer.iceGatheringState !== "complete") return;
            clearTimeout(deadline);
            peer.removeEventListener("icegatheringstatechange", changed);
            resolve();
        }
        peer.addEventListener("icegatheringstatechange", changed);
    });
}

async function connectVoice() {
    if (voice || !room.value) return;
    if (!navigator.mediaDevices?.getUserMedia || !window.RTCPeerConnection) {
        setVoiceState("Open the paired HTTPS URL in Chrome to use the microphone.", "idle");
        return;
    }
    wantVoice = true;
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
    const sequence = ++voiceSequence;
    const connection = {room: room.value, pending: false, recording: false, speaking: false, transcribing: false, transcript: ""};
    voice = connection;
    voiceButtons();
    setVoiceState("Connecting voice…", "connecting");
    try {
        const rawMic = rawMicToggle ? rawMicToggle.checked : true;
        const stream = await navigator.mediaDevices.getUserMedia({video: false, audio: {
            echoCancellation: !rawMic,
            noiseSuppression: !rawMic,
            autoGainControl: true,
            channelCount: 1,
        }});
        connection.track = stream.getAudioTracks()[0];
        connection.track.enabled = isHandsFree() && !voiceMuted;
        if (sequence !== voiceSequence) {
            connection.track.stop();
            return;
        }
        const peer = new RTCPeerConnection({iceServers: [], bundlePolicy: "max-bundle"});
        connection.peer = peer;
        peer.ontrack = event => {
            audio.srcObject = new MediaStream([event.track]);
            audio.play().catch(() => {
                if (voice === connection) setVoiceState("Tap a Read aloud button once to unlock speaker playback.", "connected");
            });
        };
        peer.onconnectionstatechange = () => {
            if (voice === connection && ["failed", "closed"].includes(peer.connectionState)) {
                closeVoice("The Tailnet media connection ended. Reconnecting…");
            }
        };
        peer.addTransceiver(connection.track, {direction: "sendrecv", streams: [stream]});
        const channel = peer.createDataChannel("coord-voice");
        connection.channel = channel;
        channel.onopen = () => {
            if (voice !== connection) return;
            acquireWakeLock();
            syncMediaSession();
            if (isHandsFree()) {
                connection.track.enabled = !voiceMuted;
                mediaMessage(connection, "handsfree", {enabled: true});
                mediaMessage(connection, "mute", {muted: voiceMuted});
            }
            setVoiceState(idleConnectedStatus(), "connected");
            voiceButtons();
            watchChat();
        };
        channel.onclose = () => {
            if (voice === connection) closeVoice("The Tailnet media connection ended.");
        };
        channel.onmessage = event => voiceMessage(connection, event.data);
        await peer.setLocalDescription(await peer.createOffer());
        await iceComplete(peer);
        const answer = await call("voice", {action: "offer", room: connection.room, sdp: peer.localDescription.sdp});
        connection.call = answer.call;
        if (sequence !== voiceSequence) {
            call("voice", {action: "close", room: connection.room, call: connection.call}).catch(() => {});
            return;
        }
        await peer.setRemoteDescription({type: answer.type, sdp: answer.sdp});
        setTimeout(() => {
            if (voice === connection && channel.readyState !== "open") {
                closeVoice("The call could not reach the owning host over Tailnet UDP.");
            }
        }, 12000);
    } catch (error) {
        if (voice === connection) closeVoice(error.message || "Voice connection failed.", {userInitiated: true});
    }
}

function beginTalk() {
    if (!voice || talk.disabled || voice.pending || voice.recording) return;
    voice.transcript = "";
    voice.pending = mediaMessage(voice, "begin");
    if (voice.pending) setVoiceState("Opening the microphone…", "recording");
}

function speak(text) {
    if (!voice || voice.speaking || voice.pending || voice.recording || voice.transcribing || !text.trim()) return;
    audio.play().catch(() => {});
    const characters = Array.from(text);
    for (let offset = 0; offset < characters.length; offset += 500) {
        const type = offset + 500 < characters.length ? "speak_part" : "speak";
        if (!mediaMessage(voice, type, {text: characters.slice(offset, offset + 500).join("")})) return;
    }
    voice.speaking = true;
    setVoiceState("Preparing to read aloud…", "speaking");
    voiceButtons();
}

talk.addEventListener("pointerdown", event => {
    if (event.button !== 0 || isHandsFree()) return;
    event.preventDefault();
    try { talk.setPointerCapture(event.pointerId); } catch {}
    beginTalk();
});
for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) {
    talk.addEventListener(name, () => {
        if (!isHandsFree()) clearMic(voice, name === "pointerup");
    });
}
talk.addEventListener("contextmenu", event => event.preventDefault());
talk.addEventListener("keydown", event => {
    if (isHandsFree() || ![" ", "Enter"].includes(event.key)) return;
    event.preventDefault();
    if (!event.repeat) beginTalk();
});
talk.addEventListener("keyup", event => {
    if (!isHandsFree() && [" ", "Enter"].includes(event.key)) {
        event.preventDefault();
        clearMic(voice, true);
    }
});
window.addEventListener("blur", () => { if (!isHandsFree()) clearMic(voice, false); });
document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
        if (!isHandsFree()) clearMic(voice, false);
        if (!voice) stopChatWatch();
    } else {
        if (voice) acquireWakeLock();
        else if (wantVoice) connectVoice();
        refreshChat();
    }
});
window.addEventListener("online", () => {
    if (wantVoice && !voice && !document.hidden) connectVoice();
});
window.addEventListener("pagehide", () => {
    closeVoice("Voice disconnected.", {userInitiated: true});
    stopChatWatch();
});

byId("connect-voice").addEventListener("click", connectVoice);
byId("close-voice").addEventListener("click", () => closeVoice("Voice disconnected.", {userInitiated: true}));
muteVoiceBtn.addEventListener("click", toggleMute);
stopVoiceBtn.addEventListener("click", stopSpeaking);
byId("speak-output").addEventListener("click", () => speak(byId("output").textContent));

function chatRow(message) {
    const isOperator = message.sender_kind === "operator";
    const row = document.createElement("li");
    row.className = isOperator ? "msg-operator" : "msg-agent";
    const meta = document.createElement("div");
    meta.className = "msg-meta";
    const label = document.createElement("strong");
    label.textContent = isOperator ? "operator"
        : (message.sender_agent_name || message.sender_kind || "Unknown sender") + " (untrusted)";
    const play = document.createElement("button");
    play.type = "button";
    play.className = "btn-speak";
    play.textContent = "Read aloud";
    const body = document.createElement("p");
    body.textContent = message.body;
    play.addEventListener("click", () => {
        if (!voice) setVoiceState("Connect voice to play the message.", "idle");
        else speak(body.textContent);
    });
    meta.append(label, play);
    row.append(meta, body);
    return row;
}

function appendNewMessages(page, live = false) {
    const list = byId("messages");
    const nearBottom = (window.innerHeight + window.scrollY) >= (document.documentElement.scrollHeight - 120);
    const incoming = page.messages.filter(message => cursor === null || message.sequence > cursor);
    list.append(...incoming.map(chatRow));
    if (incoming.length && (nearBottom || live) && !byId("panel-chat").hidden) {
        window.scrollTo({top: document.documentElement.scrollHeight, behavior: live ? "smooth" : "auto"});
    }
    if (cursor === null || page.next_cursor > cursor) cursor = page.next_cursor;
    if (live && autoSpeakToggle.checked && voice?.channel?.readyState === "open") {
        for (const msg of incoming) {
            if (msg.sender_kind !== "operator" && msg.body) {
                enqueueSpeech(msg.body);
            }
        }
    }
}

function stopChatWatch() {
    chatWatch?.abort();
    chatWatch = null;
}

async function watchChat() {
    if (chatWatch || cursor === null || (document.hidden && !voice)) return;
    const controller = new AbortController();
    chatWatch = controller;
    try {
        while (!controller.signal.aborted) {
            try {
                const page = await call("history", {room: room.value, since: cursor, wait: true}, controller.signal);
                if (!controller.signal.aborted) appendNewMessages(page, true);
            } catch (error) {
                if (controller.signal.aborted) return;
                setVoiceState(error.message || "Room chat is unavailable.", "idle");
                if (error.status === 401 || error.status === 403 || error.status === 404) return;
                await new Promise(resolve => setTimeout(resolve, 2000));
            }
        }
    } finally {
        if (chatWatch === controller) chatWatch = null;
    }
}

async function refreshChat(earlier = false) {
    if (!room.value) return;
    if (chatBusy) {
        if (!earlier) chatPending = true;
        return;
    }
    if (earlier && olderCursor === null) return;
    const sequence = chatSequence;
    const name = room.value;
    chatBusy = true;
    chatPending = false;
    const older = byId("older-messages");
    older.disabled = true;
    try {
        const list = byId("messages");
        if (earlier) {
            const page = await call("history", {room: name, before: olderCursor});
            if (sequence !== chatSequence) return;
            const priorHeight = document.documentElement.scrollHeight;
            list.prepend(...page.messages.map(chatRow));
            window.scrollBy(0, document.documentElement.scrollHeight - priorHeight);
            olderCursor = page.older ?? null;
        } else {
            const wasEmpty = cursor === null;
            let more;
            do {
                const page = await call("history", {room: name, since: cursor});
                if (sequence !== chatSequence) return;
                if (cursor === null) olderCursor = page.older ?? null;
                more = page.has_more && page.next_cursor > cursor;
                appendNewMessages(page, !wasEmpty);
            } while (more);
        }
        older.hidden = olderCursor === null;
    } catch (error) {
        setVoiceState(error.message || "Room chat is unavailable.", "idle");
    } finally {
        chatBusy = false;
        older.disabled = false;
        if (sequence !== chatSequence || chatPending) {
            chatPending = false;
            refreshChat();
        } else {
            watchChat();
        }
    }
}

document.addEventListener("coord-ready", () => refreshChat());
byId("refresh-chat").addEventListener("click", () => refreshChat());
byId("older-messages").addEventListener("click", () => refreshChat(true));
byId("message").addEventListener("submit", async event => {
    event.preventDefault();
    await sendRoomMessage(byId("message-text").value);
});

function command(text) {
    const normalized = text.trim().replace(/^\//, "");
    const assign = /^(?:assign to|task for) (.+?)[\s.,;:]+title[\s.,;:]+(.+?)[\s.,;:]+details[\s.,;:]+([\s\S]+)$/i.exec(normalized);
    if (assign) return {action: "assign", member: assign[1], title: assign[2], details: assign[3]};
    const reassign = /^reassign to (.+?)\.?$/i.exec(normalized);
    if (reassign) return {action: "reassign", member: reassign[1], reason: ""};
    const decide = /^(accept|reject|continue|cancel)\b[\s:,.]*(.*)$/i.exec(normalized);
    return decide ? {action: decide[1].toLowerCase(), reason: decide[2]} : null;
}

function named(name, select) {
    const normalized = name.trim().toLowerCase();
    const matches = view?.members.filter(entry => entry.name.toLowerCase() === normalized) || [];
    if (matches.length !== 1) {
        setVoiceState("Choose a member from the room list before confirming.", "idle");
        return false;
    }
    select.value = matches[0].id;
    return true;
}

byId("prepare-command").addEventListener("click", () => {
    const draft = command(byId("message-text").value);
    if (!draft) {
        setVoiceState("Choose a task command or send the text as a room message.", "idle");
        return;
    }
    activateTab("work");
    if (draft.action === "assign") {
        byId("assign").open = true;
        byId("title").value = draft.title;
        byId("details").value = draft.details;
        if (!named(draft.member, byId("member"))) byId("member").value = "";
        byId("member").focus();
    } else {
        const choice = byId("decision");
        if (!selected || byId("review").hidden) {
            setVoiceState("Open the Work item, then prepare the command again.", "idle");
            return;
        }
        if ([...choice.options].some(option => option.value === draft.action && option.disabled)) {
            setVoiceState("That decision is unavailable for the selected Work.", "idle");
            return;
        }
        choice.value = draft.action;
        byId("reason").value = draft.reason;
        reassignFields();
        if (draft.action === "reassign") {
            if (!named(draft.member, byId("new-member"))) byId("new-member").value = "";
            byId("new-member").focus();
        } else {
            byId("reason").focus();
        }
    }
    setVoiceState("Review the filled form and confirm the task action there.", "idle");
});

byId("draft-details").addEventListener("click", () => {
    activateTab("work");
    byId("assign").open = true;
    byId("details").value = byId("message-text").value;
    byId("details").focus();
    setVoiceState("Choose a member and title, then review the details before assigning.", "idle");
});

room.addEventListener("change", () => {
    closeVoice("Connect voice to use it in this room.", {userInitiated: true});
    stopChatWatch();
    chatSequence++;
    cursor = null;
    olderCursor = null;
    byId("older-messages").hidden = true;
    byId("messages").replaceChildren();
    byId("message-text").value = "";
    refreshChat();
});

setInterval(async () => {
    const connection = voice;
    if (connection?.call) {
        try {
            await call("voice", {action: "renew", room: connection.room, call: connection.call});
        } catch (error) {
            if (voice === connection && [401, 403, 409].includes(error.status)) {
                closeVoice(error.message || "The host ended the voice call.", {userInitiated: true});
            }
        }
    }
}, 8000);
