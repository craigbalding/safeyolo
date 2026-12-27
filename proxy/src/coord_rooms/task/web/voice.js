"use strict";

const voiceStatus = byId("voice-status");
const talk = byId("talk");
const audio = byId("audio");
const chat = byId("chat");
const autoSpeakToggle = byId("auto-speak");
const autoSendToggle = byId("auto-send");
const stopVoiceBtn = byId("stop-voice");

let voice = null;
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
let pressStart = 0;
let latchedMic = false;

function setVoiceState(message, state = "idle") {
    voiceStatus.textContent = message;
    voiceStatus.dataset.state = state;
}

function loadVoicePrefs() {
    try {
        const saved = JSON.parse(localStorage.getItem("safeyolo.coord.voice_prefs") || "{}");
        if (typeof saved.autoSpeak === "boolean") autoSpeakToggle.checked = saved.autoSpeak;
        if (typeof saved.autoSend === "boolean") autoSendToggle.checked = saved.autoSend;
    } catch {}
}

function saveVoicePrefs() {
    try {
        localStorage.setItem("safeyolo.coord.voice_prefs", JSON.stringify({
            autoSpeak: autoSpeakToggle.checked,
            autoSend: autoSendToggle.checked,
        }));
    } catch {}
}

loadVoicePrefs();
autoSpeakToggle.addEventListener("change", saveVoicePrefs);
autoSendToggle.addEventListener("change", saveVoicePrefs);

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
    stopVoiceBtn.hidden = !(connected && (voice.speaking || speechQueue.length > 0));
    talk.disabled = !connected || voice.speaking || voice.transcribing;
    talk.dataset.recording = voice?.recording ? "true" : "false";
}

function clearMic(connection, finish) {
    if (!connection?.pending && !connection?.recording) return;
    const commit = finish && connection.recording;
    connection.pending = false;
    connection.recording = false;
    latchedMic = false;
    connection.track.enabled = false;
    connection.transcribing = commit;
    mediaMessage(connection, commit ? "finish" : "cancel");
    talk.textContent = "Hold to talk";
    if (commit) setVoiceState("Transcribing on the host…", "transcribing");
    voiceButtons();
}

function closeVoice(message = "Voice disconnected.") {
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
    if (voice) {
        mediaMessage(voice, "stop_speaking");
        voice.speaking = false;
        setVoiceState("Voice is connected.", "connected");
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
        setVoiceState("Message sent.", voice?.channel?.readyState === "open" ? "connected" : "idle");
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

function voiceMessage(connection, raw) {
    if (voice !== connection) return;
    const event = JSON.parse(raw);
    switch (event.type) {
        case "recording":
            if (connection.pending) {
                connection.recording = true;
                connection.track.enabled = true;
                talk.textContent = latchedMic ? "Recording… tap to stop" : "Recording…";
                setVoiceState(latchedMic ? "Speak now, then tap to finish." : "Release to transcribe.", "recording");
            } else {
                mediaMessage(connection, "cancel");
            }
            break;
        case "transcript": {
            connection.transcribing = false;
            const fullText = (connection.transcript || "") + (event.text || "");
            if (fullText.trim()) {
                const draft = byId("message-text");
                if (autoSendToggle.checked && !draft.value.trim() && !command(fullText) && !fullText.trim().startsWith("/")) {
                    sendRoomMessage(fullText);
                } else {
                    draft.value += (draft.value.trim() ? "\n" : "") + fullText;
                    setVoiceState("Review the transcript before sending or preparing a task.", "connected");
                }
            } else {
                setVoiceState("No speech was transcribed.", "connected");
            }
            drainSpeechQueue();
            break;
        }
        case "transcript_part":
            connection.transcript += event.text;
            break;
        case "speaking":
            clearMic(connection, false);
            connection.speaking = true;
            setVoiceState("Playing audio from the host.", "speaking");
            break;
        case "spoken":
            connection.speaking = false;
            setVoiceState("Voice is connected.", "connected");
            drainSpeechQueue();
            break;
        case "error":
            clearMic(connection, false);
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
    const sequence = ++voiceSequence;
    const connection = {room: room.value, pending: false, recording: false, speaking: false};
    voice = connection;
    voiceButtons();
    setVoiceState("Connecting voice…", "connecting");
    try {
        const stream = await navigator.mediaDevices.getUserMedia({video: false, audio: {
            echoCancellation: true, noiseSuppression: true, autoGainControl: true,
        }});
        connection.track = stream.getAudioTracks()[0];
        connection.track.enabled = false;
        if (sequence !== voiceSequence) {
            connection.track.stop();
            return;
        }
        const peer = new RTCPeerConnection({iceServers: [], bundlePolicy: "max-bundle"});
        connection.peer = peer;
        peer.ontrack = event => {
            audio.srcObject = new MediaStream([event.track]);
            audio.play().catch(() => {
                if (voice === connection) setVoiceState("Tap a Read aloud button to start speaker playback.", "connected");
            });
        };
        peer.onconnectionstatechange = () => {
            if (voice === connection && ["failed", "closed"].includes(peer.connectionState)) {
                closeVoice("The Tailnet media connection ended.");
            }
        };
        peer.addTransceiver(connection.track, {direction: "sendrecv", streams: [stream]});
        const channel = peer.createDataChannel("coord-voice");
        connection.channel = channel;
        channel.onopen = () => {
            if (voice !== connection) return;
            acquireWakeLock();
            setVoiceState("Voice is connected. Hold to talk.", "connected");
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
        if (voice === connection) closeVoice(error.message || "Voice connection failed.");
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
    if (event.button !== 0) return;
    event.preventDefault();
    if (voice && (voice.recording || voice.pending) && latchedMic) {
        clearMic(voice, true);
        return;
    }
    pressStart = performance.now();
    latchedMic = false;
    try { talk.setPointerCapture(event.pointerId); } catch {}
    beginTalk();
});
talk.addEventListener("pointerup", () => {
    if (!voice || (!voice.pending && !voice.recording)) return;
    if (latchedMic) return;
    if (performance.now() - pressStart < 350) {
        latchedMic = true;
        if (voice.recording) {
            talk.textContent = "Recording… tap to stop";
            setVoiceState("Speak now, then tap to finish.", "recording");
        }
        return;
    }
    clearMic(voice, true);
});
for (const name of ["pointercancel", "lostpointercapture"]) {
    talk.addEventListener(name, () => {
        if (!latchedMic) clearMic(voice, false);
    });
}
talk.addEventListener("contextmenu", event => event.preventDefault());
talk.addEventListener("keydown", event => {
    if (![" ", "Enter"].includes(event.key)) return;
    event.preventDefault();
    if (!event.repeat) beginTalk();
});
talk.addEventListener("keyup", event => {
    if ([" ", "Enter"].includes(event.key)) {
        event.preventDefault();
        clearMic(voice, true);
    }
});
window.addEventListener("blur", () => clearMic(voice, false));
document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
        clearMic(voice, false);
        if (!voice) stopChatWatch();
    } else {
        if (voice) acquireWakeLock();
        refreshChat();
    }
});
window.addEventListener("pagehide", () => {
    closeVoice();
    stopChatWatch();
});

byId("connect-voice").addEventListener("click", connectVoice);
byId("close-voice").addEventListener("click", () => closeVoice());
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
    const atEnd = list.scrollHeight - list.scrollTop <= list.clientHeight + 24;
    const incoming = page.messages.filter(message => cursor === null || message.sequence > cursor);
    list.append(...incoming.map(chatRow));
    if (atEnd || live) list.scrollTop = list.scrollHeight;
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
            const originalHeight = list.scrollHeight;
            list.prepend(...page.messages.map(chatRow));
            list.scrollTop += list.scrollHeight - originalHeight;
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
    byId("assign").open = true;
    byId("details").value = byId("message-text").value;
    byId("details").focus();
    setVoiceState("Choose a member and title, then review the details before assigning.", "idle");
});

room.addEventListener("change", () => {
    closeVoice("Connect voice to use it in this room.");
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
                closeVoice(error.message || "The host ended the voice call.");
            }
        }
    }
}, 8000);
