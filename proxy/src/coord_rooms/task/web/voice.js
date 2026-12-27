"use strict";

const voiceStatus = byId("voice-status");
const talk = byId("talk");
const audio = byId("audio");
const chat = byId("chat");
let voice = null;
let voiceSequence = 0;
let chatSequence = 0;
let cursor = null;
let olderCursor = null;
let chatBusy = false;
let sendingChat = false;
let chatWatch = null;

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
    talk.disabled = !connected || voice.speaking || voice.transcribing;
}

function clearMic(connection, finish) {
    if (!connection?.pending && !connection?.recording) return;
    const commit = finish && connection.recording;
    connection.pending = false;
    connection.recording = false;
    connection.track.enabled = false;
    connection.transcribing = commit;
    mediaMessage(connection, commit ? "finish" : "cancel");
    talk.textContent = "Hold to talk";
    if (commit) voiceStatus.textContent = "Transcribing on the host…";
    voiceButtons();
}

function closeVoice(message = "Voice disconnected.") {
    voiceSequence++;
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
    voiceStatus.textContent = message;
    voiceButtons();
}

function voiceMessage(connection, raw) {
    if (voice !== connection) return;
    const event = JSON.parse(raw);
    switch (event.type) {
        case "recording":
            if (connection.pending) {
                connection.recording = true;
                connection.track.enabled = true;
                talk.textContent = "Recording…";
                voiceStatus.textContent = "Release to transcribe.";
            } else {
                mediaMessage(connection, "cancel");
            }
            break;
        case "transcript":
            connection.transcribing = false;
            if (connection.transcript || event.text) {
                const draft = byId("message-text");
                draft.value += (draft.value.trim() ? "\n" : "") + connection.transcript + event.text;
                voiceStatus.textContent = "Review the transcript before sending or preparing a task.";
            } else {
                voiceStatus.textContent = "No speech was transcribed.";
            }
            break;
        case "transcript_part":
            connection.transcript += event.text;
            break;
        case "speaking":
            clearMic(connection, false);
            connection.speaking = true;
            voiceStatus.textContent = "Playing audio from the host.";
            break;
        case "spoken":
            connection.speaking = false;
            voiceStatus.textContent = "Voice is connected.";
            break;
        case "error":
            clearMic(connection, false);
            connection.transcribing = false;
            connection.speaking = false;
            voiceStatus.textContent = event.message;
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
        voiceStatus.textContent = "Open the paired HTTPS URL in Chrome to use the microphone.";
        return;
    }
    const sequence = ++voiceSequence;
    const connection = {room: room.value, pending: false, recording: false, speaking: false};
    voice = connection;
    voiceButtons();
    voiceStatus.textContent = "Connecting voice…";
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
                if (voice === connection) voiceStatus.textContent = "Tap a Read aloud button to start speaker playback.";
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
            voiceStatus.textContent = "Voice is connected. Hold to talk.";
            voiceButtons();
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
    if (voice.pending) voiceStatus.textContent = "Opening the microphone…";
}

function speak(text) {
    if (!voice || voice.speaking || voice.pending || voice.recording || voice.transcribing || !text.trim()) return;
    audio.play().catch(() => {});
    // Keep individual channel messages small. The host joins them before
    // stripping markup, so formatting can span a message boundary.
    const characters = Array.from(text);
    for (let offset = 0; offset < characters.length; offset += 500) {
        const type = offset + 500 < characters.length ? "speak_part" : "speak";
        if (!mediaMessage(voice, type, {text: characters.slice(offset, offset + 500).join("")})) return;
    }
    voice.speaking = true;
    voiceStatus.textContent = "Preparing to read aloud…";
    voiceButtons();
}

talk.addEventListener("pointerdown", event => {
    if (event.button !== 0) return;
    event.preventDefault();
    talk.setPointerCapture(event.pointerId);
    beginTalk();
});
for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) {
    talk.addEventListener(name, () => clearMic(voice, name === "pointerup"));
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
        stopChatWatch();
    } else {
        refreshChat();
    }
});
window.addEventListener("pagehide", () => {
    closeVoice();
    stopChatWatch();
});
if (new URLSearchParams(location.search).get("voice") === "1") chat.open = true;
byId("connect-voice").addEventListener("click", connectVoice);
byId("close-voice").addEventListener("click", () => closeVoice());
byId("speak-output").addEventListener("click", () => speak(byId("output").textContent));

function chatRow(message) {
    const row = document.createElement("li");
    const label = document.createElement("strong");
    label.textContent = message.sender_kind === "operator" ? "operator"
        : (message.sender_agent_name || message.sender_kind || "Unknown sender") + " (untrusted)";
    const body = document.createElement("p");
    body.textContent = message.body;
    const play = document.createElement("button");
    play.type = "button";
    play.textContent = "Read aloud";
    play.addEventListener("click", () => {
        if (!voice) voiceStatus.textContent = "Connect voice to play the message.";
        else speak(body.textContent);
    });
    row.append(label, body, play);
    return row;
}

function appendNewMessages(page) {
    const list = byId("messages");
    const atEnd = list.scrollHeight - list.scrollTop <= list.clientHeight + 8;
    const incoming = page.messages.filter(message => cursor === null || message.sequence > cursor);
    list.append(...incoming.map(chatRow));
    if (atEnd) list.scrollTop = list.scrollHeight;
    if (cursor === null || page.next_cursor > cursor) cursor = page.next_cursor;
}

function stopChatWatch() {
    chatWatch?.abort();
    chatWatch = null;
}

async function watchChat() {
    if (chatWatch || cursor === null || !chat.open || document.hidden) return;
    const controller = new AbortController();
    chatWatch = controller;
    try {
        while (!controller.signal.aborted) {
            try {
                const page = await call("history", {room: room.value, since: cursor, wait: true}, controller.signal);
                if (!controller.signal.aborted) appendNewMessages(page);
            } catch (error) {
                if (controller.signal.aborted) return;
                voiceStatus.textContent = error.message || "Room chat is unavailable.";
                if (error.status === 401 || error.status === 403 || error.status === 404) return;
                await new Promise(resolve => setTimeout(resolve, 2000));
            }
        }
    } finally {
        if (chatWatch === controller) chatWatch = null;
    }
}

async function refreshChat(earlier = false) {
    if (chatBusy || !room.value || !chat.open) return;
    if (earlier && olderCursor === null) return;
    const sequence = chatSequence;
    const name = room.value;
    chatBusy = true;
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
            let more;
            do {
                const page = await call("history", {room: name, since: cursor});
                if (sequence !== chatSequence) return;
                if (cursor === null) olderCursor = page.older ?? null;
                more = page.has_more && page.next_cursor > cursor;
                appendNewMessages(page);
            } while (more);
        }
        older.hidden = olderCursor === null;
    } catch (error) {
        voiceStatus.textContent = error.message || "Room chat is unavailable.";
    } finally {
        chatBusy = false;
        older.disabled = false;
        if (sequence !== chatSequence) refreshChat();
        else watchChat();
    }
}

chat.addEventListener("toggle", () => {
    if (chat.open) refreshChat();
    else stopChatWatch();
});
document.addEventListener("coord-ready", () => refreshChat());
byId("refresh-chat").addEventListener("click", () => refreshChat());
byId("older-messages").addEventListener("click", () => refreshChat(true));
byId("message").addEventListener("submit", async event => {
    event.preventDefault();
    if (sendingChat || !room.value) return;
    const text = byId("message-text").value;
    if (!text.trim()) return;
    if (text.trim().startsWith("/") && command(text)) {
        voiceStatus.textContent = "Use Prepare task action to review and confirm this command.";
        return;
    }
    sendingChat = true;
    try {
        await call("message", {room: room.value, text});
        byId("message-text").value = "";
        voiceStatus.textContent = "Message sent.";
        await refreshChat();
    } catch (error) {
        voiceStatus.textContent = (error.message || "Message delivery is unknown.") +
            " Check room chat before sending again.";
    } finally {
        sendingChat = false;
    }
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
        voiceStatus.textContent = "Choose a member from the room list before confirming.";
        return false;
    }
    select.value = matches[0].id;
    return true;
}

byId("prepare-command").addEventListener("click", () => {
    const draft = command(byId("message-text").value);
    if (!draft) {
        voiceStatus.textContent = "Choose a task command or send the text as a room message.";
        return;
    }
    if (draft.action === "assign") {
        byId("title").value = draft.title;
        byId("details").value = draft.details;
        if (!named(draft.member, byId("member"))) byId("member").value = "";
        byId("member").focus();
    } else {
        const choice = byId("decision");
        if (!selected || byId("review").hidden) {
            voiceStatus.textContent = "Open the Work item, then prepare the command again.";
            return;
        }
        if ([...choice.options].some(option => option.value === draft.action && option.disabled)) {
            voiceStatus.textContent = "That decision is unavailable for the selected Work.";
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
    voiceStatus.textContent = "Review the filled form and confirm the task action there.";
});

byId("draft-details").addEventListener("click", () => {
    byId("details").value = byId("message-text").value;
    byId("details").focus();
    voiceStatus.textContent = "Choose a member and title, then review the details before assigning.";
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
