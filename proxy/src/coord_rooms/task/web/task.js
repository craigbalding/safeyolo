"use strict";

const byId = id => document.getElementById(id);
const status = byId("status");
const room = byId("room");
const recoveryKey = "safeyolo.coord.pending";
let selected = null;
let view = null;
let viewSequence = 0;
let readSequence = 0;
let sending = false;
let ready = false;
let previous = new Map();
let workPages = null;
let nextWorkPage = null;
let workPageSequence = 0;

function activateTab(name) {
    for (const key of ["chat", "work", "notices"]) {
        const active = key === name;
        const tab = byId("tab-" + key);
        const panel = byId("panel-" + key);
        if (tab) {
            tab.classList.toggle("is-active", active);
            tab.setAttribute("aria-selected", active ? "true" : "false");
        }
        if (panel) panel.hidden = !active;
    }
}

for (const key of ["chat", "work", "notices"]) {
    byId("tab-" + key)?.addEventListener("click", () => activateTab(key));
}

async function call(route, value = {}, signal) {
    const response = await fetch("api/" + route, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(value),
        cache: "no-store",
        redirect: "error",
        signal,
    });
    const data = await response.json();
    if (!response.ok) {
        const error = new Error(data.error || "The host could not complete the request.");
        error.status = response.status;
        throw error;
    }
    return data;
}

function report(error) {
    status.textContent = error.message || "The host is unavailable.";
}

function choices(element, entries, value, label, placeholder) {
    const last = element.value;
    const options = entries.map(entry => new Option(label(entry), value(entry)));
    if (placeholder) options.unshift(new Option(placeholder, ""));
    element.replaceChildren(...options);
    if (entries.some(entry => value(entry) === last)) element.value = last;
}

function member(select) {
    return view?.members.find(entry => entry.id === select.value);
}

function nameFor(id) {
    return view?.members.find(entry => entry.id === id)?.name || id || "Unassigned";
}

function stored(key, fallback) {
    try { return JSON.parse(localStorage.getItem(key)) ?? fallback; }
    catch { return fallback; }
}

function preferences() {
    return stored("safeyolo.coord.notices." + room.value, {mode: "operator", muted: []});
}

function showPreferences(prefs) {
    byId("notice-type").value = prefs.mode;
    byId("notice-toggle").textContent = prefs.muted.includes(byId("notice-member").value)
        ? "Subscribe to member" : "Mute member";
    byId("notice-toggle").disabled = !byId("notice-member").value;
}

function savePreferences(prefs) {
    localStorage.setItem("safeyolo.coord.notices." + room.value, JSON.stringify(prefs));
    showPreferences(prefs);
}

function notices(next, name) {
    const prefs = preferences();
    const seen = previous.get(name);
    const list = byId("notices");
    if (seen && prefs.mode !== "off") {
        for (const work of next.work) {
            if (prefs.mode === "operator" && work.operator_task !== true) continue;
            const key = work.work_id;
            const prior = seen.get(key);
            const agent = work.output?.producer?.id || work.claim_agent_id || work.assignee?.id;
            if (prior === work.version || prefs.muted.includes(agent)) continue;
            const entry = document.createElement("li");
            entry.textContent = work.title + " · " + (work.output ? "Output available" : work.state);
            list.prepend(entry);
        }
    }
    previous.set(name, new Map(next.work.map(work => [work.work_id, work.version])));
}

async function refresh() {
    const name = room.value;
    if (!name) return;
    const sequence = ++viewSequence;
    const next = await call("room", {room: name});
    if (sequence !== viewSequence || name !== room.value) return;
    view = next;
    for (const id of ["member", "new-member", "notice-member"]) {
        choices(byId(id), view.members, entry => entry.id, entry => entry.name, "Select a member");
    }
    byId("member").disabled = !view.members.length;
    if (!workPages) showRecentWork();
    notices(next, name);
    showPreferences(preferences());
}

function formatWorkStart(ms) {
    if (!Number.isFinite(ms) || ms <= 0) return "";
    const date = new Date(ms);
    if (Number.isNaN(date.getTime())) return "";
    const now = new Date();
    const hm = date.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", hour12: false});
    const sameDay = (a, b) =>
        a.getFullYear() === b.getFullYear() &&
        a.getMonth() === b.getMonth() &&
        a.getDate() === b.getDate();
    if (sameDay(date, now)) return hm;
    const yesterday = new Date(now);
    yesterday.setDate(now.getDate() - 1);
    if (sameDay(date, yesterday)) return "Yesterday " + hm;
    const day = date.toLocaleDateString([], {month: "short", day: "numeric"});
    return day + ", " + hm;
}

function formatWorkDuration(ms) {
    if (!Number.isFinite(ms) || ms < 0) return "";
    if (ms < 1000) return "<1s";
    const totalSec = Math.round(ms / 1000);
    if (totalSec < 60) return totalSec + "s";
    const totalMin = Math.floor(totalSec / 60);
    const sec = totalSec % 60;
    if (totalMin < 60) return sec ? totalMin + "m " + sec + "s" : totalMin + "m";
    const hr = Math.floor(totalMin / 60);
    const min = totalMin % 60;
    return min ? hr + "h " + min + "m" : hr + "h";
}

function workTiming(work) {
    const claimed = Number.isFinite(work.claimed_at) && work.claimed_at > 0 ? work.claimed_at : null;
    const created = Number.isFinite(work.created_at) && work.created_at > 0 ? work.created_at : null;
    const updated = Number.isFinite(work.updated_at) && work.updated_at > 0 ? work.updated_at : null;
    const startMs = claimed ?? created;
    if (!startMs) return {text: "", title: ""};
    const startLabel = formatWorkStart(startMs);
    let durLabel = "";
    if (work.state === "done" || work.state === "cancelled") {
        const endMs = updated;
        if (endMs && endMs >= startMs) {
            durLabel = formatWorkDuration(endMs - startMs);
        } else if (endMs && created && endMs >= created) {
            durLabel = formatWorkDuration(endMs - created);
        }
    } else if (work.state === "claimed") {
        const elapsed = Date.now() - startMs;
        if (elapsed >= 0) durLabel = formatWorkDuration(elapsed) + " elapsed";
    }
    const text = durLabel ? startLabel + " · " + durLabel : startLabel;
    const title = new Date(startMs).toLocaleString();
    return {text, title};
}

function showWork(name, rows) {
    const ordered = [...rows];
    if (ordered.some(work => Number.isFinite(work.updated_at))) {
        ordered.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
    }
    const count = byId("work-count");
    if (count) count.textContent = ordered.length ? String(ordered.length) : "";
    byId("work").replaceChildren(...ordered.map(work => {
        const entry = document.createElement("li");
        const button = document.createElement("button");
        button.type = "button";
        const head = document.createElement("span");
        head.className = "work-row-head";
        const title = document.createElement("span");
        title.className = "work-row-title";
        title.textContent = work.title;
        const state = document.createElement("span");
        state.className = "work-row-state";
        state.textContent = work.state;
        head.append(title, state);
        button.append(head);
        const timing = workTiming(work);
        if (timing.text) {
            const meta = document.createElement("span");
            meta.className = "work-row-meta";
            meta.textContent = timing.text;
            if (timing.title) meta.title = timing.title;
            button.append(meta);
        }
        const summary = work.output?.summary || work.short_result || "";
        if (summary) {
            const sub = document.createElement("span");
            sub.className = "work-row-summary";
            sub.textContent = summary;
            button.append(sub);
        }
        button.setAttribute(
            "aria-label",
            work.title + " · " + work.state + (timing.text ? " · " + timing.text : ""),
        );
        const snapshot = {room: name, work_id: work.work_id, version: work.version};
        button.addEventListener("click", () => review(snapshot).catch(report));
        entry.append(button);
        return entry;
    }));
}

function showRecentWork() {
    workPages = null;
    for (const id of ["back-work", "next-work", "recent-work"]) byId(id).hidden = true;
    byId("browse-work").hidden = !view?.work_list_truncated;
    byId("list-info").hidden = true;
    showWork(room.value, view?.work ?? []);
}

async function showWorkPage(pages) {
    const name = room.value;
    const sequence = ++workPageSequence;
    const page = await call("work-list", {room: name, after: pages.at(-1)});
    if (sequence !== workPageSequence || name !== room.value) return;
    workPages = pages;
    nextWorkPage = page.next_after;
    showWork(name, page.work);
    byId("list-info").hidden = page.work.length > 0;
    byId("list-info").textContent = "No work on this page.";
    byId("browse-work").hidden = true;
    byId("recent-work").hidden = false;
    byId("back-work").hidden = pages.length === 1;
    byId("next-work").hidden = !nextWorkPage;
}

function reassignFields() {
    const reassigning = byId("decision").value === "reassign";
    byId("reassign").hidden = !reassigning;
    byId("reason-label").hidden = reassigning;
    byId("reason").required = !reassigning;
    byId("new-member").required = reassigning;
    byId("record-decision").textContent = reassigning ? "Confirm reassignment" : "Record decision";
}

function decodeDetails(record) {
    if (!record?.record_set_base64) return "";
    const bytes = Uint8Array.from(atob(record.record_set_base64), character => character.charCodeAt(0));
    const set = JSON.parse(new TextDecoder().decode(bytes));
    const data = set.records.find(entry => entry.id === record.reference.id)?.data;
    if (!data) return "";
    return (data.criteria || []).map(entry => entry.requirement).join("\n\n");
}

async function review(snapshot) {
    const sequence = ++readSequence;
    const data = await call("work", snapshot);
    if (sequence !== readSequence || room.value !== snapshot.room) return;
    selected = {room: snapshot.room, work: data.selection, artifact: data.artifact};
    byId("review").hidden = false;
    byId("review-title").textContent = data.title;
    byId("review-state").textContent = data.selection.state + " · " +
        nameFor(data.claim_agent_id || data.assignee?.id) +
        (data.acceptance_status?.state ? " · Acceptance: " + data.acceptance_status.state.replaceAll("_", " ") : "");
    byId("output-state").textContent = data.summary
        ? "Agent summary (untrusted) · " + nameFor(data.producer?.id) + (data.outcome ? " · " + data.outcome : "")
        : "No published summary.";
    byId("output").textContent = data.summary || "";
    byId("download").hidden = !data.artifact;
    const notes = decodeDetails(data.selected_context);
    byId("context").hidden = !notes;
    byId("details-view").textContent = notes;
    byId("refs").replaceChildren(...[data.target, ...(data.evidence_refs || [])].filter(Boolean).map(ref => {
        const item = document.createElement("li");
        item.textContent = ref;
        return item;
    }));
    const decision = byId("decision");
    decision.options[0].disabled = !data.can_decide;
    decision.options[1].disabled = !data.can_decide;
    decision.options[2].disabled = data.selection.state !== "done";
    decision.value = data.can_decide ? "accept" : (data.selection.state === "done" ? "continue" : "reassign");
    byId("claim-warning").textContent = data.selection.state === "claimed"
        ? "This changes the active claim. An existing command may still be running." : "";
    byId("reason").value = "";
    reassignFields();
    byId("review-title").focus();
}

function updateRecovery() {
    const pending = sessionStorage.getItem(recoveryKey);
    byId("retry").hidden = byId("dismiss").hidden = !pending;
    byId("retry").disabled = byId("dismiss").disabled = sending;
    for (const form of [byId("create"), byId("decide")]) {
        form.querySelector("button[type=submit]").disabled = !!pending;
    }
}

async function submit(pending) {
    if (sending) return;
    sending = true;
    updateRecovery();
    status.textContent = "Saving your change…";
    try {
        const result = await call("change", pending);
        sessionStorage.removeItem(recoveryKey);
        status.textContent = "Recorded Work " + result.work_id + " · Version " + result.version;
        if (pending.intent.action === "create") {
            byId("title").value = "";
            byId("details").value = "";
        } else if (selected?.work.work_id === pending.intent.work.work_id) {
            byId("review").hidden = true;
            selected = null;
        }
        await refresh().catch(report);
    } catch (error) {
        const work = pending.intent.work?.work_id;
        const subject = work ? "Work " + work : "Create operation " + pending.operation_id;
        const rejected = [400, 409, 413, 422].includes(error.status);
        if (rejected) sessionStorage.removeItem(recoveryKey);
        const guidance = error.status === 409
            ? " Refresh before preparing a new decision."
            : (rejected ? "" : " Your change is saved here. Use Retry saved operation when you can reconnect.");
        status.textContent = subject + ". " + error.message + guidance;
    } finally {
        sending = false;
        updateRecovery();
    }
}

function change(name, intent) {
    if (sessionStorage.getItem(recoveryKey)) return;
    const pending = {room: name, operation_id: crypto.randomUUID(), intent};
    sessionStorage.setItem(recoveryKey, JSON.stringify(pending));
    return submit(pending);
}

byId("create").addEventListener("submit", event => {
    event.preventDefault();
    const assignee = member(byId("member"));
    if (!assignee) {
        status.textContent = "Select a room member.";
        return;
    }
    change(room.value, {action: "create", member: assignee, title: byId("title").value,
        details: byId("details").value});
});
byId("decide").addEventListener("submit", event => {
    event.preventDefault();
    if (!selected || selected.room !== room.value) return;
    const decision = byId("decision").value;
    const reassign = decision === "reassign";
    change(selected.room, {action: "decide", decision, work: selected.work,
        reason: reassign ? "" : byId("reason").value,
        member: reassign ? member(byId("new-member")) : null,
        confirm_version: reassign ? selected.work.version : null});
});
byId("download").addEventListener("click", () => {
    if (!selected?.artifact) return;
    const bytes = Uint8Array.from(atob(selected.artifact), character => character.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = selected.work.work_id + "-output";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
});
byId("decision").addEventListener("change", reassignFields);
byId("retry").addEventListener("click", () => {
    const pending = sessionStorage.getItem(recoveryKey);
    if (pending) submit(JSON.parse(pending));
});
byId("dismiss").addEventListener("click", () => {
    if (window.confirm("Clear the saved request? Refresh Work before sending a replacement.")) {
        sessionStorage.removeItem(recoveryKey);
        updateRecovery();
        refresh().catch(report);
    }
});
room.addEventListener("change", () => {
    readSequence++;
    workPageSequence++;
    selected = null;
    view = null;
    byId("review").hidden = true;
    byId("notices").replaceChildren();
    showRecentWork();
    refresh().catch(report);
});
byId("refresh").addEventListener("click", () => {
    if (workPages) showWorkPage(workPages).catch(report);
    refresh().catch(report);
});
byId("browse-work").addEventListener("click", () => showWorkPage([null]).catch(report));
byId("recent-work").addEventListener("click", () => {
    workPageSequence++;
    showRecentWork();
});
byId("back-work").addEventListener("click", () => {
    if (workPages?.length > 1) showWorkPage(workPages.slice(0, -1)).catch(report);
});
byId("next-work").addEventListener("click", () => {
    if (workPages && nextWorkPage) showWorkPage([...workPages, nextWorkPage]).catch(report);
});
byId("notice-member").addEventListener("change", () => showPreferences(preferences()));
byId("notice-type").addEventListener("change", () => savePreferences({
    ...preferences(), mode: byId("notice-type").value,
}));
byId("notice-toggle").addEventListener("click", () => {
    const prefs = preferences();
    const id = byId("notice-member").value;
    prefs.muted = prefs.muted.includes(id) ? prefs.muted.filter(item => item !== id) : [...prefs.muted, id];
    savePreferences(prefs);
});

async function start() {
    const invite = location.hash.slice(1);
    if (invite) {
        await call("pair", {invite});
        history.replaceState(null, "", location.pathname + location.search);
    }
    const names = await call("rooms");
    choices(room, names, name => name, name => name);
    const linked = new URLSearchParams(location.search).get("room");
    if (names.includes(linked)) room.value = linked;
    byId("tasking").hidden = false;
    if (!names.length) status.textContent = "There are no Coord rooms.";
    updateRecovery();
    if (sessionStorage.getItem(recoveryKey)) status.textContent = "A saved operation is ready to retry.";
    await refresh();
    ready = true;
    document.dispatchEvent(new Event("coord-ready"));
}

start().catch(report);
window.addEventListener("hashchange", () => {
    if (location.hash) start().catch(report);
});
setInterval(() => {
    if (ready && !document.hidden && !sending) refresh().catch(report);
}, 15000);
