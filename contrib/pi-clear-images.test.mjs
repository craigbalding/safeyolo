// Run with Node >= 22.19.0:
// node --experimental-strip-types --test contrib/pi-clear-images.test.mjs
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, beforeEach, test } from "node:test";

const previousHome = process.env.HOME;
const home = mkdtempSync(join(tmpdir(), "pi-images-test-"));
process.env.HOME = home;
const { default: clearImages } = await import("./pi-clear-images.ts");
const agentDir = join(home, ".pi", "agent");
const settings = join(agentDir, "clear-images.json");

after(() => {
    if (previousHome === undefined) delete process.env.HOME;
    else process.env.HOME = previousHome;
    rmSync(home, { recursive: true, force: true });
});
beforeEach(() => {
    rmSync(agentDir, { recursive: true, force: true });
    mkdirSync(agentDir, { recursive: true });
});

const image = (data) => ({ type: "image", mimeType: "image/png", data });
const text = (value) => ({ type: "text", text: value });
const message = (timestamp, ...content) => ({ role: "user", timestamp, content });
const images = (messages) => messages.flatMap(m => Array.isArray(m.content) ? m.content : [])
    .filter(c => c.type === "image").map(c => c.data);

function session(messages = [], branch = []) {
    const events = new Map();
    const notices = [];
    const statuses = new Map();
    let command;
    const ctx = {
        hasUI: true,
        isIdle: () => true,
        sessionManager: {
            getBranch: () => branch.slice(),
            buildSessionProjection: () => ({ messages }),
        },
        ui: {
            notify: (message, level) => notices.push({ message, level }),
            setStatus: (key, value) => statuses.set(key, value),
        },
    };
    clearImages({
        on: (event, handler) => events.set(event, handler),
        registerCommand: (_name, value) => { command = value.handler; },
        appendEntry: (customType, data) => branch.push({ type: "custom", customType, data }),
    });
    return {
        ctx, notices, statuses, branch,
        command: args => command(args, ctx),
        event: name => events.get(name)({}, ctx),
        outgoing: (value = messages) => events.get("context")({ messages: value }, ctx)?.messages ?? value,
    };
}

test("keeps the newest five images across messages and within a tool result without changing history", () => {
    const history = [
        message(1, text("original user text"), image("old")),
        { ...message(2, ...Array.from({ length: 7 }, (_, i) => image(String(i))), text("tool text")),
            role: "toolResult", toolCallId: "tool-1", toolName: "screenshots", isError: false },
        { role: "assistant", timestamp: 3, content: [text("answer")] },
    ];
    const original = structuredClone(history);
    const s = session(history);
    const outgoing = s.outgoing();
    assert.deepEqual(images(outgoing), ["2", "3", "4", "5", "6"]);
    assert.deepEqual(history, original);
    assert.equal(outgoing[0].content[0].text, "original user text");
    assert.deepEqual(outgoing[1].content.slice(-1), [text("tool text")]);
    assert.equal(outgoing[1].toolCallId, "tool-1");
    assert.equal(outgoing[2], history[2]);
    assert.equal(s.statuses.get("clear-images"), "Images 5/5 · 3 filtered");
});

test("leaves a request unchanged when no images need filtering", () => {
    const history = [message(1, text("only text")), message(2, image("one"))];
    assert.equal(session(history).outgoing(), history);
});

test("saves global limits across sessions, including zero and values above the default", async () => {
    const history = [message(1, ...Array.from({ length: 8 }, (_, i) => image(String(i))))];
    for (const limit of [3, 0, 7]) {
        const s = session(history);
        await s.command(String(limit));
        assert.deepEqual(JSON.parse(readFileSync(settings, "utf8")), { limit });
        assert.equal(statSync(settings).mode & 0o777, 0o600);
        assert.deepEqual(images(session(history).outgoing()), images(history).slice(8 - limit));
        assert.equal(s.notices.at(-1).message, `Global image limit saved: ${limit}`);
    }
});

test("manual clear follows the selected branch and undo retains the global limit", async () => {
    const history = [message(1, image("before"))];
    const original = structuredClone(history);
    const branch = [];
    const s = session(history, branch);
    await s.command("2");
    await s.command("");
    assert.deepEqual(images(s.outgoing()), []);
    assert.deepEqual(history, original);
    const after = message(Date.now() + 1, image("after"));
    assert.deepEqual(images(s.outgoing([...history, after])), ["after"]);
    const reopened = session(history, branch);
    assert.deepEqual(images(reopened.outgoing()), []);
    assert.deepEqual(images(session(history).outgoing()), ["before"]);
    await reopened.command("undo");
    assert.deepEqual(images(reopened.outgoing()), ["before"]);
    assert.deepEqual(JSON.parse(readFileSync(settings, "utf8")), { limit: 2 });
});

test("status and footer use the active compaction-aware projection on each lifecycle event", async () => {
    const s = session([message(10, image("kept"))]);
    for (const event of ["session_start", "session_tree", "session_compact", "turn_end", "agent_end"]) {
        s.statuses.clear();
        s.event(event);
        assert.equal(s.statuses.get("clear-images"), "Images 1/5 · 0 filtered");
    }
    await s.command("status");
    assert.equal(s.notices.at(-1).message, "Images in context: 1 | Filtered out: 0 | Global limit: 5");
});

test("invalid and unreadable settings warn and omit images without changing saved messages", () => {
    const history = [message(1, text("retain"), image("saved"))];
    for (const invalid of ["{", "null", "{}", "{\"limit\":-1}", "{\"limit\":1.5}", "{\"limit\":\"3\"}"]) {
        writeFileSync(settings, invalid);
        const s = session(history);
        assert.deepEqual(images(s.outgoing()), []);
        assert.equal(s.notices.at(-1).level, "warning");
    }
    rmSync(settings);
    mkdirSync(settings);
    const s = session(history);
    assert.deepEqual(images(s.outgoing()), []);
    assert.equal(s.notices.at(-1).level, "warning");
    assert.deepEqual(images(history), ["saved"]);
});

test("failed persistence reports the failure and removes its temporary file", async () => {
    mkdirSync(settings);
    const s = session();
    await s.command("3");
    assert.equal(s.notices.at(-1).level, "error");
    assert.match(s.notices.at(-1).message, /^Limit not saved:/);
    assert.deepEqual(readdirSync(agentDir), ["clear-images.json"]);
    rmSync(settings, { recursive: true });
    await s.command("3");
    assert.deepEqual(JSON.parse(readFileSync(settings, "utf8")), { limit: 3 });
});

test("busy sessions and invalid arguments do not change the branch or global limit", async () => {
    const s = session();
    for (const arg of ["-1", "1.5", "Infinity", "9007199254740992", "unknown"]) {
        await s.command(arg);
        assert.equal(s.notices.at(-1).level, "warning");
    }
    s.ctx.isIdle = () => false;
    for (const arg of ["", "undo", "3"]) {
        await s.command(arg);
        assert.match(s.notices.at(-1).message, /response to finish/);
    }
    assert.deepEqual(s.branch, []);
    assert.deepEqual(readdirSync(agentDir), []);
    await s.command("status");
    assert.match(s.notices.at(-1).message, /Global limit: 5/);
    s.ctx.hasUI = false;
    s.outgoing([message(1, image("no-ui"))]);
    assert.equal(s.notices.at(-1).level, "info");
});
