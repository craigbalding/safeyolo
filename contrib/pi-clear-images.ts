/**
 * Copy to ~/.pi/agent/extensions/clear-images.ts and run /reload in Pi.
 * /clear-images N saves a global limit (default 5, zero hides all images).
 * /clear-images hides earlier images on this branch. Use "undo" or "status"
 * as the argument to restore them under the limit or inspect the counts.
 * Only outgoing context changes. Original images remain in the session.
 */
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { ContextEvent, ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

const settings = join(homedir(), ".pi", "agent", "clear-images.json");
const marker = "clear-images/v1";
type Messages = ContextEvent["messages"];
type Message = { timestamp?: number; content?: unknown };

function readLimit(ctx: ExtensionContext): number {
    try {
        const { limit } = JSON.parse(readFileSync(settings, "utf8"));
        if (Number.isSafeInteger(limit) && limit >= 0) return limit;
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return 5;
    }
    ctx.ui.notify("Cannot read clear-images.json. Hiding all images. Run /clear-images 5 to reset.", "warning");
    return 0;
}

function saveLimit(limit: number) {
    mkdirSync(dirname(settings), { recursive: true });
    const temp = settings + "." + randomUUID();
    try {
        writeFileSync(temp, JSON.stringify({ limit }) + "\n", { flag: "wx", mode: 0o600 });
        renameSync(temp, settings);
    } finally {
        try { unlinkSync(temp); } catch { /* Already renamed or never created. */ }
    }
}

function activeMessages(ctx: ExtensionContext): Message[] {
    const sm = ctx.sessionManager as ExtensionContext["sessionManager"] & {
        buildSessionProjection?: () => { messages: Messages };
        buildSessionContext?: () => { messages: Messages };
    };
    if (sm.buildSessionProjection) return sm.buildSessionProjection().messages;
    if (sm.buildSessionContext) return sm.buildSessionContext().messages;

    // Pi 0.85 exposes active entries after compaction on its read-only session API.
    const messages: Message[] = [];
    for (const entry of sm.buildContextEntries()) {
        if (entry.type === "message") messages.push(entry.message);
        if (entry.type === "custom_message") {
            messages.push({ timestamp: Date.parse(entry.timestamp), content: entry.content });
        }
    }
    return messages;
}

// Walk backwards within each message too, so one tool result can span the limit.
function inspectImages(ctx: ExtensionContext, outgoing?: Messages) {
    const limit = readLimit(ctx);
    const last = ctx.sessionManager.getBranch().reverse().find(e => e.type === "custom" && e.customType === marker);
    const through = last?.type === "custom" ? (last.data as { through?: number })?.through ?? -1 : -1;
    const source: Message[] = outgoing ?? activeMessages(ctx);
    let messages: Messages | undefined;
    let kept = 0;
    let filtered = 0;

    for (let i = source.length - 1; i >= 0; i--) {
        const { timestamp, content } = source[i];
        if (!Array.isArray(content)) continue;
        let copy: unknown[] | undefined;
        for (let j = content.length - 1; j >= 0; j--) {
            if (content[j]?.type !== "image") continue;
            if ((timestamp ?? Infinity) > through && kept < limit) {
                kept++;
                continue;
            }
            filtered++;
            if (outgoing) {
                copy ??= content.slice();
                copy[j] = { type: "text", text: "[Earlier image omitted]" };
            }
        }
        if (copy && outgoing) {
            messages ??= outgoing.slice();
            messages[i] = { ...outgoing[i], content: copy } as Messages[number];
        }
    }
    if (ctx.hasUI) ctx.ui.setStatus("clear-images", `Images ${kept}/${limit} · ${filtered} filtered`);
    return { messages, kept, filtered, limit };
}

export default function clearImages(pi: ExtensionAPI) {
    pi.on("context", (event, ctx) => {
        const { messages } = inspectImages(ctx, event.messages);
        if (messages) return { messages };
    });

    const refresh = (_event: unknown, ctx: ExtensionContext) => {
        if (ctx.hasUI) inspectImages(ctx);
    };
    pi.on("session_start", refresh);
    pi.on("session_tree", refresh);
    pi.on("session_compact", refresh);
    pi.on("turn_end", refresh);
    pi.on("agent_end", refresh);

    pi.registerCommand("clear-images", {
        description: "Hide earlier images here, set a global limit, or check counts [N | undo | status]",
        handler: async (args, ctx) => {
            const arg = args.trim();
            if (arg === "status") {
                const { kept, filtered, limit } = inspectImages(ctx);
                return ctx.ui.notify(`Images in context: ${kept} | Filtered out: ${filtered} | Global limit: ${limit}`, "info");
            }
            if (!ctx.isIdle()) return ctx.ui.notify("Wait for the response to finish or stop it first.", "warning");
            if (!arg || arg === "undo") {
                pi.appendEntry(marker, { through: arg ? -1 : Date.now() });
                inspectImages(ctx);
                return ctx.ui.notify(arg ? "Manual clear undone." : "Earlier images hidden on this branch.", "info");
            }
            const n = Number(arg);
            if (!/^\d+$/.test(arg) || !Number.isSafeInteger(n)) {
                return ctx.ui.notify("Use /clear-images with a nonnegative integer, status, undo, or no argument.", "warning");
            }
            try {
                saveLimit(n);
            } catch (error) {
                return ctx.ui.notify(`Limit not saved: ${error}`, "error");
            }
            inspectImages(ctx);
            ctx.ui.notify(`Global image limit saved: ${n}`, "info");
        },
    });
}
