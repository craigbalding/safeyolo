package com.safeyolo.commander;

import android.os.Handler;
import android.os.Looper;
import org.json.JSONObject;
import okhttp3.OkHttpClient;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

final class EventFeed {
    private static final OkHttpClient HTTP = new OkHttpClient.Builder()
            .followRedirects(false).followSslRedirects(false).pingInterval(30, TimeUnit.SECONDS).build();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final LinkedHashMap<String, Group> groups = new LinkedHashMap<>();
    private final LinkedHashSet<String> seen = new LinkedHashSet<>();
    private final Runnable redraw;
    private final java.util.function.Consumer<String> refresh;
    private final java.util.function.Consumer<Group> alert;
    private InstanceConnection connection;
    private WebSocket socket;
    private String epoch = "";
    private long position;
    private int replayRemaining;
    private boolean initialReplay, firstState;
    private boolean replay, gap, historyIncomplete, wasOnline, auditUnavailable;
    private String auditGap = "";
    private String coverage = "Connect to see events.";

    EventFeed(Runnable redraw, java.util.function.Consumer<String> refresh, java.util.function.Consumer<Group> alert) {
        this.redraw = redraw;
        this.refresh = refresh;
        this.alert = alert;
    }

    void start(InstanceConnection next) {
        if (next == null) return;
        if (socket != null && connection == next) return;
        if (connection != null && !connection.instance.equals(next.instance)) clear();
        stop();
        connection = next;
        replay = false;
        replayRemaining = 0;
        initialReplay = false;
        coverage = "Connecting to event feed…";
        String cursor = epoch.isEmpty() ? "recent" : epoch + "." + position;
        int attempt = generation;
        CommanderApp.NETWORK.execute(() -> {
            try {
                okhttp3.Request request = next.eventRequest(cursor);
                ui.post(() -> {
                    if (generation == attempt) connect(request);
                });
            } catch (Exception failure) {
                ui.post(() -> {
                    if (generation != attempt) return;
                    coverage = "Event feed unavailable.";
                    redraw.run();
                });
            }
        });
        redraw.run();
    }

    private int generation;

    private void connect(okhttp3.Request request) {
        firstState = true;
        socket = HTTP.newWebSocket(request, new WebSocketListener() {
            @Override public void onOpen(WebSocket source, Response response) {
                ui.post(() -> {
                    if (source != socket) return;
                    InstanceConnection.diagnostic("Event feed connected");
                    coverage = "Live feed connected. Checking recent events…";
                    redraw.run();
                });
            }

            @Override public void onMessage(WebSocket source, String text) { frame(source, text); }
            @Override public void onMessage(WebSocket source, okio.ByteString bytes) { frame(source, bytes.utf8()); }
            @Override public void onClosing(WebSocket source, int code, String reason) {
                source.close(1000, null);
                lost(source);
            }
            @Override public void onClosed(WebSocket source, int code, String reason) { lost(source); }
            @Override public void onFailure(WebSocket source, Throwable error, Response response) {
                if (response != null) InstanceConnection.diagnostic("Event feed · HTTP " + response.code());
                lost(source);
            }
        });
        redraw.run();
    }

    void clear() {
        stop();
        connection = null;
        groups.clear();
        seen.clear();
        epoch = "";
        position = 0;
        gap = historyIncomplete = wasOnline = auditUnavailable = false;
        auditGap = "";
        coverage = "Connect to see events.";
    }

    void stop() {
        generation++;
        ui.removeCallbacksAndMessages(null);
        WebSocket old = socket;
        socket = null;
        if (old != null) old.cancel();
        if (wasOnline) {
            gap = true;
            coverage = "Event feed paused. Some events may be missing.";
        }
    }

    private void lost(WebSocket source) {
        ui.post(() -> {
            if (source != socket) return;
            socket = null;
            gap |= wasOnline;
            coverage = "Event feed unavailable. Reconnecting…";
            InstanceConnection.diagnostic("Event feed disconnected");
            redraw.run();
            ui.postDelayed(() -> start(connection), 5000);
        });
    }

    private void frame(WebSocket source, String text) {
        if (text.length() > 2 * 1024 * 1024) return;
        ui.post(() -> {
            if (source != socket) return;
            try {
                JSONObject event = new JSONObject(text);
                String type = event.optString("type");
                String feed = event.optString("operator_feed_id");
                long sequence = event.optLong("operator_sequence", -1);
                if (feed.matches("[0-9a-fA-F-]{36}") && sequence >= 0) {
                    if (!feed.equals(epoch)) { epoch = feed; position = 0; }
                    if ("operator_replay".equals(type)) sequence -= event.optInt("count");
                    position = Math.max(position, sequence);
                }
                if ("operator_replay".equals(type)) {
                    replay = true;
                    replayRemaining = event.optInt("count");
                    initialReplay = "recent".equals(event.optString("mode"));
                    if ("complete".equals(event.optString("mode"))) gap = false;
                    if ("partial".equals(event.optString("mode")) || initialReplay && gap) historyIncomplete = true;
                } else if ("operator_state".equals(type)) {
                    auditUnavailable = "unavailable".equals(event.optString("log"));
                    String reported = event.optString("history_gap", "");
                    if (!reported.isEmpty() && !"null".equals(reported)) auditGap = reported;
                    refresh.accept(firstState ? "first state after feed connected" : "feed state update");
                    firstState = false;
                } else if (!event.optString("event").isEmpty()) {
                    boolean historical = replayRemaining > 0;
                    boolean quiet = initialReplay && historical;
                    if (replayRemaining > 0) replayRemaining--;
                    Occurrence item = new Occurrence(event);
                    boolean added = add(event, item, quiet);
                    JSONObject approval = event.optJSONObject("approval");
                    boolean needsApproval = approval != null && approval.optBoolean("required");
                    if (added && (needsApproval || !item.routine
                            && (item.name.startsWith("admin.") || item.name.startsWith("agent."))))
                        refresh.accept((historical ? "replayed " : "live ")
                                + (needsApproval ? "approval event"
                                : "agent.api_response".equals(item.name) ? "agent API response"
                                : item.name.startsWith("admin.") ? "admin event" : "agent event"));
                }
                wasOnline = true;
                coverage = auditUnavailable || !auditGap.isEmpty() ? "The host reported a gap or unavailable audit feed."
                        : gap || historyIncomplete ? "Some events may be missing after an interruption."
                        : replayRemaining > 0 ? "Loading recent host events…"
                        : replay ? "Showing recent and live events." : "Showing live events. This host has not provided recent history.";
                redraw.run();
            } catch (Exception error) {
                gap = true;
                coverage = "An event could not be read. History may be incomplete.";
                redraw.run();
            }
        });
    }

    private boolean add(JSONObject event, Occurrence item, boolean quiet) {
        String id = event.isNull("event_id") ? "" : event.optString("event_id");
        if (!id.isEmpty()) {
            if (!seen.add(id)) return false;
            if (seen.size() > 4096) seen.remove(seen.iterator().next());
        }
        JSONObject detail = event.optJSONObject("details");
        String key = event.optString("operator_group");
        if (key.isEmpty()) key = String.join("|", item.name, item.agent, item.host, item.decision,
                detail == null ? "" : detail.optString("reason_code"), detail == null ? "" : detail.optString("code"));
        if (item.routine) key += "|routine-200";
        Group group = groups.remove(key);
        if (group == null) group = new Group();
        int previous = group.items.isEmpty() ? 0 : group.alerted;
        if (!group.items.isEmpty() && (item.timestamp - group.latest().timestamp > TimeUnit.MINUTES.toMillis(5)
                || group.recovered)) previous = 0;
        if (group.count == 0 || item.timestamp - group.burstStart > TimeUnit.MINUTES.toMillis(5)) {
            group.burst = 0;
            group.burstStart = item.timestamp;
        }
        group.burst++;
        group.count++;
        if (group.first.isEmpty()) group.first = item.time;
        if (group.items.size() == 20) group.items.remove(0);
        group.items.add(item);
        groups.put(key, group);
        int limit = item.routine ? 50 : 200;
        int count = 0;
        String oldest = null;
        for (var entry : groups.entrySet()) {
            if (entry.getValue().latest().routine != item.routine) continue;
            if (oldest == null) oldest = entry.getKey();
            count++;
        }
        if (count > limit) groups.remove(oldest);
        String attention = event.optString("operator_attention");
        String transition = event.optString("operator_transition");
        group.recovered = "recovered".equals(transition);
        group.alerted = previous;
        int severity = ("critical".equals(item.severity) ? 3 : "high".equals(item.severity) ? 2 : 1) * 2
                + ("worsened".equals(transition) ? 1 : 0);
        JSONObject approval = event.optJSONObject("approval");
        boolean legacyAlert = attention.isEmpty() && (approval == null || !approval.optBoolean("required"))
                && ("ops.circuit_breaker.open".equals(item.name) || "critical".equals(item.severity)
                && ("security".equals(event.optString("kind")) || "gateway".equals(event.optString("kind"))));
        if ((legacyAlert || "notify".equals(attention) || "burst".equals(attention) && group.burst >= 3)
                && severity > previous) {
            group.alerted = severity;
            if (!quiet) alert.accept(group);
        }
        return true;
    }

    List<Group> groups(String query, boolean includeRoutine) {
        ArrayList<Group> ordered = new ArrayList<>();
        boolean searching = !query.trim().isEmpty();
        for (Group group : groups.values()) {
            if (searching ? matches(query, group.searchText()) : includeRoutine || !group.latest().routine)
                ordered.add(group);
        }
        java.util.Collections.reverse(ordered);
        return ordered;
    }

    int routineGroups() {
        return (int) groups.values().stream().filter(group -> group.latest().routine).count();
    }

    String retainedSummary() {
        int routine = routineGroups();
        return (groups.size() - routine) + " other groups · " + routine + " routine HTTP 200 groups";
    }

    List<Occurrence> related(Occurrence source) {
        ArrayList<Occurrence> results = new ArrayList<>();
        if (!source.request.isEmpty()) for (Group group : groups.values()) for (Occurrence item : group.items)
            if (item != source && source.request.equals(item.request)) results.add(item);
        results.sort(Comparator.comparingLong(item -> item.timestamp));
        return results;
    }

    String coverage() { return coverage; }

    static boolean matches(String query, String fields) {
        String text = fields.toLowerCase(Locale.ROOT);
        for (String term : query.toLowerCase(Locale.ROOT).trim().split("\\s+"))
            if (!text.contains(term)) return false;
        return true;
    }

    static String safe(String value) {
        return value.replaceAll("[\\p{Cc}\\p{Cf}]", "").trim();
    }

    static final class Group {
        int count, burst, alerted;
        long burstStart;
        boolean recovered;
        String first = "";
        final ArrayList<Occurrence> items = new ArrayList<>();
        Occurrence latest() { return items.get(items.size() - 1); }
        String searchText() {
            StringBuilder result = new StringBuilder();
            for (Occurrence item : items) result.append(item.format(true)).append('\n');
            return result.toString();
        }
    }

    static final class Occurrence {
        final String name, agent, host, target, decision, request, id, summary, time, severity, purpose;
        final boolean routine;
        final long timestamp;
        Occurrence(JSONObject event) {
            name = safe(event.optString("event"));
            agent = safe(event.optString("agent"));
            host = safe(event.optString("host"));
            decision = safe(event.optString("decision"));
            request = event.optString("request_id");
            id = event.optString("event_id");
            JSONObject approval = event.optJSONObject("approval");
            target = approval == null ? "" : safe(approval.optString("target"));
            JSONObject details = event.optJSONObject("details");
            int status = details == null ? 0 : details.optInt("status");
            boolean supportStarted = "agent.support_operation_started".equals(name);
            boolean agentResponse = "agent.api_response".equals(name);
            routine = agentResponse && details != null
                    && details.opt("status") instanceof Number && status == 200;
            purpose = supportStarted && details != null
                    ? safe(details.optString("agent_stated_purpose", "")) : "";
            summary = agentResponse
                    ? (agent.isEmpty() ? "Agent" : agent) + " received a SafeYOLO API response" + (status > 0 ? " (HTTP " + status + ")" : "")
                    : safe(event.optString("summary", "SafeYOLO activity")) + (supportStarted ? " · Elevated access" : "");
            long observed;
            try { observed = java.time.Instant.parse(event.optString("ts")).toEpochMilli(); }
            catch (java.time.format.DateTimeParseException error) { observed = System.currentTimeMillis(); }
            timestamp = observed;
            time = java.time.format.DateTimeFormatter.ofLocalizedDateTime(java.time.format.FormatStyle.SHORT)
                    .withZone(java.time.ZoneId.systemDefault()).format(java.time.Instant.ofEpochMilli(timestamp));
            severity = supportStarted ? "Informational" : safe(event.optString("severity"));
        }
        String format(boolean references) {
            return time + (severity.isEmpty() ? "" : " · " + severity) + "\n" + summary
                    + (agent.isEmpty() ? "" : "\nAgent: " + agent)
                    + (host.isEmpty() ? "" : "\nHost: " + host)
                    + (target.isEmpty() ? "" : "\nTarget: " + target)
                    + (purpose.isEmpty() ? "" : "\nAgent-stated purpose: " + purpose)
                    + (decision.isEmpty() ? "" : "\nDecision: " + decision)
                    + (references ? "\nEvent type: " + name + "\nRequest ID: " + safe(request) + "\nAudit event ID: " + safe(id) : "");
        }
    }
}
