using System.Globalization;
using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed class OperatorEventTimeline
{
    internal sealed record Occurrence(DateTimeOffset Time, string Severity, string Summary, string Detail, string References, string RequestId, bool Routine = false, string Agent = "")
    {
        public string Format(bool showReferences)
        {
            var heading = Severity switch
            {
                "" => $"{Time:G}",
                "Informational" => $"{Time:G} · Informational",
                _ => $"{Time:G} · {Severity} severity"
            };
            return string.Join(Environment.NewLine, new[] {
                heading, Summary, Detail, showReferences ? References : ""
            }.Where(line => line.Length > 0));
        }
    }
    internal sealed class Group(string key, string kind, Occurrence first)
    {
        private readonly Queue<Occurrence> occurrences = new();
        public string Key { get; } = key;
        public bool Routine { get; } = first.Routine;
        public string Kind { get; private set; } = kind;
        public DateTimeOffset First { get; } = first.Time;
        public DateTimeOffset Last { get; private set; } = first.Time;
        public int Count { get; private set; }
        public string Summary { get; private set; } = first.Summary;
        public string Severity { get; private set; } = first.Severity;
        public string State { get; private set; } = "";
        public int AlertedSeverity { get; set; }
        private int burst;
        private DateTimeOffset started;

        public void Add(string kind, Occurrence item, string transition)
        {
            if (Count == 0 || item.Time - Last > TimeSpan.FromMinutes(5) || State == "Recovered")
            {
                AlertedSeverity = 0;
            }
            if (Count == 0 || item.Time - started > TimeSpan.FromMinutes(5))
            {
                started = item.Time;
                burst = 0;
            }
            burst++;
            Count++;
            Last = item.Time > Last ? item.Time : Last;
            Kind = kind;
            Summary = item.Summary;
            Severity = item.Severity;
            State = transition == "recovered" ? "Recovered" : "";
            occurrences.Enqueue(item);
            if (occurrences.Count > 20) occurrences.Dequeue();
        }

        public bool BurstReached => burst >= 3;
        internal IEnumerable<Occurrence> RetainedEvents => occurrences;
        public IEnumerable<Occurrence> Requests => occurrences.Reverse()
            .Where(item => item.RequestId.Length > 0).DistinctBy(item => item.RequestId);

        public string Details(bool showReferences) => string.Join(Environment.NewLine + Environment.NewLine,
            occurrences.Reverse().Select(item => item.Format(showReferences)));

        public bool Matches(string query) => CommanderSearch.Matches(query,
            Kind, Summary, State, Details(showReferences: true));
        public override string ToString()
        {
            var status = State.Length == 0 ? Severity : State;
            var classification = status.Length == 0 ? "" : $"{status}  ·  ";
            return $"{Last:t}  ·  {Count}×  ·  {classification}{Summary}";
        }
    }

    private readonly Dictionary<string, Group> groups = new(StringComparer.Ordinal);
    private readonly HashSet<string> seen = new(StringComparer.Ordinal);
    private readonly Queue<string> seenOrder = new();
    public IEnumerable<Group> Groups => groups.Values.OrderByDescending(item => item.Last);
    public IEnumerable<Occurrence> RelatedEvents(Occurrence origin) => origin.RequestId.Length == 0 ? []
        : groups.Values.SelectMany(group => group.RetainedEvents)
            .Where(item => !ReferenceEquals(item, origin) && item.RequestId == origin.RequestId)
            .OrderBy(item => item.Time);

    public string Coverage { get; private set; } = "Connect to see SafeYOLO events.";
    private string? auditGap;
    private bool auditGapReported;
    private bool seenLive;
    private bool interrupted;
    private bool historyIncomplete;
    private bool auditUnavailable;
    private bool replayAvailable;
    private int replayRemaining;
    private bool suppressReplay;

    public void Reset()
    {
        groups.Clear();
        seen.Clear();
        seenOrder.Clear();
        auditGap = null;
        auditGapReported = seenLive = interrupted = historyIncomplete = auditUnavailable = replayAvailable = false;
        replayRemaining = 0;
        Coverage = "Waiting for the event feed.";
    }

    public string? Connection(bool connected)
    {
        replayRemaining = 0;
        if (connected)
        {
            replayAvailable = false;
            Coverage = "Live feed connected. Checking recent events…";
            return null;
        }
        Coverage = seenLive ? "Live feed interrupted. Events may be missing." : "Live event feed unavailable.";
        if (!seenLive || interrupted) return null;
        interrupted = true;
        return Coverage;
    }

    public (Group? Alert, string? Health) Observe(JsonElement item)
    {
        var type = item.Text("type");
        if (type == "operator_state")
        {
            var gap = item.Text("history_gap");
            var gapId = item.Text("history_gap_id");
            if (gap.Length > 0)
            {
                var identity = gapId.Length > 0 ? gapId : gap;
                if (auditGap != identity)
                {
                    auditGap = identity;
                    auditGapReported = false;
                }
            }
            auditUnavailable = item.Text("log") == "unavailable";
            if (!auditUnavailable) seenLive = true;
            UpdateCoverage();
            if ((auditUnavailable && seenLive || auditGap != null) && !auditGapReported)
            {
                auditGapReported = true;
                return (null, Coverage);
            }
            if (!auditUnavailable && auditGap == null) auditGapReported = false;
            return (null, null);
        }

        if (type == "operator_replay")
        {
            var mode = item.Text("mode");
            replayAvailable = true;
            replayRemaining = item.Field("count") is { ValueKind: JsonValueKind.Number } count
                && count.TryGetInt32(out var number) ? number : 0;
            suppressReplay = mode == "recent";
            if (mode == "partial" || mode == "recent" && interrupted) historyIncomplete = true;
            interrupted = false;
            UpdateCoverage();
            return (null, null);
        }

        var replayed = replayRemaining > 0;
        if (replayed) replayRemaining--;
        var name = item.Text("event");
        if (name.Length == 0) return (null, null);
        seenLive = true;
        UpdateCoverage();
        var id = item.Text("event_id");
        if (id.Length == 0 && item.Text("operator_feed_id") is { Length: > 0 } epoch
            && item.Field("operator_sequence").ValueKind == JsonValueKind.Number)
            id = $"{epoch}/{item.Field("operator_sequence")}";
        if (id.Length > 0)
        {
            if (!seen.Add(id)) return (null, null);
            seenOrder.Enqueue(id);
            if (seenOrder.Count > 4096) seen.Remove(seenOrder.Dequeue());
        }

        var details = item.Field("details");
        var level = item.Text("severity");
        var decision = item.Text("decision");
        var agent = item.Text("agent");
        var host = item.Text("host");
        var key = item.Text("operator_group");
        if (key.Length == 0)
            key = string.Join("|", name, agent, host, decision, details.Text("reason_code"), details.Text("code"));
        var isAgentResponse = name == "agent.api_response";
        var status = details.Field("status");
        var routine = isAgentResponse && status.ValueKind == JsonValueKind.Number
            && status.TryGetInt32(out var statusCode) && statusCode == 200;
        if (routine) key += "|routine-200";
        var supportStarted = name == "agent.support_operation_started";
        if (supportStarted) level = "Informational";
        var summary = isAgentResponse ? AgentResponseSummary(agent, status)
            : SafeText(item.Text("summary") is { Length: > 0 } title ? title : "SafeYOLO activity");
        if (supportStarted) summary += " · Elevated access";
        var detail = LabeledFields(
            ("Agent", isAgentResponse ? "" : agent), ("Host", host), ("Target", item.Field("approval").Text("target")),
            ("Decision", decision), ("Component", details.Text("component")), ("Condition", details.Text("condition")),
            ("Reason code", details.Text("reason_code")), ("Source IP", details.Text("source_ip")));
        if (supportStarted && SafeText(details.Text("agent_stated_purpose"), 1000) is { Length: > 0 } purpose)
        {
            if (detail.Length > 0) detail += Environment.NewLine;
            detail += $"Agent-stated purpose: {purpose}";
        }
        if (isAgentResponse)
        {
            var context = details.Text("audit_event").Length == 0
                ? "This event does not identify the operation the agent requested."
                : item.Text("request_id").Length > 0
                    ? "Use Show related events to see what else SafeYOLO recorded for this request."
                    : "See the related event type in technical references.";
            detail = detail.Length == 0 ? context : detail + Environment.NewLine + context;
        }
        var references = LabeledFields(("Event type", name), ("Related event type", details.Text("audit_event")),
            ("Request ID", item.Text("request_id")), ("Audit event ID", item.Text("event_id")));
        var time = DateTimeOffset.TryParse(item.Text("ts"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var stamp)
            ? stamp.ToLocalTime() : DateTimeOffset.Now;
        var occurrence = new Occurrence(time, SafeText(level), summary, detail, references, item.Text("request_id"), routine, SafeText(agent));
        if (!groups.TryGetValue(key, out var group))
        {
            if (groups.Count >= 200) groups.Remove(groups.MinBy(pair => pair.Value.Last).Key);
            groups.Add(key, group = new Group(key, name, occurrence));
        }
        group.Add(name, occurrence, item.Text("operator_transition"));
        var attention = item.Text("operator_attention");
        if (attention.Length == 0 && (name == "ops.circuit_breaker.open"
            || level == "critical" && item.Text("kind") is "security" or "gateway")
            && item.Field("approval").Field("required").ValueKind != JsonValueKind.True)
            attention = "notify";
        int severity = (level == "critical" ? 3 : level == "high" ? 2 : 1) * 2
            + (item.Text("operator_transition") == "worsened" ? 1 : 0);
        if ((attention == "notify" || attention == "burst" && group.BurstReached) && severity > group.AlertedSeverity)
        {
            group.AlertedSeverity = severity;
            if (!replayed || !suppressReplay) return (group, null);
        }
        return (null, null);
    }

    private void UpdateCoverage()
    {
        Coverage = auditUnavailable ? "The host audit feed is unavailable. Event history may be incomplete."
            : auditGap != null ? "The host reported a gap in its recorded events."
            : historyIncomplete || interrupted ? "Some events may be missing after a feed interruption."
            : replayRemaining > 0 ? "Loading recent host events…"
            : !replayAvailable ? "Showing live events. This host has not provided recent history."
            : "Showing recent and live events from the selected instance.";
    }

    private static string AgentResponseSummary(string agent, JsonElement status)
    {
        var subject = agent.Length == 0 ? "An agent" : $"Agent {SafeText(agent)}";
        if (status.ValueKind != JsonValueKind.Number || !status.TryGetInt32(out var code) || code is < 100 or > 599)
            return $"{subject} received a response from SafeYOLO. HTTP status was unavailable.";
        var outcome = code switch
        {
            >= 500 => "an error response",
            401 => "an authentication error",
            403 => "an access denial",
            >= 400 => "a request error",
            >= 300 => "a redirect response",
            >= 200 => "a successful response",
            _ => "an informational response"
        };
        return $"{subject} received {outcome} from SafeYOLO (HTTP {code}).";
    }

    private static string LabeledFields(params (string Label, string Value)[] fields) =>
        string.Join(Environment.NewLine, fields.Where(field => field.Value.Length > 0)
            .Select(field => $"{field.Label}: {SafeText(field.Value)}"));

    internal static string SafeText(string value, int maxLength = 240) =>
        new(value.Where(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format).Take(maxLength).ToArray());
}
