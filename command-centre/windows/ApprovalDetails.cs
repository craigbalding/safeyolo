using System.Text;
using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed class ApprovalDetails : UserControl
{
    private readonly TextBox details = new() {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
        ScrollBars = ScrollBars.Vertical, AccessibleName = "Approval scope and effects"
    };
    private readonly FlowLayoutPanel choices = new() {
        Dock = DockStyle.Fill, AutoScroll = true, WrapContents = false, FlowDirection = FlowDirection.TopDown,
        AccessibleName = "Available approval actions"
    };
    private readonly Button review = new() { Text = "&Review…", AutoSize = true };
    private readonly Button deny = new() { Text = "&Deny", AutoSize = true };
    private readonly Button defer = new() { Text = "Decide &later", AutoSize = true };
    private JsonElement shown;
    private string? shownHost;
    private string? rendered;

    public event Action<string, string?>? DecisionRequested;
    public event Action? Deferred;

    private static readonly string[] ReviewFields =
    [
        "approval_id", "request_id", "agent", "host", "summary", "status", "approval", "authority", "action", "default_option",
        "details", "untrusted_reason_text", "options", "assessment", "assessment_changed", "guidance", "result",
        "authority_digest", "review_content", "observed_policy_state", "reviewed_inputs_match_current"
    ];

    public static string ReviewContent(JsonElement item) =>
        string.Join("\n", ReviewFields.Select(field => item.Field(field) is { ValueKind: not JsonValueKind.Undefined } value
            ? JsonSerializer.Serialize(value) : ""));
    public ApprovalDetails()
    {
        Dock = DockStyle.Fill;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 51));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 49));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(details, 0, 0);
        layout.Controls.Add(choices, 0, 1);
        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        buttons.Controls.AddRange([review, deny, defer]);
        layout.Controls.Add(buttons, 0, 2);
        Controls.Add(layout);
        review.Click += (_, _) => Review();
        deny.Click += (_, _) => DecisionRequested?.Invoke("reject", null);
        defer.Click += (_, _) => Deferred?.Invoke();
        choices.SizeChanged += (_, _) => SizeEffects();
        Present(default, false);
    }

    public void Present(JsonElement request, bool enabled, string? host = null)
    {
        shown = request;
        shownHost = host;
        var content = request.ValueKind == JsonValueKind.Undefined ? "" : host + "\n" + ReviewContent(request);
        if (rendered != content)
        {
            rendered = content;
            var approval = request.Field("approval");
            var summary = OperatorEventTimeline.SafeText(request.Text("summary"));
            var action = request.Field("action");
            var type = approval.Text("approval_type");
            var target = approval.Text("target");
            if (target.Length == 0) target = request.Text("target");
            var reason = request.Text("untrusted_reason_text");
            if (reason.Length == 0) reason = request.Field("details").Text("untrusted_reason_text");
            var work = action.Field("coord_work").Text("title");
            details.Text = content.Length == 0 ? "Select a pending approval."
                : $"{host}\r\n{DisplayField(request.Text("agent"))} · {DisplayField(type.Replace('_', ' '))}\r\n"
                    + $"Target: {DisplayField(target)}\r\n"
                    + (work.Length > 0 ? $"Work: {DisplayField(work)}\r\n" : "")
                    + (summary.Length > 0 ? $"\r\n{summary}\r\n" : "")
                    + (reason.Length > 0 ? $"\r\nAgent’s explanation: {OperatorEventTimeline.SafeText(reason)}\r\n" : "")
                    + (type == "commander_setup" ? "Approve this setup using the SafeYOLO host CLI." : "")
                    + (request.Field("assessment_changed").ValueKind == JsonValueKind.True
                        ? "\r\nThe assessment changed. Review the current evidence before deciding." : "");
            details.Select(0, 0);
            choices.SuspendLayout();
            foreach (Control control in choices.Controls.Cast<Control>().ToArray()) control.Dispose();
            var options = request.Field("options");
            if (content.Length > 0 && type != "commander_setup")
            {
                if (options.ValueKind == JsonValueKind.Undefined)
                    AddChoice("Approve", null, "");
                else
                {
                    foreach (var option in request.Items("options"))
                    {
                        var id = option.Text("id");
                        if (id.Length == 0 || option.Text("status") is not ("" or "available")) continue;
                        var effect = OperatorEventTimeline.SafeText(option.Text("effect"));
                        AddChoice(ActionLabel(id, action), id, effect == summary ? "" : effect);
                    }
                    if (choices.Controls.Count == 0)
                        choices.Controls.Add(new Label { Text = "No approval option is available.", AutoSize = true });
                }
            }
            SizeEffects();
            choices.ResumeLayout();
        }
        choices.Enabled = deny.Enabled = enabled;
        review.Enabled = defer.Enabled = content.Length != 0;
    }

    private void AddChoice(string label, string? id, string effect)
    {
        if (effect.Length > 0) choices.Controls.Add(new Label { Text = effect, AutoSize = true, UseMnemonic = false });
        var button = new Button { Text = label, AutoSize = true, UseMnemonic = false };
        button.Click += (_, _) => DecisionRequested?.Invoke("approve", id);
        choices.Controls.Add(button);
    }

    private void SizeEffects()
    {
        foreach (var label in choices.Controls.OfType<Label>())
            label.MaximumSize = new Size(Math.Max(100, choices.ClientSize.Width - SystemInformation.VerticalScrollBarWidth - 12), 0);
    }

    private static string ActionLabel(string id, JsonElement action)
    {
        if (id == "once" && action.Text("action_id") is "service.triage" or "host.health" or "host.inspect"
            && action.Field("parameters").Field("ttl_seconds") is { ValueKind: JsonValueKind.Number } ttl
            && ttl.TryGetInt64(out var seconds) && seconds > 0)
            return seconds % 60 == 0 ? $"Approve for {seconds / 60} min" : $"Approve for {seconds} sec";
        return id switch {
            "once" or "exact" => "Approve once",
            "persistent" => "Approve permanently",
            "diagnostic_one_off" => "Approve this investigation",
            "diagnostic_standing" => "Approve standing access",
            "run" => "Approve for this run",
            "session" => "Approve for this session",
            "remembered" => "Approve with expiry",
            _ => "Approve " + DisplayField(id.Replace('_', ' '))
        };
    }

    private void Review()
    {
        if (shown.ValueKind == JsonValueKind.Undefined) return;
        using var dialog = new Form {
            Text = "Review approval", ClientSize = new Size(680, 480), StartPosition = FormStartPosition.CenterParent
        };
        var evidence = new TextBox {
            Text = shownHost + Environment.NewLine + Details(shown), Dock = DockStyle.Fill, ReadOnly = true, Multiline = true,
            ScrollBars = ScrollBars.Vertical, AccessibleName = "Detailed approval evidence"
        };
        var close = new Button { Text = "Close", AutoSize = true, Dock = DockStyle.Bottom, DialogResult = DialogResult.Cancel };
        dialog.Controls.Add(evidence);
        dialog.Controls.Add(close);
        dialog.CancelButton = close;
        dialog.ShowDialog(FindForm());
    }

    private static string Details(JsonElement item)
    {
        var request = item.Field("approval");
        var details = item.Field("details");
        var text = new StringBuilder();
        text.AppendLine($"Agent: {DisplayField(item.Text("agent"))}");
        text.AppendLine($"Requested action: {DisplayField(request.Text("approval_type").Replace('_', ' '))}");
        text.AppendLine($"Target: {DisplayField(request.Text("target"))}");
        text.AppendLine($"Status: {DisplayField(item.Text("status"))}");
        var expires = item.Field("authority").Field("expires_at");
        if (expires.ValueKind == JsonValueKind.Number && expires.TryGetInt64(out var seconds)
            && seconds is > 0 and <= 253402300799)
            text.AppendLine($"Request expires: {DateTimeOffset.FromUnixTimeSeconds(seconds).ToLocalTime():g}");
        else if (expires.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(expires.GetString(), out var expiry))
            text.AppendLine($"Request expires: {expiry.ToLocalTime():g}");
        if (request.Text("approval_type") == "commander_setup")
            text.AppendLine("Review and approve this setup from the SafeYOLO host CLI.");
        if (item.Text("summary") is { Length: > 0 } summary)
            text.AppendLine($"Recorded summary: {OperatorEventTimeline.SafeText(summary)}");
        if (item.Field("assessment_changed").ValueKind == JsonValueKind.True)
            text.AppendLine("The assessment changed. Review the current evidence before deciding.");
        AppendEvidence(text, "Scope", request.Field("scope_hint"));
        if (item.Text("default_option") is { Length: > 0 } suggested)
            text.AppendLine($"SafeYOLO default option: {DisplayField(suggested)}");
        AppendEvidence(text, "Available effects, scope and lifetime", item.Field("options"));
        AppendEvidence(text, "SafeYOLO assessment", item.Field("assessment"));
        AppendEvidence(text, "Policy and guidance", item.Field("guidance"));
        AppendEvidence(text, "Review notes", item.Field("review_content"));
        AppendEvidence(text, "Selected diagnostic scope", item.Field("result").Field("diagnostic_selection"));
        foreach (var name in new[] { "service", "method", "path", "presentation", "ttl_seconds", "browser_url" })
            AppendEvidence(text, name.Replace('_', ' '), details.Field(name));
        if (details.Text("untrusted_reason_text") is { Length: > 0 } reason)
            text.AppendLine().AppendLine("Agent’s explanation (untrusted)").AppendLine(JsonSerializer.Serialize(reason));
        AppendEvidence(text, "Recorded authority and expiry", item.Field("authority"));
        text.AppendLine().AppendLine("Technical references");
        text.AppendLine($"Request ID: {DisplayField(item.Text("request_id"))}");
        text.AppendLine($"Approval ID: {DisplayField(item.Text("approval_id"))}");
        return text.ToString();
    }

    private static string DisplayField(string value) => value.Length == 0 ? "Unavailable"
        : value.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format)
            ? JsonSerializer.Serialize(value) : value;

    private static void AppendEvidence(StringBuilder text, string label, JsonElement value)
    {
        if (value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) return;
        text.AppendLine().AppendLine(label);
        text.AppendLine(JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true }));
    }
}
