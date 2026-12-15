using System.Text.Json;

namespace SafeYolo.Commander;

internal partial class CommanderWindow
{
    private sealed record Share(JsonElement Data)
    {
        public string Id => Data.Text("id");
        public string Audience => Data.Text("audience") == "tailnet" ? "Tailnet" : "Host only";
        public string Kind => Data.Text("kind") == "web_publication" ? $"Web port {Number("guest_port")}" : "Desktop";
        public string Label => $"{OperatorEventTimeline.SafeText(Data.Text("agent"))} · {Kind} · {Audience}";
        public ulong? Revision => Data.Field("revision") is { ValueKind: JsonValueKind.Number } revision
            && revision.TryGetUInt64(out var number) ? number : null;
        public long Number(string key) => Data.Field(key) is { ValueKind: JsonValueKind.Number } value
            && value.TryGetInt64(out var number) ? number : 0;
        public DateTimeOffset? Expiry => Number("expires_at") is > 0 and <= 253402300799
            ? DateTimeOffset.FromUnixTimeSeconds(Number("expires_at")) : null;
        public string Remaining
        {
            get
            {
                if (Expiry is not { } expiry) return "Until stopped or the agent run ends";
                var remaining = expiry - DateTimeOffset.UtcNow;
                if (remaining <= TimeSpan.Zero) return "Expired";
                if (remaining < TimeSpan.FromMinutes(1)) return "Less than a minute remaining";
                return $"{(int)remaining.TotalHours} h {remaining.Minutes} min remaining";
            }
        }
        public override string ToString() => $"{Label} · {Remaining}";
    }

    private async Task ShowActiveSharesAsync()
    {
        if (client is not { } selected || session is not { } lifetime || acting) return;
        var cancellation = lifetime.Token;
        acting = true;
        UpdateControls();
        try
        {
            while (client == selected)
            {
                await selected.VerifyAsync(cancellation);
                var result = await selected.ReadAsync("/admin/previews", cancellation);
                if (client != selected) return;
                if (result.Field("items").ValueKind != JsonValueKind.Array)
                    throw new JsonException("SafeYOLO did not return an active shares list.");
                var items = result.Items("items").Select(item => new Share(item))
                    .Where(share => share.Id.StartsWith("preview:", StringComparison.Ordinal)).ToArray();
                var (share, operation) = ChooseShare(selected.Host, items);
                if (share == null || operation == DialogResult.Cancel || client != selected) return;
                if (operation == DialogResult.OK)
                {
                    var opened = await selected.PostAsync("/admin/previews/open", new { id = share.Id }, cancellation);
                    if (client != selected) return;
                    if (opened.Text("id") != share.Id)
                        throw new JsonException("SafeYOLO returned a different share.");
                    if (!Uri.TryCreate(opened.Text("url"), UriKind.Absolute, out var url) || url.Scheme != "https")
                        throw new JsonException("SafeYOLO returned an invalid Tailnet share URL.");
                    OpenPreviewLink(opened);
                    return;
                }
                var expiry = share.Expiry!.Value;
                var maximum = Math.Min(share.Number("max_add_seconds"), 253402300799 - expiry.ToUnixTimeSeconds());
                if (expiry <= DateTimeOffset.UtcNow || maximum <= 0) continue;
                var add = ChooseShareExtension(share.Label, maximum, expiry);
                if (add == null || client != selected) return;
                await selected.PostAsync("/admin/previews", new {
                    id = share.Id, revision = share.Revision!.Value, add_seconds = add.Value
                }, cancellation);
                if (client == selected) operationStatus.Text = $"{share.Label} · Share extended.";
            }
        }
        catch (Exception error) when (RequestError(error))
        {
            if (client == selected)
                operationStatus.Text = error is HttpRequestException { StatusCode: System.Net.HttpStatusCode.NotFound }
                    ? "The share or active-shares endpoint is unavailable. Reopen Active shares to check the host."
                    : $"Could not complete the active share operation. {error.Message}";
        }
        finally
        {
            if (client == selected)
            {
                acting = false;
                UpdateControls();
            }
        }
    }

    private static (Share?, DialogResult) ChooseShare(string host, Share[] shares)
    {
        using var dialog = new Form {
            Text = $"Active shares · {host}", ClientSize = new Size(720, 340),
            StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false
        };
        var list = new ListBox { Dock = DockStyle.Fill, HorizontalScrollbar = true, AccessibleName = "Active shares" };
        list.Items.AddRange(shares.Cast<object>().ToArray());
        var open = new Button { Text = "Open", AutoSize = true, Enabled = false, DialogResult = DialogResult.OK };
        var extend = new Button { Text = "Extend…", AutoSize = true, Enabled = false, DialogResult = DialogResult.Retry };
        var close = new Button { Text = "Close", AutoSize = true, DialogResult = DialogResult.Cancel };
        var details = new Label { AutoSize = true, Dock = DockStyle.Fill, Text = shares.Length == 0 ? "No active shares." : "Select a share." };
        list.SelectedIndexChanged += (_, _) =>
        {
            var share = list.SelectedItem as Share;
            open.Enabled = share?.Audience == "Tailnet";
            extend.Enabled = share?.Expiry > DateTimeOffset.UtcNow && share.Number("max_add_seconds") > 0
                && share.Revision != null;
            details.Text = share?.Expiry is { } expiry ? $"Expires {expiry.ToLocalTime():g}" : share?.Remaining ?? "Select a share.";
        };
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new(12) };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(list);
        layout.Controls.Add(details);
        layout.Controls.Add(Buttons(open, extend, close));
        dialog.CancelButton = close;
        dialog.Controls.Add(layout);
        var result = dialog.ShowDialog(Form.ActiveForm);
        return (list.SelectedItem as Share, result);
    }

    private int? ChooseShareExtension(string name, long maximum, DateTimeOffset expiry)
    {
        using var dialog = new Form {
            Text = "Extend share", ClientSize = new Size(490, 155), StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false
        };
        var choices = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = "Time to add" };
        var durations = new[] { 900, 3600, 14400, 86400 }.Where(seconds => seconds <= maximum).ToArray();
        if (durations.Length == 0) durations = [(int)maximum];
        foreach (var seconds in durations)
            choices.Items.Add(seconds < 60 ? $"+{seconds} sec" : $"+{seconds / 60} min");
        var deadline = new Label { AutoSize = true };
        choices.SelectedIndexChanged += (_, _) =>
            deadline.Text = $"New expiry: {expiry.AddSeconds(durations[choices.SelectedIndex]).ToLocalTime():g}";
        choices.SelectedIndex = 0;
        var extend = new Button { Text = "Extend", AutoSize = true, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", AutoSize = true, DialogResult = DialogResult.Cancel };
        var layout = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, Padding = new(12) };
        layout.Controls.AddRange([new Label { Text = name, AutoSize = true }, choices, deadline, Buttons(extend, cancel)]);
        dialog.Controls.Add(layout);
        dialog.CancelButton = cancel;
        return dialog.ShowDialog(this) == DialogResult.OK ? durations[choices.SelectedIndex] : null;
    }
}
