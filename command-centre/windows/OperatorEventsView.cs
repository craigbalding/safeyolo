namespace SafeYolo.Commander;

internal sealed class OperatorEventsView : UserControl
{
    internal sealed record Source(string Id, string Host, OperatorEventTimeline Timeline);
    private sealed record EventRow(Source Source, OperatorEventTimeline.Group Group,
        OperatorEventTimeline.Occurrence[] Occurrences, int Count)
    {
        public string Key => Source.Id + "/" + Group.Key;
        public OperatorEventTimeline.Occurrence Latest => Occurrences.MaxBy(item => item.Time)!;
        public override string ToString() => $"{Latest.Time:g} · {Latest.Severity} · {Source.Host} · "
            + (Latest.Agent.Length == 0 ? "" : $"{Latest.Agent} · ") + $"{Latest.Summary} ({Count})";
    }

    private readonly Func<IEnumerable<Source>> sources;
    private readonly Func<string> unavailable;
    private readonly TextBox agent = new() { Width = 125, PlaceholderText = "Filter agent", AccessibleName = "Filter event agent" };
    private readonly ComboBox time = CommanderWindow.Filter("Event time range", "Retained time", "Last hour", "Last 24 hours", "Last 7 days");
    private readonly ComboBox severity = CommanderWindow.Filter("Event severity", "Any severity", "Critical", "High", "Medium", "Low", "Informational");
    private readonly ComboBox sort = CommanderWindow.Filter("Sort event groups", "Newest first", "Oldest first", "Severity ↓", "Occurrences ↓");
    private readonly Label coverage = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly ListBox groups = new() { Dock = DockStyle.Fill, AccessibleName = "Grouped events" };
    private readonly TextBox details = new() {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
        ScrollBars = ScrollBars.Vertical, AccessibleName = "Recent event occurrences"
    };
    private readonly TextBox search = new() {
        Dock = DockStyle.Fill, PlaceholderText = "Search events (Ctrl+F)", AccessibleName = "Search events"
    };
    private readonly CheckBox routine = new() { Text = "Show routine events", AutoSize = true };
    private readonly CheckBox references = new() { Text = "Show technical references", AutoSize = true };
    private readonly Button related = new() { Text = "Show related events", AutoSize = true, Enabled = false };
    private OperatorEventTimeline.Group? relatedGroup;
    private OperatorEventTimeline.Occurrence[] relatedRequests = [];
    private readonly Label results = new() { AutoSize = true, Dock = DockStyle.Fill };
    private (string Key, string Label)[] rendered = [];
    private bool updating;

    internal OperatorEventsView(Func<IEnumerable<Source>> sources, Func<string> unavailable)
    {
        this.sources = sources;
        this.unavailable = unavailable;
        Dock = DockStyle.Fill;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(10) };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.Controls.Add(coverage, 0, 0);
        layout.Controls.Add(search, 0, 1);
        var filters = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        filters.Controls.AddRange([agent, time, severity, sort, results]);
        layout.Controls.Add(filters, 0, 2);
        var panes = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        panes.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 48));
        panes.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 52));
        panes.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        groups.HorizontalScrollbar = true;
        groups.IntegralHeight = false;
        panes.Controls.Add(groups, 0, 0);
        panes.Controls.Add(details, 1, 0);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
        var filterGuide = new LinkLabel { Text = "Which events are filtered?", AutoSize = true, Margin = new(8, 6, 0, 0) };
        filterGuide.LinkClicked += (_, _) =>
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                    "https://github.com/craigbalding/safeyolo/blob/master/docs/operator-controls-627-evidence.md#live-operator-events")
                    { UseShellExecute = true });
            }
            catch (System.ComponentModel.Win32Exception) { MessageBox.Show(this, "Windows could not open the event feed guide."); }
        };
        actions.Controls.AddRange([related, references, routine, filterGuide]);
        layout.Controls.Add(actions, 0, 3);
        layout.Controls.Add(panes, 0, 4);
        Controls.Add(layout);
        groups.SelectedIndexChanged += (_, _) => { if (!updating) RenderDetails(); };
        search.TextChanged += (_, _) => RefreshRows();
        agent.TextChanged += (_, _) => RefreshRows();
        time.SelectedIndexChanged += (_, _) => RefreshRows();
        severity.SelectedIndexChanged += (_, _) => RefreshRows();
        sort.SelectedIndexChanged += (_, _) => RefreshRows();
        routine.CheckedChanged += (_, _) => RefreshRows();
        references.CheckedChanged += (_, _) => RenderDetails();
        related.Click += (_, _) => ToggleRelatedEvents();
        RefreshRows();
    }

    internal void FocusSearch()
    {
        search.Focus();
        search.SelectAll();
    }

    internal bool SelectGroup(string source, string key)
    {
        relatedGroup = null;
        relatedRequests = [];
        search.Clear();
        agent.Clear();
        time.SelectedIndex = severity.SelectedIndex = 0;
        var target = source + "/" + key;
        RefreshRows(target);
        if (groups.SelectedItem is not EventRow selected || selected.Key != target) return false;
        groups.Focus();
        return true;
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == Keys.Escape && search.Focused && search.TextLength > 0)
        {
            search.Clear();
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    internal void RefreshRows(string? key = null)
    {
        var hosts = sources().ToArray();
        coverage.Text = hosts.Length == 0 ? "Connect an instance to see its events."
            : hosts.Length == 1 ? $"{hosts[0].Host} · {hosts[0].Timeline.Coverage}"
            : $"Retained events across {hosts.Length} instances" + unavailable();
        bool requested = key != null;
        key ??= (groups.SelectedItem as EventRow)?.Key;
        var searching = !string.IsNullOrWhiteSpace(search.Text);
        var narrowed = agent.Text.Trim().Length > 0 || severity.SelectedIndex > 0 || time.SelectedIndex > 0;
        var now = DateTimeOffset.UtcNow;
        var start = time.SelectedIndex switch
        {
            1 => now.AddHours(-1),
            2 => now.AddDays(-1),
            3 => now.AddDays(-7),
            _ => DateTimeOffset.MinValue
        };
        var rows = new List<EventRow>();
        foreach (var source in hosts)
        foreach (var group in source.Timeline.Groups)
        {
            if (!(routine.Checked || searching || !group.Routine)) continue;
            if (searching && !group.Matches(search.Text) && !CommanderSearch.Matches(search.Text, source.Host)) continue;
            var occurrences = group.RetainedEvents.Where(item => item.Time >= start
                && CommanderSearch.Matches(agent.Text, item.Agent)
                && (severity.SelectedIndex <= 0 || string.Equals(item.Severity, severity.Text, StringComparison.OrdinalIgnoreCase)))
                .ToArray();
            if (occurrences.Length > 0)
                rows.Add(new EventRow(source, group, occurrences, narrowed ? occurrences.Length : group.Count));
        }
        var sorted = sort.SelectedIndex switch
        {
            1 => rows.OrderBy(row => row.Latest.Time),
            2 => rows.OrderByDescending(row => SeverityRank(row.Latest.Severity)).ThenByDescending(row => row.Latest.Time),
            3 => rows.OrderByDescending(row => row.Count).ThenByDescending(row => row.Latest.Time),
            _ => rows.OrderByDescending(row => row.Latest.Time)
        };
        var ordered = sorted.ThenBy(row => row.Key, StringComparer.Ordinal).ToArray();
        results.Text = $"{ordered.Length} event groups" + (narrowed ? " · Counts reflect retained matches" : "");
        var labels = ordered.Select(row => (row.Key, row.ToString())).ToArray();
        var top = (groups.Items.Count > 0 ? groups.Items[groups.TopIndex] as EventRow : null)?.Key;
        // Update the evidence even when a group receives a second event within the same displayed minute.
        if (labels.SequenceEqual(rendered) && !requested && ordered.Zip(groups.Items.Cast<EventRow>())
            .All(pair => pair.First.Occurrences.SequenceEqual(pair.Second.Occurrences)))
        {
            RenderDetails(ordered.FirstOrDefault(row => row.Key == key));
            return;
        }
        rendered = labels;
        updating = true;
        groups.BeginUpdate();
        try
        {
            groups.Items.Clear();
            groups.Items.AddRange(ordered);
            if (key != null)
                groups.SelectedItem = ordered.FirstOrDefault(row => row.Key == key);
            if (groups.SelectedIndex < 0 && key == null && groups.Items.Count > 0) groups.SelectedIndex = 0;
            if (top != null && !requested)
            {
                var index = Array.FindIndex(ordered, row => row.Key == top);
                if (index >= 0) groups.TopIndex = index;
            }
        }
        finally { groups.EndUpdate(); updating = false; }
        RenderDetails();
    }

    private static int SeverityRank(string value) => value.ToLowerInvariant() switch
    {
        "critical" => 5, "high" => 4, "medium" => 3, "low" => 2, "informational" => 1, _ => 0
    };

    private void ToggleRelatedEvents()
    {
        if (relatedGroup != null)
        {
            relatedGroup = null;
            relatedRequests = [];
        }
        else if (groups.SelectedItem is EventRow item)
        {
            relatedGroup = item.Group;
            relatedRequests = item.Occurrences.Where(entry => entry.RequestId.Length > 0).DistinctBy(entry => entry.RequestId).ToArray();
        }
        RenderDetails();
    }

    private void RenderDetails(EventRow? row = null)
    {
        row ??= groups.SelectedItem as EventRow;
        if (row?.Group != relatedGroup)
        {
            relatedGroup = null;
            relatedRequests = [];
        }
        related.Enabled = row != null && (relatedGroup != null || row.Occurrences.Any(item => item.RequestId.Length > 0));
        related.Text = relatedGroup == null ? "Show related events" : "Back to event details";
        var separator = Environment.NewLine + Environment.NewLine;
        var text = row == null ? "Select an event group."
            : relatedGroup != null ? DescribeRelatedEvents(row.Source.Timeline)
            : $"{row.Source.Host} · {row.Source.Timeline.Coverage}" + separator
                + $"{row.Count} {(row.Count == 1 ? "occurrence" : "occurrences")} · Latest {row.Latest.Time:g}" + separator
                + string.Join(separator, row.Occurrences.OrderByDescending(item => item.Time).Select(item => item.Format(references.Checked)));
        if (details.Text != text) details.Text = text;
    }

    private string DescribeRelatedEvents(OperatorEventTimeline timeline)
    {
        var separator = Environment.NewLine + Environment.NewLine;
        var sections = relatedRequests.Select((origin, index) =>
        {
            var events = timeline.RelatedEvents(origin).ToArray();
            var title = relatedRequests.Length == 1 ? "Related events" : $"Related events for request {index + 1} of {relatedRequests.Length}";
            var activity = events.Length == 0
                ? "No other retained events for this request. Commander only has the events the host forwarded and it still retains."
                : string.Join(separator, events.Select(item => item.Format(references.Checked)));
            return $"{title}{Environment.NewLine}Selected event at {origin.Time:G} · {origin.Summary}"
                + separator + activity;
        });
        return string.Join(separator + Environment.NewLine, sections);
    }
}
