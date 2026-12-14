using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed partial class CommanderWindow
{
    private readonly TextBox agentFilter = new() { Width = 140, PlaceholderText = "Filter agent", AccessibleName = "Filter agent" };
    private readonly TextBox approvalAgent = new() { Width = 140, PlaceholderText = "Filter agent", AccessibleName = "Filter agent" };
    private readonly ComboBox agentState = Filter("Agent state", "Any state");
    private readonly ComboBox agentSort = Filter("Sort agents", "Agent name", "Instance", "Agent state", "Last update ↓", "Pending approvals ↓");
    private readonly ComboBox approvalSort = Filter("Sort approvals", "Instance", "Agent", "Action");

    internal static ComboBox Filter(string name, params string[] choices)
    {
        var box = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = name, Width = 132 };
        box.Items.AddRange(choices);
        box.SelectedIndex = 0;
        return box;
    }

    private ConnectedInstance? FindConnection(SafeYoloClient source) =>
        connections.TryGetValue(source.InstanceId, out var item) && item.Client == source ? item : null;

    private IEnumerable<ConnectedInstance> VisibleConnections => connections.Values.Where(item =>
        SelectedHost == null || item.Client.InstanceId == SelectedHost);

    private string FleetCoverage(Func<ConnectedInstance, bool> current)
    {
        var ids = settings.Connections.Where(item => SelectedHost == null || item.Profile.InstanceId == SelectedHost);
        var unavailable = ids.Where(item => !connections.TryGetValue(item.Profile.InstanceId, out var entry) || !current(entry))
            .Select(item => item.ToString()).ToArray();
        return unavailable.Length == 0 ? "" : $" · Unavailable or stale: {string.Join(", ", unavailable)}";
    }

    private void RenderFleet()
    {
        var hosts = VisibleConnections.ToArray();
        pendingRows = hosts.SelectMany(host => host.Pending.Select(item => ApprovalRow(host.Client, item))).ToArray();
        RenderApprovals();
        var rows = hosts.SelectMany(host => host.Inventory.Select(item =>
        {
            var name = item.Text("name");
            var id = item.Text("agent_id");
            var count = host.Pending.Count(approval =>
                approval.Field("action").Text("agent_id") is { Length: > 0 } owner
                    ? owner == id : approval.Text("agent") == name && name.Length > 0);
            return new
            {
                Host = host,
                Item = item,
                Name = name,
                State = AgentValue(item, "agent_state"),
                Count = count
            };
        })).ToArray();

        var states = rows.Select(row => row.State).Distinct(StringComparer.Ordinal).Order().Prepend("Any state").ToArray();
        if (!agentState.Items.Cast<string>().SequenceEqual(states))
        {
            var selected = agentState.SelectedItem as string;
            agentState.Items.Clear();
            agentState.Items.AddRange(states);
            agentState.SelectedIndex = Math.Max(0, Array.IndexOf(states, selected));
        }
        var matching = rows.Where(row => CommanderSearch.Matches(agentFilter.Text, row.Name)
            && (agentState.SelectedIndex <= 0 || Equals(agentState.SelectedItem, row.State)));
        var sorted = agentSort.SelectedIndex switch
        {
            1 => matching.OrderBy(row => row.Host.Client.Host).ThenBy(row => row.Name),
            2 => matching.OrderBy(row => row.State).ThenBy(row => row.Name),
            3 => matching.OrderByDescending(row => row.Host.AgentUpdated).ThenBy(row => row.Name),
            4 => matching.OrderByDescending(row => row.Count).ThenBy(row => row.Name),
            _ => matching.OrderBy(row => row.Name).ThenBy(row => row.Host.Client.Host)
        };
        ReplaceRows(agents, sorted.Select(row =>
        {
            var source = row.Host.Client;
            var id = row.Item.Text("agent_id");
            var label = $"{AgentValue(row.Item, "name")} · {source.Host} · {row.State}"
                + $" · {row.Host.AgentUpdated.ToLocalTime():g}"
                + (row.Host.ApprovalsCurrent ? $" · {row.Count} pending" : " · Pending count unavailable")
                + (row.Host.AgentsCurrent ? "" : " · Stale");
            return new Row(RowKey(source, id), label, row.Item, source);
        }));
        eventView.RefreshRows();
        UpdateControls();
    }

    private static string RowKey(SafeYoloClient source, string id) => $"{source.InstanceId}/{id}";

    private IEnumerable<OperatorEventsView.Source> EventSources() => VisibleConnections.Select(host =>
        new OperatorEventsView.Source(host.Client.InstanceId, host.Client.Host, host.Timeline));

    private void ShowFleet()
    {
        changingHost = true;
        savedHosts.SelectedIndex = 0;
        changingHost = false;
        SelectHost(null);
        workspace.SelectedTab = approvalsTab;
    }
}
