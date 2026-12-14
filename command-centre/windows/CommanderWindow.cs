using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed partial class CommanderWindow : Form
{
    private readonly TextBox admin = new() { Dock = DockStyle.Fill };
    private readonly TextBox events = new() { Dock = DockStyle.Fill };
    private readonly TextBox instance = new() { Dock = DockStyle.Fill };
    private readonly TextBox token = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true };
    private readonly Button import = new() { Text = "Import profile…", AutoSize = true };
    private readonly Button chooseHost = new() { Text = "Choose Tailnet host…", AutoSize = true };
    private readonly Button connect = new() { Text = "Connect", AutoSize = true };
    private readonly Button refresh = new() { Text = "Refresh", AutoSize = true, Enabled = false };
    private readonly Button diagnostics = new() { Text = "Diagnostics…", AutoSize = true };
    private readonly TabControl workspace = new() { Dock = DockStyle.Fill };
    private readonly TabPage approvalsTab = new("Approvals");
    private readonly TabPage eventsTab = new("Events");
    private readonly TabPage agentsTab = new("Agents");
    private readonly TabPage connectionTab = new("Connection");
    private readonly TextBox approvalSearch = new() {
        Dock = DockStyle.Fill, PlaceholderText = "Search pending approvals (Ctrl+F)", AccessibleName = "Search pending approvals"
    };
    private readonly Label approvalResults = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly Label agentResults = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly TextBox agentDetails = new() {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        AccessibleName = "Selected agent status"
    };
    private Control? setupFields;
    private Control? setupActions;
    private readonly Label connectionIdentity = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly ApprovalDetails approvalDetails = new();
    private Row[] pendingRows = [];
    private JsonElement reviewedApproval;
    private bool replacingApprovals;
    private readonly Label connectionStatus = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly Label operationStatus = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly ListBox approvals = new() { Dock = DockStyle.Fill, IntegralHeight = false, HorizontalScrollbar = true, AccessibleName = "Pending approvals" };
    private readonly ListBox agents = new() { Dock = DockStyle.Fill, IntegralHeight = false, HorizontalScrollbar = true, AccessibleName = "Agents" };
    private readonly Button preview = new() { Text = "Open desktop preview", AutoSize = true, Enabled = false };
    private readonly Icon appIcon = new(typeof(CommanderWindow), "Resources.AppIcon.ico");
    private readonly Icon trayIcon = new(typeof(CommanderWindow), "Resources.TrayIcon.ico");
    private readonly NotifyIcon tray = new() { Text = "SafeYOLO Commander" };
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 1000 };
    private readonly HashSet<string> attentionAttempts = new();
    private readonly Dictionary<(string Instance, string Approval), string> uncertainDecisions = new();
    private readonly Dictionary<string, ApprovalNotice> notices = new();
    private readonly Queue<string> diagnosticEntries = new();
    private readonly OperatorEventsView eventView;
    private (string Instance, string Key)? eventBalloon;
    private string? approvalBalloon;
    private WindowsApprovalToasts? approvalToasts;
    private SafeYoloClient? client;
    private CancellationTokenSource? session;
    private string? selectedTailnetAdmin;
    private bool exiting;
    private bool acting;
    private bool findingHosts;
    private bool connecting;

    private sealed record Row(string Id, string Label, JsonElement Data, SafeYoloClient Source)
    {
        public override string ToString() => Label;
    }

    private sealed record ApprovalNotice(
        SafeYoloClient Client, JsonElement Approval, string? Option, DateTimeOffset Expires);

    public CommanderWindow()
    {
        Text = "SafeYOLO Commander";
        Icon = appIcon;
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = SystemFonts.MessageBoxFont ?? SystemFonts.DefaultFont;
        ClientSize = new Size(1080, 670);
        MinimumSize = new Size(740, 520);
        StartPosition = FormStartPosition.CenterScreen;
        eventView = new OperatorEventsView(EventSources, () => FleetCoverage(host => host.Live));
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1, RowCount = 4 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(Buttons(savedHosts, addHost, refresh, activeShares, diagnostics), 0, 0);
        layout.Controls.Add(connectionStatus, 0, 1);
        layout.Controls.Add(workspace, 0, 2);
        layout.Controls.Add(operationStatus, 0, 3);

        approvalsTab.Controls.Add(BuildApprovalsPage());
        eventsTab.Controls.Add(eventView);
        agentsTab.Controls.Add(BuildAgentsPage());
        connectionTab.Controls.Add(BuildConnectionPage());
        workspace.TabPages.AddRange([approvalsTab, eventsTab, agentsTab, connectionTab]);
        workspace.SelectedTab = connectionTab;
        Controls.Add(layout);

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Commander", null, (_, _) => ShowWindow());
        menu.Items.Add("Diagnostics…", null, (_, _) => { ShowWindow(); ShowDiagnostics(); });
        menu.Items.Add("Approvals", null, (_, _) => { ShowWindow(); workspace.SelectedTab = approvalsTab; });
        menu.Items.Add("Events", null, (_, _) => ShowEvents());
        menu.Items.Add("Exit", null, (_, _) => { exiting = true; Close(); });
        tray.ContextMenuStrip = menu;
        tray.DoubleClick += (_, _) => ShowWindow();
        tray.BalloonTipClicked += (_, _) =>
        {
            if (!acting && eventBalloon is { } notice && connections.ContainsKey(notice.Instance)) { ShowFleet(); ShowEvents(notice.Instance, notice.Key); }
            else
            {
                if (!acting && approvalBalloon != null) ShowFleet();
                ShowWindow();
                workspace.SelectedTab = client == null ? connectionTab : approvalsTab;
            }
        };
        tray.Icon = trayIcon;
        tray.Visible = true;
        Shown += (_, _) => approvalToasts ??= new WindowsApprovalToasts(DispatchNotification);

        connect.Click += async (_, _) => await ToggleConnectionAsync();
        import.Click += (_, _) => ImportProfile();
        chooseHost.Click += async (_, _) => await ChooseHostAsync();
        refresh.Click += async (_, _) => await RefreshAsync();
        diagnostics.Click += (_, _) => ShowDiagnostics();
        timer.Tick += (_, _) =>
        {
            if (IdleLockDue()) LockConnections();
            if (locked) return;
            foreach (var connection in connections.Values.ToArray())
                if (!connection.CheckingApprovals
                    && (DateTime.UtcNow >= connection.NextCheck
                        || (connection.NeedsRefresh && DateTime.UtcNow >= connection.FirstEventCheck)))
                    _ = RefreshInstanceAsync(connection);
            if (workspace.SelectedTab == eventsTab) eventView.RefreshRows();
        };
        workspace.SelectedIndexChanged += (_, _) =>
        {
            if (workspace.SelectedTab == eventsTab) eventView.RefreshRows();
        };
        approvalSearch.TextChanged += (_, _) => RenderApprovals();
        approvalAgent.TextChanged += (_, _) => RenderApprovals();
        approvalSort.SelectedIndexChanged += (_, _) => RenderApprovals();
        agentFilter.TextChanged += (_, _) => RenderFleet();
        agentState.SelectionChangeCommitted += (_, _) => RenderFleet();
        agentSort.SelectedIndexChanged += (_, _) => RenderFleet();
        approvals.SelectedIndexChanged += (_, _) => { if (!replacingApprovals) UpdateControls(); };
        agents.SelectedIndexChanged += (_, _) => UpdateControls();
        approvalDetails.Deferred += () => { approvals.ClearSelected(); approvals.Focus(); };
        approvalDetails.DecisionRequested += async (decision, option) =>
        {
            if (approvals.SelectedItem is Row selected)
                await SubmitDecisionAsync(selected.Source, selected.Data, decision, option);
        };
        preview.Click += async (_, _) => await PreviewAsync();
        connectionStatus.Text = "Disconnected";
        InitializeConnections();
        UpdateControls();
    }

    private Control BuildConnectionPage()
    {
        var page = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1, RowCount = 6, AutoScroll = true };
        for (var row = 0; row < 6; row++) page.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var fields = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, RowCount = 4 };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (var (label, field) in new[] {
            ("Admin &URL", admin), ("Live &events URL", events), ("Expected &instance ID", instance), ("Admin &token", token)
        })
        {
            field.AccessibleName = label.Replace("&", "");
            fields.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left });
            fields.Controls.Add(field);
        }
        admin.PlaceholderText = "https://your-safeyolo-host";
        events.PlaceholderText = "wss://your-safeyolo-host/admin/events";
        setupActions = Buttons(chooseHost, import, pairHost);
        setupFields = fields;
        page.Controls.Add(setupActions, 0, 0);
        page.Controls.Add(setupFields, 0, 1);
        page.Controls.Add(Buttons(connect, forgetHost, rememberToken), 0, 2);
        page.Controls.Add(connectionIdentity, 0, 3);
        page.Controls.Add(Buttons(lockCommander, lockSettings), 0, 4);
        var version = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
        page.Controls.Add(new Label {
            Text = $"Version {version?.ToString(3)} · Build {Application.ProductVersion.Split('+').Last()}",
            AutoSize = true
        }, 0, 5);
        return page;
    }

    private Control BuildApprovalsPage()
    {
        var page = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(10), ColumnCount = 2, RowCount = 3 };
        page.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42));
        page.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58));
        page.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        page.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        page.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        page.Controls.Add(approvalSearch, 0, 0);
        page.Controls.Add(Buttons(approvalAgent, approvalSort, approvalResults), 0, 1);
        page.Controls.Add(approvals, 0, 2);
        page.Controls.Add(approvalDetails, 1, 0);
        page.SetRowSpan(approvalDetails, 3);
        return page;
    }

    private Control BuildAgentsPage()
    {
        var page = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(10), ColumnCount = 2, RowCount = 3 };
        page.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42));
        page.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58));
        page.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        page.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        page.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var filters = Buttons(agentFilter, agentState, agentSort, agentResults);
        page.Controls.Add(filters, 0, 0);
        page.SetColumnSpan(filters, 2);
        page.Controls.Add(agents, 0, 1);
        page.Controls.Add(agentDetails, 1, 1);
        page.Controls.Add(Buttons(preview), 1, 2);
        return page;
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == Keys.Escape && approvalSearch.Focused && approvalSearch.TextLength > 0)
        {
            approvalSearch.Clear();
            return true;
        }
        if (keyData == (Keys.Control | Keys.F))
        {
            if (workspace.SelectedTab == eventsTab)
                eventView.FocusSearch();
            else
            {
                workspace.SelectedTab = approvalsTab;
                approvalSearch.Focus();
                approvalSearch.SelectAll();
            }
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    private static FlowLayoutPanel Buttons(params Control[] controls)
    {
        var panel = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true };
        panel.Controls.AddRange(controls);
        return panel;
    }

    private void ShowWindow()
    {
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!exiting && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        Microsoft.Win32.SystemEvents.SessionSwitch -= WindowsSessionChanged;
        access.Cancel();
        foreach (var id in connections.Keys.ToArray()) StopConnection(id);
        access.Dispose();
        approvalToasts?.Dispose();
        timer.Dispose();
        tray.Dispose();
        trayIcon.Dispose();
        appIcon.Dispose();
        base.OnFormClosing(e);
    }

    private async Task ToggleConnectionAsync()
    {
        if (locked || connecting) return;
        if (client is { } active)
        {
            disconnectedByOperator.Add(active.InstanceId);
            StopConnection(active.InstanceId);
            UpdateConnectionStatus();
            return;
        }

        connecting = true;
        operationStatus.Text = "";
        UpdateControls();
        var cancellation = access.Token;
        var remember = rememberToken.Checked;
        SafeYoloClient? candidate = null;
        try
        {
            if (savedHosts.SelectedItem is SavedConnection paired
                && (paired.DeviceId != null || paired.ProtectedToken != null) && token.Text.Length == 0)
            {
                await ResumeSavedConnectionAsync(paired, cancellation);
                return;
            }
            var adminUrl = admin.Text.Trim();
            var eventsUrl = events.Text.Trim();
            var discover = string.Equals(selectedTailnetAdmin, adminUrl, StringComparison.OrdinalIgnoreCase);
            var enteredToken = token.Text.Trim();
            candidate = new SafeYoloClient(adminUrl, eventsUrl, instance.Text, enteredToken, discover, RecordDiagnostic);
            token.Clear();
            connectionStatus.Text = $"Verifying {candidate.Host}…";
            await candidate.ConnectAsync(cancellation);
            cancellation.ThrowIfCancellationRequested();
            var id = candidate.InstanceId;
            var previous = settings.Connections.FirstOrDefault(item => item.Profile.InstanceId == id);
            string? protectedToken = null;
            var protectionFailed = false;
            if (remember && previous?.DeviceId == null)
            {
                try { protectedToken = await ProtectTokenAsync(enteredToken); }
                catch (Exception error) when (error is System.Security.Cryptography.CryptographicException or System.Runtime.InteropServices.COMException
                    or UnauthorizedAccessException or InvalidOperationException)
                {
                    protectionFailed = true;
                    RecordDiagnostic($"{candidate.Host} · Windows could not protect the Admin token ({error.GetType().Name})");
                }
            }
            cancellation.ThrowIfCancellationRequested();
            var saved = previous?.DeviceId != null ? previous
                : new SavedConnection(new(adminUrl, eventsUrl, id), ProtectedToken: protectedToken);
            if (previous?.DeviceId != null && (previous.Profile.AdminUrl != adminUrl || previous.Profile.EventsUrl != eventsUrl))
                throw new InvalidOperationException("This instance is already paired. Select its saved connection.");
            StopConnection(id);
            settings = settings with { Connections = settings.Connections.Where(item => item != previous).Append(saved).ToArray() };
            PopulateHosts(id);
            TrackConnection(candidate);
            candidate = null;
            ShowFleet();
            var persisted = SaveSettings();
            if (protectionFailed && persisted)
                operationStatus.Text = "Connected. The instance is saved, but Windows could not remember the Admin token.";
        }
        catch (Exception error) when (RequestError(error) || error is FormatException or System.Runtime.InteropServices.COMException)
        {
            if (cancellation.IsCancellationRequested) return;
            operationStatus.Text = error is HttpRequestException { StatusCode: System.Net.HttpStatusCode.Unauthorized }
                ? "Admin token rejected. Paste this instance’s token from 1Password."
                : error.Message;
            token.Focus();
        }
        finally
        {
            candidate?.Dispose();
            connecting = false;
            UpdateControls();
        }
        await RefreshAsync();
    }

    private void ImportProfile()
    {
        using var picker = new OpenFileDialog {
            Title = "Import a token-free Commander profile",
            Filter = "JSON files (*.json)|*.json",
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            var profile = ConnectionProfile.Read(picker.FileName);
            selectedTailnetAdmin = null;
            instance.PlaceholderText = "";
            admin.Text = profile.AdminUrl;
            events.Text = profile.EventsUrl;
            instance.Text = profile.InstanceId;
            token.Clear();
            token.Focus();
            operationStatus.Text = "Profile loaded. Paste the Admin token for this instance from 1Password.";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            operationStatus.Text = error is JsonException ? "The selected file is not valid JSON." : error.Message;
        }
    }

    private void RecordDiagnostic(string entry)
    {
        lock (diagnosticEntries)
        {
            if (diagnosticEntries.Count >= 100) diagnosticEntries.Dequeue();
            diagnosticEntries.Enqueue($"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}  {entry}");
        }
    }

    private void ShowDiagnostics()
    {
        string entries;
        lock (diagnosticEntries) entries = string.Join(Environment.NewLine, diagnosticEntries);
        var lines = new List<string> {
            "SafeYOLO Commander diagnostics",
            $"Version: {Application.ProductVersion}",
            $"View: {savedHosts.SelectedItem ?? AllInstances}",
            ""
        };
        if (locked) lines.Add("Commander is locked.");
        else if (settings.Connections.Length == 0) lines.Add("No saved SafeYOLO instances.");
        else foreach (var saved in settings.Connections)
        {
            var profile = saved.Profile;
            connections.TryGetValue(profile.InstanceId, out var active);
            lines.Add($"{saved} · {profile.InstanceId}");
            lines.Add($"Admin: {active?.Client.AdminEndpoint ?? DiagnosticEndpoint(profile.AdminUrl)} · {active?.AdminStatus ?? "Disconnected"}");
            lines.Add($"Events: {active?.Client.EventsEndpoint ?? DiagnosticEndpoint(profile.EventsUrl)} · "
                + (active == null ? "Disconnected" : active.Timeline.Coverage));
            if (active != null)
                lines.Add($"Approvals: {(active.ApprovalsCurrent ? "Current" : "Unavailable or stale")} · "
                    + $"Agents: {(active.AgentsCurrent ? "Current" : "Unavailable or stale")}");
            lines.Add("");
        }
        lines.Add(entries.Length > 0 ? entries : "No requests recorded in this session.");
        var report = string.Join(Environment.NewLine, lines);
        using var dialog = new Form {
            Text = "Commander diagnostics", Icon = appIcon, StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(710, 365), AutoScaleMode = AutoScaleMode.Dpi
        };
        var content = new TextBox { Text = report, Dock = DockStyle.Fill, Multiline = true,
            ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, AccessibleName = "Diagnostic report" };
        var copy = new Button { Text = "Copy diagnostics", AutoSize = true };
        var close = new Button { Text = "Close", AutoSize = true, DialogResult = DialogResult.Cancel };
        copy.Click += (_, _) =>
        {
            try { Clipboard.SetText(report); copy.Text = "Copied"; }
            catch (System.Runtime.InteropServices.ExternalException) { content.SelectAll(); content.Focus(); }
        };
        var actions = Buttons(copy, close);
        actions.Dock = DockStyle.Bottom;
        dialog.Controls.Add(content);
        dialog.Controls.Add(actions);
        dialog.CancelButton = close;
        dialog.ShowDialog(this);
    }

    private static string DiagnosticEndpoint(string input) =>
        Uri.TryCreate(input, UriKind.Absolute, out var uri)
            && uri.Scheme is "http" or "https" or "ws" or "wss" && uri.Host.Length > 0
            ? $"{uri.Scheme}://{uri.Authority}" : "Unavailable";

    private void ShowEvents() => ShowEvents("", "");

    private void ShowEvents(string source, string key)
    {
        ShowWindow();
        workspace.SelectedTab = eventsTab;
        if (key.Length == 0) eventView.RefreshRows();
        else if (!eventView.SelectGroup(source, key))
            operationStatus.Text = "This notification’s event group is unavailable. Showing retained events.";
    }

    private void AnnounceEvent(SafeYoloClient source, string message, string key = "")
    {
        if (locked) return;
        var summary = $"{source.Host} · {message}";
        if (approvalToasts?.TryShowEvent(summary, source.InstanceId, key) == true) return;
        approvalBalloon = null;
        eventBalloon = (source.InstanceId, key);
        tray.ShowBalloonTip(5000, "SafeYOLO event", summary, ToolTipIcon.Warning);
    }

    private async Task ChooseHostAsync()
    {
        findingHosts = true;
        operationStatus.Text = "Reading hosts from Tailscale…";
        UpdateControls();
        try
        {
            var hosts = await TailnetHosts.ReadAsync();
            if (IsDisposed || Disposing) return;
            if (hosts.Length == 0)
            {
                operationStatus.Text = "Tailscale reported no hosts with MagicDNS names.";
                return;
            }
            operationStatus.Text = "";
            using var dialog = new Form {
                Text = "Choose a Tailnet host", ClientSize = new Size(620, 375),
                Icon = appIcon,
                StartPosition = FormStartPosition.CenterParent, AutoScaleMode = AutoScaleMode.Dpi
            };
            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1 };
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(new Label {
                Text = "Choose the host where SafeYOLO runs.", AutoSize = true
            });
            var list = new ListBox { Dock = DockStyle.Fill, AccessibleName = "Tailnet hosts" };
            list.Items.AddRange(hosts);
            layout.Controls.Add(list);
            var port = new NumericUpDown {
                Minimum = 1, Maximum = 65535, Value = 9443, Width = 90,
                AccessibleName = "Admin port"
            };
            layout.Controls.Add(Buttons(new Label { Text = "Admin port", AutoSize = true, Anchor = AnchorStyles.Left }, port));
            var select = new Button { Text = "Use host", DialogResult = DialogResult.OK, AutoSize = true, Enabled = false };
            var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, AutoSize = true };
            Uri.TryCreate(admin.Text, UriKind.Absolute, out var currentAdmin);
            list.SelectedIndexChanged += (_, _) =>
            {
                select.Enabled = list.SelectedIndex >= 0;
                port.Value = currentAdmin is { Scheme: "https" } && list.SelectedItem is TailnetHost peer
                    && string.Equals(currentAdmin.IdnHost, peer.DnsName, StringComparison.OrdinalIgnoreCase)
                    && currentAdmin.Port > 0 ? currentAdmin.Port : 9443;
            };
            layout.Controls.Add(Buttons(select, cancel));
            dialog.Controls.Add(layout);
            dialog.AcceptButton = select;
            dialog.CancelButton = cancel;
            if (dialog.ShowDialog(this) != DialogResult.OK || list.SelectedItem is not TailnetHost host) return;

            var endpoint = new UriBuilder("https", host.DnsName, (int)port.Value).Uri.AbsoluteUri;
            if (!string.Equals(admin.Text.Trim(), endpoint, StringComparison.OrdinalIgnoreCase))
            {
                admin.Text = endpoint;
                events.Text = $"wss://{host.DnsName}:9444/admin/events";
                instance.Clear();
                token.Clear();
            }
            selectedTailnetAdmin = endpoint;
            instance.PlaceholderText = "Found when you connect";
            operationStatus.Text = "Paste the Admin token from 1Password, then select Connect.";
        }
        catch (Exception error) when (error is JsonException or TimeoutException
            or InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            if (!IsDisposed && !Disposing)
                operationStatus.Text = error is JsonException ? "Could not read the Tailscale host list." : error.Message;
        }
        finally
        {
            findingHosts = false;
            if (!IsDisposed && !Disposing) UpdateControls();
        }
    }

    private async Task RefreshAsync()
    {
        await RetrySavedConnectionsAsync();
        await Task.WhenAll(VisibleConnections.ToArray().Select(RefreshInstanceAsync));
    }

    private void UpdateControls()
    {
        var connected = client != null;
        var editable = !locked && !connected && !findingHosts && !connecting;
        savedHosts.Enabled = addHost.Enabled = !locked && !connecting && !acting && !findingHosts;
        forgetHost.Enabled = savedHosts.Enabled && SelectedHost != null;
        pairHost.Enabled = editable;
        rememberToken.Enabled = editable;
        rememberToken.Visible = !locked && !connected;
        if (setupFields != null) setupFields.Visible = !locked && !connected;
        if (setupActions != null) setupActions.Visible = !locked && !connected;
        connect.Visible = !locked;
        forgetHost.Visible = !locked;
        lockCommander.Text = locked ? "Unlock…" : "Lock";
        lockCommander.Enabled = !unlocking;
        lockSettings.Enabled = !locked;
        activeShares.Enabled = !locked && connected && !acting;
        connect.Text = connected ? "Disconnect" : "Connect";
        connect.Enabled = !locked && !acting && !findingHosts && !connecting;
        import.Enabled = chooseHost.Enabled = editable;
        admin.Enabled = events.Enabled = instance.Enabled = token.Enabled = editable;
        refresh.Enabled = !locked && !acting && (VisibleConnections.Any(host => !host.CheckingApprovals)
            || settings.Connections.Any(saved => (SelectedHost == null || saved.Profile.InstanceId == SelectedHost)
                && !disconnectedByOperator.Contains(saved.Profile.InstanceId)
                && !connections.ContainsKey(saved.Profile.InstanceId) && !reconnecting.Contains(saved.Profile.InstanceId)
                && (saved.DeviceId != null || saved.ProtectedToken != null)));
        var selected = approvals.SelectedItem as Row;
        reviewedApproval = selected?.Data ?? default;
        approvalDetails.Present(reviewedApproval, !acting && selected != null
            && FindConnection(selected.Source)?.ApprovalsCurrent == true && CanDecide(selected.Source, reviewedApproval),
            selected?.Source.Host);
        var selectedAgent = agents.SelectedItem as Row;
        preview.Visible = selectedAgent?.Source.IsPaired != true;
        preview.Enabled = !acting && selectedAgent is { Source.IsPaired: false }
            && FindConnection(selectedAgent.Source)?.AgentsCurrent == true;
        var agentText = selectedAgent == null ? "Select an agent to see its reported status."
            : $"{selectedAgent.Source.Host}{Environment.NewLine}{DescribeAgent(selectedAgent.Data)}";
        if (agentDetails.Text != agentText) agentDetails.Text = agentText;
        connectionIdentity.Text = locked ? "Unlock Commander to use your saved connections." : !connected
            ? "Choose a Tailnet host to find its instance ID, or use a profile for custom endpoints."
            : connecting ? "Verifying SafeYOLO’s instance identity…"
            : $"Verified instance: {client!.InstanceId}{Environment.NewLine}Live events: {(FindConnection(client)?.Live == true ? "connected" : "waiting for feed")}";
        approvalsTab.Text = pendingRows.Length == 0 ? "Approvals" : $"Approvals ({pendingRows.Length})";
        UpdateApprovalResults();
        agentResults.Text = $"{agents.Items.Count} agents" + FleetCoverage(host => host.AgentsCurrent);
        UpdateConnectionStatus();
    }

    private void UpdateConnectionStatus()
    {
        if (locked)
        {
            connectionStatus.Text = "Commander locked";
            return;
        }

        var scope = settings.Connections.Where(saved => SelectedHost == null || saved.Profile.InstanceId == SelectedHost).ToArray();
        if (scope.Length != 1)
        {
            var verified = scope.Count(saved => connections.TryGetValue(saved.Profile.InstanceId, out var item) && item.AdminVerified);
            connectionStatus.Text = scope.Length == 0 ? "Disconnected" : $"{verified} of {scope.Length} instances connected";
            return;
        }

        var id = scope[0].Profile.InstanceId;
        var state = connections.TryGetValue(id, out var active) && active.AdminVerified ? "Connected · Verified"
            : reconnecting.Contains(id) || connecting ? "Reconnecting…" : "Disconnected";
        connectionStatus.Text = $"{state}{Environment.NewLine}{scope[0]}";
    }

    private static Row ApprovalRow(SafeYoloClient source, JsonElement item) => new(
        RowKey(source, item.Text("approval_id")),
        OperatorEventTimeline.SafeText($"{item.Text("agent")} · {source.Host} · {item.Field("approval").Text("approval_type").Replace('_', ' ')} · {item.Field("approval").Text("target")}")
            + (item.Text("status") == "pending" ? "" : " · Unavailable"), item, source);

    private static string DescribeAgent(JsonElement item)
    {
        var lines = new List<string> {
            $"Agent: {AgentValue(item, "name")}",
            $"Agent process: {AgentValue(item, "agent_state")}",
            $"Sandbox: {AgentValue(item, "sandbox_state")}"
        };
        var problem = item.Text("runtime_error") is { Length: > 0 } error ? error : item.Text("error");
        if (problem.Length > 0) lines.Add($"Reported problem: {OperatorEventTimeline.SafeText(problem)}");
        if (item.Text("next_action") is { Length: > 0 } guidance)
            lines.Add($"Host guidance: {OperatorEventTimeline.SafeText(guidance)}");
        if (item.Text("agent_id") is { Length: > 0 } id)
            lines.Add($"{Environment.NewLine}Agent ID: {OperatorEventTimeline.SafeText(id)}");
        return string.Join(Environment.NewLine, lines);
    }

    private static string AgentValue(JsonElement item, string field) =>
        item.Text(field) is { Length: > 0 } value ? OperatorEventTimeline.SafeText(value) : "unavailable";

    private void RenderApprovals(string? select = null)
    {
        replacingApprovals = true;
        try
        {
            var previouslySelected = approvals.SelectedItem as Row;
            var matching = pendingRows.Where(row =>
            {
                var request = row.Data.Field("approval");
                return CommanderSearch.Matches(approvalAgent.Text, row.Data.Text("agent"))
                    && CommanderSearch.Matches(approvalSearch.Text, row.Source.Host,
                    row.Data.Text("agent"), request.Text("approval_type").Replace('_', ' '),
                    request.Text("approval_type"), request.Text("target"), row.Data.Text("host"),
                    row.Data.Text("summary"), row.Id, row.Data.Text("request_id"));
            });
            var ordered = (approvalSort.SelectedIndex switch
            {
                1 => matching.OrderBy(row => row.Data.Text("agent")).ThenBy(row => row.Source.Host),
                2 => matching.OrderBy(row => row.Data.Field("approval").Text("approval_type")).ThenBy(row => row.Source.Host),
                _ => matching.OrderBy(row => row.Source.Host)
            }).ToArray();
            if (select == null && previouslySelected != null
                && ordered.FirstOrDefault(row => row.Id == previouslySelected.Id) is { } matchingSelection
                && ApprovalDetails.ReviewContent(matchingSelection.Data) != ApprovalDetails.ReviewContent(previouslySelected.Data))
            {
                approvals.ClearSelected();
                operationStatus.Text = "The selected approval changed. Select it again to review the current scope and effects.";
            }
            ReplaceRows(approvals, ordered, select);
        }
        finally { replacingApprovals = false; }
        UpdateControls();
    }

    private void UpdateApprovalResults()
    {
        approvalResults.Text = $"{approvals.Items.Count} of {pendingRows.Length} pending"
            + FleetCoverage(host => host.ApprovalsCurrent);
    }

    private static void ReplaceRows(ListBox list, IEnumerable<Row> rows, string? select = null)
    {
        var updated = rows.ToArray();
        var selected = select ?? (list.SelectedItem as Row)?.Id;
        if (!updated.SequenceEqual(list.Items.Cast<Row>(), RowContentComparer.Instance))
        {
            var top = list.Items.Count == 0 ? null : (list.Items[list.TopIndex] as Row)?.Id;
            list.BeginUpdate();
            try
            {
                list.Items.Clear();
                list.Items.AddRange(updated);
                list.SelectedIndex = selected is { Length: > 0 }
                    ? Array.FindIndex(updated, row => row.Id == selected) : -1;
                var topIndex = top == null ? -1 : Array.FindIndex(updated, row => row.Id == top);
                if (select == null && topIndex >= 0) list.TopIndex = topIndex;
            }
            finally { list.EndUpdate(); }
        }
        if (select != null)
            list.SelectedIndex = Array.FindIndex(updated, row => row.Id == select);
    }

    private sealed class RowContentComparer : IEqualityComparer<Row>
    {
        public static readonly RowContentComparer Instance = new();
        public bool Equals(Row? left, Row? right) => left?.Id == right?.Id && left?.Source == right?.Source
            && left?.Label == right?.Label && left?.Data.GetRawText() == right?.Data.GetRawText();
        public int GetHashCode(Row row) => StringComparer.Ordinal.GetHashCode(row.Id);
    }

    private bool CanDecide(SafeYoloClient selected, JsonElement approval) =>
        approval.Text("approval_id").Length > 0 && approval.Text("request_id").Length > 0
        && approval.Field("approval").Text("approval_type") != "commander_setup"
        && !uncertainDecisions.ContainsKey((selected.InstanceId, approval.Text("approval_id")));

    private void NotifyApproval(SafeYoloClient selected, JsonElement approval)
    {
        var now = DateTimeOffset.Now;
        foreach (var key in notices.Where(item => item.Value.Expires <= now).Select(item => item.Key).ToArray())
            notices.Remove(key);

        var notification = ApprovalNotification.Create(approval, selected.Host, CanDecide(selected, approval));
        var id = Guid.NewGuid().ToString("N");
        var expires = now.AddMinutes(30);
        notices.Add(id, new ApprovalNotice(selected, approval, notification.Option, expires));
        if (approvalToasts?.TryShow(id, notification, expires) == true) return;
        notices.Remove(id);
        approvalBalloon = selected.InstanceId;
        eventBalloon = null;
        tray.ShowBalloonTip(5000, "SafeYOLO approval pending", $"{selected.Host} · Open Commander to review the request.", ToolTipIcon.Info);
    }

    private void DispatchNotification(string arguments)
    {
        if (IsDisposed || Disposing || !IsHandleCreated) return;
        try { BeginInvoke(new Action(async () => await ActivateNotificationAsync(arguments))); }
        catch (InvalidOperationException) when (IsDisposed || Disposing || !IsHandleCreated) { }
    }

    private async Task ActivateNotificationAsync(string arguments)
    {
        if (string.IsNullOrEmpty(arguments)) return;
        var parts = arguments.Split(':', 2);
        if (parts.Length == 2 && parts[0] == "event")
        {
            var target = parts[1].Split(':', 2);
            if (!acting && target.Length == 2 && connections.ContainsKey(target[0])) { ShowFleet(); ShowEvents(target[0], target[1]); }
            else
            {
                ShowEvents();
                operationStatus.Text = "This notification belongs to an instance whose events are no longer displayed.";
            }
            return;
        }
        if (parts.Length != 2 || parts[0] is not ("approve" or "review")
            || !Guid.TryParseExact(parts[1], "N", out _)) return;
        if (!notices.TryGetValue(parts[1], out var notice) || notice.Expires <= DateTimeOffset.Now
            || FindConnection(notice.Client) is not { } connection)
        {
            ShowWindow();
            operationStatus.Text = "This notification is no longer active. Check Approvals on the connected instance.";
            return;
        }
        if (acting)
        {
            ShowWindow();
            operationStatus.Text = "A decision is in progress. Wait for its result, then check Approvals.";
            return;
        }

        if (parts[0] == "approve" && notice.Option is { } option)
        {
            notices.Remove(parts[1]);
            await SubmitDecisionAsync(notice.Client, notice.Approval, "approve", option, inline: true);
            return;
        }

        ShowWindow();
        workspace.SelectedTab = approvalsTab;
        var selected = notice.Client;
        var cancellation = connection.Lifetime.Token;
        try
        {
            await selected.VerifyAsync(cancellation);
            var pending = await FindPendingAsync(selected, notice.Approval, cancellation);
            if (acting || FindConnection(selected) == null) return;
            if (pending.ValueKind != JsonValueKind.Undefined)
            {
                ShowFleet();
                approvalSearch.Clear();
                approvalAgent.Clear();
                var row = ApprovalRow(selected, pending);
                connection.Pending = connection.Pending.Where(item => item.Text("approval_id") != pending.Text("approval_id")).Append(pending).ToArray();
                RenderFleet();
                RenderApprovals(row.Id);
                approvals.Focus();
            }
            else
                await ShowMissingApprovalAsync(selected, notice.Approval, cancellation);
        }
        catch (Exception error) when (RequestError(error))
        {
            if (FindConnection(selected) != null) operationStatus.Text = $"Could not load this approval. {error.Message}";
        }
    }

    private static async Task<JsonElement> FindPendingAsync(
        SafeYoloClient selected, JsonElement approval, CancellationToken cancellation)
    {
        var snapshot = await selected.ReadAsync("/admin/approvals", cancellation);
        return snapshot.Items("approvals").FirstOrDefault(item =>
            item.Text("approval_id") == approval.Text("approval_id")
            && item.Text("request_id") == approval.Text("request_id")
            && item.Text("status") == "pending");
    }

    private async Task ShowMissingApprovalAsync(SafeYoloClient selected, JsonElement approval, CancellationToken cancellation)
    {
        var outcome = await ReadOutcomeAsync(selected, approval.Text("approval_id"), approval.Text("request_id"), cancellation);
        if (FindConnection(selected) != null)
            operationStatus.Text = outcome is { } recorded ? OutcomeText(recorded)
                : "This request is no longer pending. Its outcome is unavailable.";
    }

    private async Task SubmitDecisionAsync(SafeYoloClient selected, JsonElement approval,
        string decision, string? option, bool inline = false)
    {
        if (acting || FindConnection(selected) is not { } connection || (!inline && !connection.ApprovalsCurrent)) return;
        var cancellation = connection.Lifetime.Token;
        var id = approval.Text("approval_id");
        var requestId = approval.Text("request_id");
        if (!CanDecide(selected, approval))
        {
            if (inline) ShowWindow();
            operationStatus.Text = "This request can no longer be decided here. Check Approvals.";
            return;
        }

        acting = true;
        UpdateControls();
        var submitted = false;
        var confirmed = false;
        try
        {
            var path = SafeYoloClient.ApprovalPath(id);
            operationStatus.Text = $"{selected.Host} · Checking the reviewed approval…";
            await selected.VerifyAsync(cancellation);
            var fresh = await FindPendingAsync(selected, approval, cancellation);
            if (fresh.ValueKind == JsonValueKind.Undefined)
            {
                await ShowMissingApprovalAsync(selected, approval, cancellation);
                return;
            }
            if (ApprovalDetails.ReviewContent(fresh) != ApprovalDetails.ReviewContent(approval))
            {
                operationStatus.Text = "The approval changed. Select it again to review the current request.";
                return;
            }

            var body = new Dictionary<string, string> { ["decision"] = decision };
            if (option != null) body["option"] = option;
            var selection = fresh.Field("result").Text("selection_revision");
            if (selection.Length > 0) body["expected_selection_revision"] = selection;
            operationStatus.Text = $"{selected.Host} · Waiting for SafeYOLO to record the decision…";
            var outcome = await selected.PostAsync(path, body, cancellation, () =>
            {
                submitted = true;
                uncertainDecisions[(selected.InstanceId, id)] = requestId;
            });
            if (!IsOutcome(outcome, id, requestId))
                throw new JsonException("SafeYOLO did not return the recorded outcome for this request.");
            uncertainDecisions.Remove((selected.InstanceId, id));
            ShowDecision(outcome, approval);
            confirmed = outcome.Text("status") == "approved";
        }
        catch (Exception error) when (RequestError(error))
        {
            if (FindConnection(selected) == null) return;
            if (submitted)
            {
                var outcome = await ReadOutcomeAsync(selected, id, requestId, cancellation);
                if (FindConnection(selected) == null) return;
                if (outcome is { } recorded)
                {
                    uncertainDecisions.Remove((selected.InstanceId, id));
                    ShowDecision(recorded, approval);
                    confirmed = recorded.Text("status") == "approved";
                }
                else if (error is HttpRequestException { StatusCode: >= System.Net.HttpStatusCode.BadRequest
                    and < System.Net.HttpStatusCode.InternalServerError })
                {
                    uncertainDecisions.Remove((selected.InstanceId, id));
                    operationStatus.Text = $"SafeYOLO refused the decision. {error.Message} Review the refreshed request.";
                }
                else operationStatus.Text = $"Decision outcome unknown for {id}. Commander will check that approval again.";
            }
            else operationStatus.Text = error.Message;
        }
        finally
        {
            if (FindConnection(selected) != null)
            {
                if (inline)
                {
                    if (confirmed) approvalToasts?.ShowOutcome($"{selected.Host} · Approval recorded.");
                    else ShowWindow();
                }
                acting = false;
                connection.NeedsRefresh = true;
                await RefreshInstanceAsync(connection);
            }
        }
    }

    private static async Task<JsonElement?> ReadOutcomeAsync(
        SafeYoloClient selected, string approvalId, string requestId, CancellationToken cancellation)
    {
        try
        {
            await selected.VerifyAsync(cancellation);
            var outcome = await selected.ReadAsync(SafeYoloClient.ApprovalPath(approvalId), cancellation);
            return IsOutcome(outcome, approvalId, requestId) ? outcome : null;
        }
        catch (Exception error) when (RequestError(error)) { return null; }
    }

    private static bool IsOutcome(JsonElement outcome, string approvalId, string requestId) =>
        outcome.Text("approval_id") == approvalId && outcome.Text("request_id") == requestId
        && outcome.Text("status") is "approved" or "rejected" or "expired" or "superseded";

    private static string OutcomeText(JsonElement outcome)
    {
        var result = outcome.Field("result");
        return string.Join(" · ", new[] { outcome.Text("status"), outcome.Text("effect"),
            result.Text("status"), result.Field("diagnostic").Text("message") }.Where(text => text.Length > 0));
    }

    private void ShowDecision(JsonElement outcome, JsonElement approval)
    {
        operationStatus.Text = OutcomeText(outcome);
        if (outcome.Text("status") == "approved" && outcome.Field("result").Text("status") == "started"
            && outcome.Field("operator_preview") is { ValueKind: JsonValueKind.Object } desktop)
        {
            var agentId = approval.Field("approval").Field("scope_hint").Text("agent_id");
            OpenDesktop(desktop, agentId.Length > 0 ? agentId : desktop.Text("agent_id"));
        }
    }

    private async Task PreviewAsync()
    {
        if (acting || agents.SelectedItem is not Row row || FindConnection(row.Source) is not { AgentsCurrent: true } host) return;
        var selected = row.Source;
        var agentId = row.Data.Text("agent_id");
        acting = true;
        UpdateControls();
        operationStatus.Text = $"Requesting a desktop preview for {row.Data.Text("name")} on {selected.Host}…";
        try
        {
            var desktop = await selected.PostAsync(
                $"/admin/agents/{SafeYoloClient.Segment(agentId)}/desktop/present", null, host.Lifetime.Token);
            if (FindConnection(selected) != null) OpenDesktop(desktop, agentId);
        }
        catch (Exception error) when (RequestError(error))
        {
            if (FindConnection(selected) != null)
                operationStatus.Text = $"Could not confirm the preview for {row.Data.Text("name")}. {error.Message}";
        }
        finally
        {
            if (FindConnection(selected) != null)
            {
                acting = false;
                UpdateControls();
            }
        }
    }

    private void OpenDesktop(JsonElement desktop, string agentId)
    {
        if (agentId.Length == 0 || desktop.Text("agent_id") != agentId)
        {
            operationStatus.Text = "SafeYOLO returned another agent’s preview.";
            return;
        }
        OpenPreviewLink(desktop);
    }

    private void OpenPreviewLink(JsonElement desktop)
    {
        if (desktop.Text("unlock_code") is not { Length: > 0 } code
            || !Uri.TryCreate(desktop.Text("url"), UriKind.Absolute, out var url)
            || url.Scheme is not ("http" or "https") || url.UserInfo.Length != 0)
        {
            operationStatus.Text = "SafeYOLO returned an invalid preview handoff.";
            return;
        }
        try
        {
            Clipboard.SetText(code);
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            ShowPreviewHandoff(url, code);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true });
            operationStatus.Text = $"{desktop.Text("agent")} · Unlock code copied. Paste it into the browser’s Unlock preview page.";
        }
        catch (System.ComponentModel.Win32Exception)
        {
            ShowPreviewHandoff(url, code);
        }
    }

    private void ShowPreviewHandoff(Uri url, string code)
    {
        operationStatus.Text = "Preview is ready. Open the URL and paste the unlock code.";
        using var dialog = new Form {
            Text = "Open preview", ClientSize = new Size(620, 135),
            Icon = appIcon,
            StartPosition = FormStartPosition.CenterParent
        };
        var fields = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1 };
        fields.Controls.Add(new Label { Text = "Open the preview URL in your browser, then enter the unlock code.", AutoSize = true });
        fields.Controls.Add(new TextBox { Text = url.AbsoluteUri, ReadOnly = true, Dock = DockStyle.Fill, AccessibleName = "Preview URL" });
        fields.Controls.Add(new TextBox { Text = code, ReadOnly = true, Dock = DockStyle.Fill, AccessibleName = "Unlock code" });
        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        fields.Controls.Add(close);
        dialog.Controls.Add(fields);
        dialog.CancelButton = close;
        dialog.ShowDialog(this);
    }

    private static bool RequestError(Exception error) => error is HttpRequestException or JsonException
        or OperationCanceledException or TimeoutException or InvalidOperationException or System.Security.Cryptography.CryptographicException;
}
