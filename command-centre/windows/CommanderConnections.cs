using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;
using Windows.Security.Credentials.UI;
using ZXing;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.DataProtection;

namespace SafeYolo.Commander;

internal partial class CommanderWindow
{
    private sealed class ConnectedInstance(SafeYoloClient client)
    {
        public SafeYoloClient Client { get; } = client;
        public CancellationTokenSource Lifetime { get; } = new();
        public OperatorEventTimeline Timeline { get; } = new();
        public bool Live { get; set; }
        public bool NeedsRefresh { get; set; } = true;
        public bool CheckingApprovals { get; set; }
        public JsonElement[] Pending { get; set; } = [];
        public JsonElement[] Inventory { get; set; } = [];
        public bool AdminVerified { get; set; } = true;
        public string AdminStatus { get; set; } = "Identity verified";
        public bool ApprovalsCurrent { get; set; }
        public bool AgentsCurrent { get; set; }
        public DateTimeOffset AgentUpdated { get; set; }
        public DateTime NextCheck { get; set; }
        public DateTime FirstEventCheck { get; set; }
    }

    private static readonly string SettingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SafeYOLO", "Commander", "connections.json");
    private sealed record ConnectionSettings(SavedConnection[] Connections, string? Selected, int LockMinutes = 60);
    private ConnectionSettings settings = new([], null);
    private const string AllInstances = "All instances";
    private readonly Dictionary<string, ConnectedInstance> connections = new();
    private readonly Dictionary<string, string> reconnectErrors = new();
    private readonly HashSet<string> reconnecting = new();
    private readonly HashSet<string> disconnectedByOperator = new();
    private readonly ComboBox savedHosts = new() {
        DropDownStyle = ComboBoxStyle.DropDownList, Width = 310, AccessibleName = "SafeYOLO instance"
    };
    private readonly Button addHost = new() { Text = "Add instance…", AutoSize = true };
    private readonly Button forgetHost = new() { Text = "Forget…", AutoSize = true };
    private readonly CheckBox rememberToken = new() {
        Text = "Remember Admin token on this PC", AutoSize = true
    };
    private readonly Button pairHost = new() { Text = "Pair device…", AutoSize = true };
    private readonly Button lockCommander = new() { Text = "Lock", AutoSize = true };
    private readonly Button lockSettings = new() { Text = "Lock settings…", AutoSize = true };
    private readonly Button activeShares = new() { Text = "Active shares…", AutoSize = true, Enabled = false };
    private bool changingHost;
    private bool locked;
    private bool unlocking;
    private long idleSince = Environment.TickCount64;
    private CancellationTokenSource access = new();

    private string? SelectedHost => (savedHosts.SelectedItem as SavedConnection)?.Profile.InstanceId;

    private void InitializeConnections()
    {
        try
        {
            if (File.Exists(SettingsPath))
                settings = JsonSerializer.Deserialize<ConnectionSettings>(File.ReadAllText(SettingsPath)) ?? settings;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            operationStatus.Text = "Saved connections could not be loaded.";
        }
        PopulateHosts(null);
        savedHosts.SelectedIndexChanged += (_, _) =>
        {
            if (changingHost || acting || connecting || locked) return;
            var page = workspace.SelectedTab;
            SelectHost(savedHosts.SelectedItem as SavedConnection);
            workspace.SelectedTab = page;
        };
        addHost.Click += (_, _) => { SelectHost(null); workspace.SelectedTab = connectionTab; };
        forgetHost.Click += (_, _) => ForgetConnection();
        pairHost.Click += async (_, _) => await PairFromClipboardAsync();
        lockCommander.Click += async (_, _) =>
        {
            if (locked) await UnlockAsync();
            else LockConnections();
        };
        lockSettings.Click += (_, _) => ChangeLockTimeout();
        activeShares.Click += async (_, _) => await ShowActiveSharesAsync();
        SystemEvents.SessionSwitch += WindowsSessionChanged;
        Shown += async (_, _) => await ResumeSavedConnectionsAsync();
        timer.Start();
    }

    private bool SaveSettings()
    {
        var temporary = SettingsPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
            File.WriteAllText(temporary, JsonSerializer.Serialize(settings));
            File.Move(temporary, SettingsPath, true);
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            operationStatus.Text = "Could not save Commander settings. Changes may be lost when you exit.";
            RecordDiagnostic($"Could not save Windows connection settings ({error.GetType().Name})");
            return false;
        }
        finally
        {
            try { File.Delete(temporary); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        }
    }

    private void PopulateHosts(string? id)
    {
        changingHost = true;
        savedHosts.Items.Clear();
        savedHosts.Items.Add(AllInstances);
        savedHosts.Items.AddRange(settings.Connections.Cast<object>().ToArray());
        savedHosts.SelectedItem = (object?)settings.Connections.FirstOrDefault(item => item.Profile.InstanceId == id) ?? AllInstances;
        changingHost = false;
    }

    private void SelectHost(SavedConnection? saved)
    {
        var id = saved?.Profile.InstanceId;
        if (client?.InstanceId != id || id == null) ClearSelection();
        changingHost = true;
        savedHosts.SelectedItem = (object?)saved ?? AllInstances;
        changingHost = false;
        selectedTailnetAdmin = null;
        admin.Text = saved?.Profile.AdminUrl ?? "";
        events.Text = saved?.Profile.EventsUrl ?? "";
        instance.Text = id ?? "";
        token.Clear();
        rememberToken.Checked = saved?.ProtectedToken != null;
        operationStatus.Text = id != null && reconnectErrors.TryGetValue(id, out var failure) ? failure : "";
        if (id != null && connections.TryGetValue(id, out var connected)) DisplayConnection(connected);
        RenderFleet();
    }

    private void DisplayConnection(ConnectedInstance connection)
    {
        client = connection.Client;
        session = connection.Lifetime;
        workspace.SelectedTab = approvalsTab;
        UpdateControls();
    }

    private void TrackConnection(SafeYoloClient connected)
    {
        reconnectErrors.Remove(connected.InstanceId);
        disconnectedByOperator.Remove(connected.InstanceId);
        var connection = new ConnectedInstance(connected);
        connections.Add(connected.InstanceId, connection);
        _ = WatchConnectionAsync(connection);
    }

    private async Task WatchConnectionAsync(ConnectedInstance connection)
    {
        var source = connection.Client;
        var cancellation = connection.Lifetime.Token;
        try
        {
            await source.WatchAsync(
                () =>
                {
                    connection.NeedsRefresh = true;

                },
                available =>
                {
                    connection.Live = available;
                    connection.NeedsRefresh = true;
                    if (connection.Timeline.Connection(available) is { } gap)
                        AnnounceEvent(source, gap);
                },
                cancellation,
                frame =>
                {
                    var (alert, health) = connection.Timeline.Observe(frame);
                    if (health != null) AnnounceEvent(source, health);
                    if (alert != null) AnnounceEvent(source, alert.Summary, alert.Key);
                });
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
    }

    private async Task RefreshInstanceAsync(ConnectedInstance connection)
    {
        if (connection.CheckingApprovals || locked) return;
        var source = connection.Client;
        var cancellation = connection.Lifetime.Token;
        connection.CheckingApprovals = true;
        connection.NeedsRefresh = false;
        connection.FirstEventCheck = DateTime.UtcNow.AddSeconds(5);
        try
        {
            await source.VerifyAsync(cancellation);
            connection.AdminVerified = true;
            connection.AdminStatus = "Identity verified";
            await Task.WhenAll(ReadApprovalsAsync(), ReadAgentsAsync());
            if (FindConnection(source) != null) RenderFleet();
            if (connection.ApprovalsCurrent && !cancellation.IsCancellationRequested)
                await ClaimNotificationsAsync(source, connection.Pending, cancellation);
        }
        catch (Exception error) when (RequestError(error))
        {
            if (FindConnection(source) != null)
            {
                connection.ApprovalsCurrent = connection.AgentsCurrent = false;
                connection.AdminVerified = false;
                connection.AdminStatus = error is HttpRequestException { StatusCode: { } status }
                    ? $"Verification failed (HTTP {(int)status})" : $"Verification failed ({error.GetType().Name})";
                RecordDiagnostic($"{source.Host} · Could not verify instance ({error.GetType().Name})");
            }
        }
        finally
        {
            connection.CheckingApprovals = false;
            connection.NextCheck = DateTime.UtcNow.AddSeconds(connection.Live ? 30 : 10);
            if (FindConnection(source) != null) RenderFleet();
        }

        async Task ReadApprovalsAsync()
        {
            try
            {
                var response = await source.ReadAsync("/admin/approvals", cancellation);
                cancellation.ThrowIfCancellationRequested();
                connection.Pending = response.Items("approvals").Where(item => item.Text("status") == "pending").ToArray();
                connection.ApprovalsCurrent = true;
            }
            catch (Exception error) when (RequestError(error))
            {
                connection.ApprovalsCurrent = false;
                return;
            }
            foreach (var entry in uncertainDecisions.Where(item => item.Key.Instance == source.InstanceId).ToArray())
            {
                var outcome = await ReadOutcomeAsync(source, entry.Key.Approval, entry.Value, cancellation);
                if (outcome is not { } recorded || cancellation.IsCancellationRequested) continue;
                uncertainDecisions.Remove(entry.Key);
                operationStatus.Text = $"{source.Host} · {OutcomeText(recorded)}";
            }
        }

        async Task ReadAgentsAsync()
        {
            try
            {
                var response = await source.ReadAsync("/admin/agents", cancellation);
                cancellation.ThrowIfCancellationRequested();
                connection.Inventory = response.Items("agents");
                connection.AgentUpdated = DateTimeOffset.Now;
                connection.AgentsCurrent = true;
            }
            catch (Exception error) when (RequestError(error))
            {
                connection.AgentsCurrent = false;
            }
        }
    }

    private async Task ClaimNotificationsAsync(SafeYoloClient source, JsonElement[] pending, CancellationToken cancellation)
    {
        foreach (var approval in pending)
        {
            cancellation.ThrowIfCancellationRequested();
            var id = approval.Text("approval_id");
            var key = source.InstanceId + "/" + id;
            if (id.Length == 0 || !attentionAttempts.Add(key)) continue;
            if (source.IsPaired)
            {
                // Device sessions can't claim host-wide attention. Deduplicate locally.
                NotifyApproval(source, approval);
                continue;
            }
            try
            {
                var claim = await source.PostAsync(SafeYoloClient.ApprovalPath(id) + "/attention", new { }, cancellation);
                if (!cancellation.IsCancellationRequested && claim.Field("notify").ValueKind == JsonValueKind.True)
                    NotifyApproval(source, approval);
            }
            catch (Exception error) when (RequestError(error))
            {
                attentionAttempts.Remove(key);
                if (!cancellation.IsCancellationRequested)
                    RecordDiagnostic($"{source.Host} · Could not claim approval notification ({error.GetType().Name})");
            }
        }
    }

    private void StopConnection(string id)
    {
        if (!connections.Remove(id, out var connection)) return;
        if (ReferenceEquals(client, connection.Client)) ClearSelection();
        connection.Lifetime.Cancel();
        connection.Client.Dispose();
        connection.Lifetime.Dispose();
        foreach (var key in notices.Where(item => item.Value.Client == connection.Client).Select(item => item.Key).ToArray())
            notices.Remove(key);
        attentionAttempts.RemoveWhere(key => key.StartsWith(id + "/", StringComparison.Ordinal));
        RenderFleet();
    }

    private void ClearSelection()
    {
        client = null;
        session = null;
        approvals.ClearSelected();
        agents.ClearSelected();
        workspace.SelectedTab = connectionTab;
        UpdateControls();
    }

    private void ForgetConnection()
    {
        if (savedHosts.SelectedItem is not SavedConnection saved) return;
        if (MessageBox.Show(this, $"Remove {saved} and its connection credentials from this PC?",
            "Forget SafeYOLO instance", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK) return;
        if (saved.KeyName is { } name)
        {
            try
            {
                if (CngKey.Exists(name))
                {
                    using var key = CngKey.Open(name);
                    key.Delete();
                }
            }
            catch (CryptographicException)
            {
                operationStatus.Text = "Windows could not remove the device key. The connection is still saved.";
                return;
            }
        }
        StopConnection(saved.Profile.InstanceId);
        settings = settings with { Connections = settings.Connections.Where(item => item != saved).ToArray() };
        PopulateHosts(null);
        SelectHost(null);
        reconnectErrors.Remove(saved.Profile.InstanceId);
        disconnectedByOperator.Remove(saved.Profile.InstanceId);
        SaveSettings();
    }

    private void WindowsSessionChanged(object sender, SessionSwitchEventArgs args)
    {
        if (args.Reason == SessionSwitchReason.SessionLock && IsHandleCreated && !IsDisposed)
            BeginInvoke((Action)LockConnections);
    }

    private void LockConnections()
    {
        if (locked) return;
        locked = true;
        acting = false;
        access.Cancel();
        foreach (var dialog in OwnedForms) dialog.Close();
        foreach (var id in connections.Keys.ToArray()) StopConnection(id);
        ClearSelection();
        notices.Clear();
        approvalBalloon = null;
        eventBalloon = null;
        approvalToasts?.Clear();
        token.Clear();
        connectionStatus.Text = "Commander locked";
        operationStatus.Text = "";
        UpdateControls();
    }

    private async Task UnlockAsync()
    {
        if (unlocking) return;
        unlocking = true;
        UpdateControls();
        try
        {
            var result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(
                Handle, "Unlock SafeYOLO Commander");
            if (result != UserConsentVerificationResult.Verified)
            {
                operationStatus.Text = $"Windows Hello could not verify you ({result}).";
                return;
            }
            access.Dispose();
            access = new();
            locked = false;
            idleSince = Environment.TickCount64;
            await ResumeSavedConnectionsAsync();
        }
        catch (Exception error) when (error is System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
            operationStatus.Text = "Windows Hello is unavailable. Reopen Commander to start another Windows session.";
        }
        finally
        {
            unlocking = false;
            UpdateControls();
        }
    }

    private async Task ResumeSavedConnectionsAsync()
    {
        var loadError = operationStatus.Text;
        ShowFleet();
        if (settings.Connections.Length == 0) workspace.SelectedTab = connectionTab;
        await RetrySavedConnectionsAsync();
        if (locked || IsDisposed || Disposing) return;
        if (settings.Connections.Length == 1 && connections.Count == 0 && !connecting)
        {
            SelectHost(settings.Connections[0]);
            workspace.SelectedTab = connectionTab;
            if (operationStatus.Text.Length == 0)
                operationStatus.Text = "Connection saved. Paste its Admin token from 1Password to reconnect.";
        }
        else if (settings.Connections.Length == 0 && loadError.Length > 0)
            operationStatus.Text = loadError;
        UpdateControls();
    }

    private Task RetrySavedConnectionsAsync()
    {
        if (locked) return Task.CompletedTask;
        var cancellation = access.Token;
        return Task.WhenAll(settings.Connections.Where(item =>
            (SelectedHost == null || item.Profile.InstanceId == SelectedHost)
            && !disconnectedByOperator.Contains(item.Profile.InstanceId)
            && (item.DeviceId != null || item.ProtectedToken != null))
            .Select(saved => ResumeSavedConnectionAsync(saved, cancellation)));
    }

    private async Task ResumeSavedConnectionAsync(SavedConnection saved, CancellationToken cancellation)
    {
        var profile = saved.Profile;
        var id = profile.InstanceId;
        if (connections.ContainsKey(id) || !reconnecting.Add(id)) return;
        UpdateConnectionStatus();
        SafeYoloClient? connected = null;
        var openingCredential = true;
        try
        {
            var password = saved.ProtectedToken == null ? "" : await UnprotectTokenAsync(saved.ProtectedToken);
            openingCredential = false;
            cancellation.ThrowIfCancellationRequested();
            connected = new SafeYoloClient(profile.AdminUrl, profile.EventsUrl, id, password,
                diagnostic: RecordDiagnostic, device: saved.DeviceId == null ? null : new DeviceSession(saved));
            await connected.ConnectAsync(cancellation);
            cancellation.ThrowIfCancellationRequested();
            if (!settings.Connections.Contains(saved) || connections.ContainsKey(id))
            {
                connected.Dispose();
                return;
            }
            TrackConnection(connected);
            if (SelectedHost == id) DisplayConnection(connections[id]);
            RenderFleet();
        }
        catch (Exception error) when (RequestError(error) || error is System.FormatException or System.Runtime.InteropServices.COMException
            or UnauthorizedAccessException)
        {
            connected?.Dispose();
            if (cancellation.IsCancellationRequested || !settings.Connections.Contains(saved)) return;
            var reason = openingCredential
                ? "Windows could not open the remembered Admin token. Paste it again from 1Password."
                : error is HttpRequestException { StatusCode: System.Net.HttpStatusCode.Unauthorized }
                    ? (saved.DeviceId == null ? "The host rejected the remembered Admin token. Paste its current token."
                        : "The host rejected the device session. Check the pairing.")
                    : $"Could not reconnect ({error.GetType().Name}). Check the host and retry.";
            reconnectErrors[id] = $"{saved} · {reason}";
            RecordDiagnostic(reconnectErrors[id]);
            if (SelectedHost == id || SelectedHost == null)
                operationStatus.Text = reconnectErrors[id];
        }
        finally
        {
            reconnecting.Remove(id);
            if (!IsDisposed && !Disposing && !cancellation.IsCancellationRequested) UpdateControls();
        }
    }

    private static async Task<string> ProtectTokenAsync(string value)
    {
        var provider = new DataProtectionProvider("LOCAL=user");
        return CryptographicBuffer.EncodeToBase64String(await provider.ProtectAsync(
            CryptographicBuffer.ConvertStringToBinary(value, BinaryStringEncoding.Utf8)));
    }

    private static async Task<string> UnprotectTokenAsync(string value)
    {
        var provider = new DataProtectionProvider();
        return CryptographicBuffer.ConvertBinaryToString(BinaryStringEncoding.Utf8,
            await provider.UnprotectAsync(CryptographicBuffer.DecodeFromBase64String(value)));
    }

    private void ChangeLockTimeout()
    {
        using var dialog = new Form {
            Text = "Commander lock settings", ClientSize = new Size(420, 120),
            StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog
        };
        var minutes = new NumericUpDown { Minimum = 0, Maximum = 1440, Value = Math.Clamp(settings.LockMinutes, 0, 1440) };
        var save = new Button { Text = "Save", AutoSize = true, DialogResult = DialogResult.OK };
        var controls = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, Padding = new(12) };
        controls.Controls.Add(new Label { Text = "Lock after Windows is idle for this many minutes (0 = off)", AutoSize = true });
        controls.Controls.Add(Buttons(minutes, save));
        dialog.Controls.Add(controls);
        dialog.AcceptButton = save;
        if (dialog.ShowDialog(this) != DialogResult.OK || locked) return;
        settings = settings with { LockMinutes = (int)minutes.Value };
        SaveSettings();
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct LastInput
    {
        public uint Size;
        public uint Tick;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool GetLastInputInfo(ref LastInput input);

    private bool IdleLockDue()
    {
        if (locked || acting || settings.LockMinutes < 1 || connections.Count == 0) return false;
        var input = new LastInput { Size = 8 };
        var windowsIdle = GetLastInputInfo(ref input) ? unchecked((uint)Environment.TickCount - input.Tick) : 0;
        var limit = TimeSpan.FromMinutes(settings.LockMinutes).TotalMilliseconds;
        return windowsIdle >= limit && Environment.TickCount64 - idleSince >= limit;
    }

    private async Task PairFromClipboardAsync()
    {
        connecting = true;
        UpdateControls();
        var cancellation = access.Token;
        try
        {
            var payload = Clipboard.ContainsImage() ? ReadPairingImage() : Clipboard.GetText();
            if (string.IsNullOrWhiteSpace(payload))
            {
                operationStatus.Text = "Run safeyolo configure commander-pair on the host. Copy a screenshot of the QR, then select Pair device again.";
                return;
            }
            using var json = JsonDocument.Parse(payload);
            var profile = ConnectionProfile.Parse(json.RootElement);
            var invite = json.RootElement.Text("pairing_invite");
            if (MessageBox.Show(this, $"Pair this PC with {new Uri(profile.AdminUrl).Authority}?",
                "Pair SafeYOLO Commander", MessageBoxButtons.OKCancel) != DialogResult.OK) return;
            cancellation.ThrowIfCancellationRequested();
            var previous = settings.Connections.FirstOrDefault(item => item.Profile.InstanceId == profile.InstanceId);
            var saved = await DeviceSession.PairAsync(profile, invite, cancellation);
            if (previous?.KeyName is { } oldKey && CngKey.Exists(oldKey))
            {
                try { using var key = CngKey.Open(oldKey); key.Delete(); }
                catch (CryptographicException) { RecordDiagnostic("Windows could not remove the previous device key."); }
            }
            StopConnection(profile.InstanceId);
            settings = settings with { Connections = settings.Connections.Where(item => item != previous).Append(saved).ToArray() };
            PopulateHosts(profile.InstanceId);
            SelectHost(saved);
            await ResumeSavedConnectionAsync(saved, cancellation);
            if (connections.ContainsKey(profile.InstanceId)) ShowFleet();
            SaveSettings();
        }
        catch (Exception error) when (RequestError(error) || error is IOException or System.Runtime.InteropServices.ExternalException)
        {
            if (!cancellation.IsCancellationRequested)
                operationStatus.Text = error is JsonException ? "Clipboard does not contain a SafeYOLO pairing QR." : error.Message;
        }
        finally
        {
            connecting = false;
            UpdateControls();
        }
    }

    private static string? ReadPairingImage()
    {
        using var image = Clipboard.GetImage();
        if (image == null || image.Width > 4000 || image.Height > 3000) return null;
        using var bitmap = new Bitmap(image.Width, image.Height, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var graphics = Graphics.FromImage(bitmap)) graphics.DrawImageUnscaled(image, 0, 0);
        var bits = bitmap.LockBits(new Rectangle(0, 0, bitmap.Width, bitmap.Height),
            System.Drawing.Imaging.ImageLockMode.ReadOnly, bitmap.PixelFormat);
        try
        {
            var bytes = new byte[bits.Stride * bits.Height];
            System.Runtime.InteropServices.Marshal.Copy(bits.Scan0, bytes, 0, bytes.Length);
            var reader = new BarcodeReaderGeneric {
                Options = new ZXing.Common.DecodingOptions { TryHarder = true, PossibleFormats = [BarcodeFormat.QR_CODE] }
            };
            return reader.Decode(bytes, bitmap.Width, bitmap.Height, RGBLuminanceSource.BitmapFormat.BGRA32)?.Text;
        }
        finally { bitmap.UnlockBits(bits); }
    }
}
