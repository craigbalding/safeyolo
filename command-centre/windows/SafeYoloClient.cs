using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed class SafeYoloClient : IDisposable
{
    private readonly HttpClient http;
    private readonly Uri admin;
    private readonly Uri events;
    private readonly string token;
    private readonly DeviceSession? device;
    public bool IsPaired => device != null;
    public string Host => admin.Authority;
    public string AdminEndpoint => admin.GetLeftPart(UriPartial.Authority);
    public string EventsEndpoint => events.GetLeftPart(UriPartial.Path);
    private readonly Action<string>? diagnostic;
    public string InstanceId { get; private set; }

    public SafeYoloClient(string adminUrl, string eventsUrl, string instanceId, string token,
        bool discoverInstance = false, Action<string>? diagnostic = null, DeviceSession? device = null)
    {
        admin = Endpoint(adminUrl, "https", "http");
        events = Endpoint(eventsUrl, "wss", "ws");
        InstanceId = instanceId.Trim();
        this.token = token.Trim();
        this.diagnostic = diagnostic == null ? null : entry => diagnostic($"{Host} · {entry}");
        this.device = device;
        if (device == null && this.token.Length == 0)
            throw new InvalidOperationException("Paste the Admin token from 1Password.");
        if (InstanceId.Length == 0 && !discoverInstance)
            throw new InvalidOperationException("Choose a Tailnet host to find its instance ID, or enter the expected instance ID.");
        if (InstanceId.Length == 0 && !string.Equals(admin.IdnHost, events.IdnHost, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("For instance discovery, the Admin and events URLs must use the selected Tailnet host.");
        http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    private static Uri Endpoint(string input, string secure, string loopback)
    {
        if (!Uri.TryCreate(input.Trim(), UriKind.Absolute, out var uri)
            || string.IsNullOrEmpty(uri.Host) || uri.UserInfo.Length != 0
            || uri.Query.Length != 0 || uri.Fragment.Length != 0
            || (uri.Scheme != secure && !(uri.Scheme == loopback && uri.IsLoopback)))
            throw new InvalidOperationException(
                $"Enter an endpoint using {secure} or {loopback} through a loopback tunnel.");
        return uri;
    }

    public async Task VerifyAsync(CancellationToken cancellation)
    {
        if (InstanceId.Length == 0)
            throw new InvalidOperationException("Connect to SafeYOLO before using its Admin controls.");
        var instance = await ReadAsync("/admin/instance", cancellation);
        if (instance.Text("safeyolo_instance_id") != InstanceId)
            throw new InvalidOperationException("The endpoint returned a different SafeYOLO instance ID.");
    }

    public async Task ConnectAsync(CancellationToken cancellation)
    {
        if (InstanceId.Length != 0)
        {
            await VerifyAsync(cancellation);
            return;
        }
        var instance = await ReadAsync("/admin/instance", cancellation);
        var id = instance.Text("safeyolo_instance_id");
        if (!IsInstanceId(id))
            throw new JsonException("The Admin endpoint did not return a valid SafeYOLO instance ID.");
        cancellation.ThrowIfCancellationRequested();
        InstanceId = id;
    }

    internal static bool IsInstanceId(string id) =>
        id.Length == 35 && id.StartsWith("sy-", StringComparison.Ordinal) && id.Skip(3).All(Uri.IsHexDigit);

    public Task<JsonElement> ReadAsync(string path, CancellationToken cancellation) =>
        RequestAsync(HttpMethod.Get, path, null, cancellation);

    public async Task<JsonElement> PostAsync(
        string path, object? body, CancellationToken cancellation, Action? sending = null)
    {
        await VerifyAsync(cancellation);
        cancellation.ThrowIfCancellationRequested();
        sending?.Invoke();
        return await RequestAsync(HttpMethod.Post, path, body, cancellation);
    }

    private async Task<JsonElement> RequestAsync(
        HttpMethod method, string path, object? body, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(method == HttpMethod.Post ? TimeSpan.FromSeconds(155) : TimeSpan.FromSeconds(12));
        using var request = new HttpRequestMessage(method, new Uri(admin, path));
        var bearer = device == null ? token : await device.TokenAsync(timeout.Token);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (body != null)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(body);
            // The Admin API uses Content-Length to distinguish an empty body.
            request.Content = new ByteArrayContent(bytes);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            request.Content.Headers.ContentLength = bytes.Length;
        }
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (method == HttpMethod.Post || !response.IsSuccessStatusCode)
                diagnostic?.Invoke($"{method} {path} · HTTP {(int)response.StatusCode}"
                    + (request.Content?.Headers.ContentLength is long length ? $" · Content-Length {length}" : ""));
            if (!response.IsSuccessStatusCode)
            {
                var reason = await ErrorReasonAsync(response, bearer, timeout.Token);
                var message = $"SafeYOLO returned HTTP {(int)response.StatusCode}."
                    + (reason.Length == 0 ? "" : $" {reason}");
                throw new HttpRequestException(message, null, response.StatusCode);
            }
            using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            return json.RootElement.Clone();
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            diagnostic?.Invoke($"{method} {path} · timed out");
            throw new TimeoutException("SafeYOLO did not respond before the request timed out.");
        }
        catch (HttpRequestException error) when (error.StatusCode == null)
        {
            diagnostic?.Invoke($"{method} {path} · transport error ({error.HttpRequestError})");
            throw;
        }
    }

    private async Task<string> ErrorReasonAsync(HttpResponseMessage response, string bearer, CancellationToken cancellation)
    {
        if (response.Content.Headers.ContentType?.MediaType != "application/json") return "";
        try
        {
            using var stream = await response.Content.ReadAsStreamAsync(cancellation);
            var buffer = new byte[4096];
            var count = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, cancellation);
            using var json = JsonDocument.Parse(buffer.AsMemory(0, count));
            var reason = json.RootElement.Text("error").Replace(bearer, "[redacted]", StringComparison.Ordinal);
            return new string(reason.Where(character => !char.IsControl(character)
                && char.GetUnicodeCategory(character) != System.Globalization.UnicodeCategory.Format).Take(240).ToArray());
        }
        catch (Exception error) when (error is JsonException or IOException or HttpRequestException)
        {
            return "";
        }
    }

    public async Task WatchAsync(Action refresh, Action<bool> connected, CancellationToken cancellation,
        Action<JsonElement>? observed = null)
    {
        using var transport = new HttpMessageInvoker(new SocketsHttpHandler { AllowAutoRedirect = false });
        string? epoch = null;
        long sequence = 0;
        var buffer = new byte[8192];
        while (!cancellation.IsCancellationRequested)
        {
            using var socket = new ClientWebSocket();
            try
            {
                await VerifyAsync(cancellation);
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                handshake.CancelAfter(TimeSpan.FromSeconds(12));
                var bearer = device == null ? token : await device.TokenAsync(handshake.Token);
                socket.Options.SetRequestHeader("Authorization", $"Bearer {bearer}");
                var endpoint = observed == null ? events : new UriBuilder(events) {
                    Query = epoch == null ? "replay=recent" : $"replay={epoch}.{sequence}"
                }.Uri;
                await socket.ConnectAsync(endpoint, transport, handshake.Token);
                diagnostic?.Invoke("Events · WebSocket connected");
                connected(true);
                refresh();
                using var frame = new MemoryStream();
                while (socket.State == WebSocketState.Open)
                {
                    var message = await socket.ReceiveAsync(buffer.AsMemory(), cancellation);
                    if (message.MessageType == WebSocketMessageType.Close) break;
                    if (observed != null)
                    {
                        if (frame.Length + message.Count > 9 * 1024 * 1024)
                            throw new IOException("An operator event exceeded the supported frame size.");
                        frame.Write(buffer, 0, message.Count);
                    }
                    if (!message.EndOfMessage) continue;
                    if (observed == null)
                    {
                        refresh();
                        continue;
                    }
                    using var document = JsonDocument.Parse(frame.GetBuffer().AsMemory(0, (int)frame.Length));
                    var item = document.RootElement;
                    var type = item.Text("type");
                    if (Guid.TryParse(item.Text("operator_feed_id"), out var feed)
                        && item.Field("operator_sequence") is { ValueKind: JsonValueKind.Number } number
                        && number.TryGetInt64(out var position))
                    {
                        if (epoch != feed.ToString()) { epoch = feed.ToString(); sequence = 0; }
                        if (type == "operator_replay"
                            && item.Field("count") is { ValueKind: JsonValueKind.Number } count
                            && count.TryGetInt32(out var remaining))
                            position -= remaining;
                        sequence = Math.Max(sequence, position);
                    }
                    observed(item);
                    if (type == "operator_state" || item.Field("approval").Field("required").ValueKind == JsonValueKind.True
                        || item.Text("event").StartsWith("agent.", StringComparison.Ordinal)
                        || item.Text("event").StartsWith("admin.", StringComparison.Ordinal))
                        refresh();
                    frame.SetLength(0);
                }
            }
            catch (Exception error) when (error is WebSocketException or HttpRequestException
                or OperationCanceledException or TimeoutException or InvalidOperationException or JsonException or IOException or System.Security.Cryptography.CryptographicException)
            {
                if (cancellation.IsCancellationRequested) return;
                diagnostic?.Invoke($"Events · reconnecting ({error.GetType().Name})");
            }
            finally
            {
                if (!cancellation.IsCancellationRequested) connected(false);
            }
            await Task.Delay(TimeSpan.FromSeconds(5), cancellation);
        }
    }

    public static string ApprovalPath(string id) => "/admin/approvals/" + Segment(id);

    public static string Segment(string id)
    {
        if (string.IsNullOrWhiteSpace(id) || id is "." or ".." || id.Any(char.IsControl))
            throw new InvalidOperationException("SafeYOLO returned an invalid identifier.");
        return Uri.EscapeDataString(id);
    }

    public void Dispose() => http.Dispose();
}

internal static class JsonFields
{
    public static JsonElement Field(this JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var field)
            ? field : default;

    public static string Text(this JsonElement value, string name) =>
        value.Field(name).ValueKind == JsonValueKind.String ? value.Field(name).GetString()! : "";

    public static JsonElement[] Items(this JsonElement value, string name) =>
        value.Field(name).ValueKind == JsonValueKind.Array
            ? value.Field(name).EnumerateArray().ToArray()
            : throw new JsonException($"SafeYOLO did not return the {name} list.");
}
