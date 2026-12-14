using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SafeYolo.Commander;

internal sealed record SavedConnection(ConnectionProfile Profile, string? DeviceId = null, string? KeyName = null, string? ProtectedToken = null)
{
    public override string ToString() => new Uri(Profile.AdminUrl).Authority;
}

internal sealed class DeviceSession(SavedConnection connection)
{
    private readonly SemaphoreSlim renewal = new(1, 1);
    private string? bearer;
    private long renewAt;

    public static async Task<SavedConnection> PairAsync(ConnectionProfile profile, string invite, CancellationToken cancellation)
    {
        if (!Regex.IsMatch(invite, "\\A[A-Za-z0-9_-]{43}\\z")
            || new Uri(profile.AdminUrl).Port != new Uri(profile.EventsUrl).Port)
            throw new InvalidOperationException("Use a SafeYOLO device pairing QR.");

        var name = "SafeYOLO.Commander." + Guid.NewGuid().ToString("N");
        using var key = CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters {
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing
        });
        using var signer = new ECDsaCng(key);
        try
        {
            var point = signer.ExportParameters(false).Q;
            var proof = Sign(signer, $"safeyolo-commander-pair/v1\n{profile.InstanceId}\n{invite}");
            var result = await ExchangeAsync(profile, "pair",
                new { instance_id = profile.InstanceId, invite, public_key = Encode([4, .. point.X!, .. point.Y!]), signature = proof },
                cancellation);
            var device = result.Text("device_id");
            if (!Regex.IsMatch(device, "\\Acommander-[0-9a-f]{32}\\z"))
                throw new JsonException("SafeYOLO returned an invalid device identity.");
            return new SavedConnection(profile, device, name);
        }
        catch
        {
            key.Delete();
            throw;
        }
    }

    public async Task<string> TokenAsync(CancellationToken cancellation)
    {
        await renewal.WaitAsync(cancellation);
        try
        {
            if (bearer != null && Environment.TickCount64 < renewAt) return bearer;
            var profile = connection.Profile;
            var instance = profile.InstanceId;
            var device = connection.DeviceId;
            using var key = CngKey.Open(connection.KeyName!);
            using var signer = new ECDsaCng(key);
            var result = await ExchangeAsync(profile, "challenge", new { instance_id = instance, device_id = device }, cancellation);
            var challenge = result.Text("challenge");
            if (!Regex.IsMatch(challenge, "\\A[A-Za-z0-9_-]{43}\\z"))
                throw new JsonException("SafeYOLO returned an invalid pairing challenge.");
            var proof = Sign(signer, $"safeyolo-commander-session/v1\n{instance}\n{device}\n{challenge}");
            result = await ExchangeAsync(profile, "session",
                new { instance_id = instance, device_id = device, challenge, signature = proof }, cancellation);
            var session = result.Text("session");
            if (result.Field("expires_in") is not { ValueKind: JsonValueKind.Number } expiry
                || !expiry.TryGetInt32(out var seconds) || seconds is < 30 or > 300
                || !Regex.IsMatch(session, "\\A[A-Za-z0-9_-]{43}\\z"))
                throw new JsonException("SafeYOLO returned an invalid Commander session.");
            cancellation.ThrowIfCancellationRequested();
            renewAt = Environment.TickCount64 + (seconds - 15) * 1000L;
            return bearer = session;
        }
        finally { renewal.Release(); }
    }

    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false }) {
        Timeout = TimeSpan.FromSeconds(15)
    };

    private static async Task<JsonElement> ExchangeAsync(ConnectionProfile profile, string operation, object body,
        CancellationToken cancellation)
    {
        using var response = await Http.PostAsJsonAsync(new Uri(new Uri(profile.AdminUrl), "/admin/commander/" + operation),
            body, cancellation);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"SafeYOLO {operation} returned HTTP {(int)response.StatusCode}.", null, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: cancellation);
    }

    private static string Sign(ECDsa signer, string transcript) => Encode(
        signer.SignData(Encoding.UTF8.GetBytes(transcript), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

    private static string Encode(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
