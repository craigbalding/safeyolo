using System.Diagnostics;
using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed record TailnetHost(string DnsName, bool? Online)
{
    public override string ToString() => Online switch
    {
        true => $"{DnsName}  ·  Online",
        false => $"{DnsName}  ·  Offline",
        _ => DnsName
    };
}

internal static class TailnetHosts
{
    public static async Task<TailnetHost[]> ReadAsync()
    {
        var executable = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tailscale", "tailscale.exe");
        if (!File.Exists(executable))
            throw new InvalidOperationException("Install Tailscale on this PC and sign in to list your Tailnet hosts.");

        var command = new ProcessStartInfo(executable) {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        command.ArgumentList.Add("status");
        command.ArgumentList.Add("--json");
        using var process = Process.Start(command)
            ?? throw new InvalidOperationException("Could not start Tailscale.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var errors = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await Task.WhenAll(process.WaitForExitAsync(timeout.Token), output, errors);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill();
            throw new TimeoutException("Tailscale did not report its hosts. Check the Tailscale app and try again.");
        }
        if (process.ExitCode != 0)
            throw new InvalidOperationException("Could not read Tailscale status. Check that Tailscale is running and signed in.");
        return Parse(await output);
    }

    internal static TailnetHost[] Parse(string output)
    {
        using var document = JsonDocument.Parse(output);
        var status = document.RootElement;
        if (status.Text("BackendState") != "Running")
            throw new InvalidOperationException("Connect to your Tailnet in Tailscale, then try again.");

        var peers = status.Field("Peer");
        var nodes = peers.ValueKind == JsonValueKind.Object
            ? peers.EnumerateObject().Select(peer => peer.Value)
            : Enumerable.Empty<JsonElement>();
        return nodes.Prepend(status.Field("Self"))
            .Select(node => new TailnetHost(node.Text("DNSName").TrimEnd('.'), node.Field("Online").ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => null
            }))
            .Where(node => node.DnsName.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase)
                && Uri.CheckHostName(node.DnsName) == UriHostNameType.Dns)
            .DistinctBy(node => node.DnsName, StringComparer.OrdinalIgnoreCase)
            .OrderBy(node => node.DnsName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }
}
