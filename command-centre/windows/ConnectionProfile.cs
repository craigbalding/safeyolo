using System.Text.Json;

namespace SafeYolo.Commander;

internal sealed record ConnectionProfile(string AdminUrl, string EventsUrl, string InstanceId)
{
    public static ConnectionProfile Read(string path)
    {
        using var file = File.OpenRead(path);
        using var document = JsonDocument.Parse(file);
        return Parse(document.RootElement);
    }

    public static ConnectionProfile Parse(JsonElement profile)
    {
        if (profile.Text("schema") != "safeyolo.commander-profile/v1"
            || profile.Text("transport") != "tailnet"
            || profile.Field("token").ValueKind != JsonValueKind.Undefined)
            throw new InvalidDataException("Choose a token-free Commander Tailnet profile.");

        var id = profile.Text("instance_id");
        var admin = Endpoint(profile.Text("admin_url"), "https", "/");
        var events = Endpoint(profile.Text("events_url"), "wss", "/admin/events");
        if (!SafeYoloClient.IsInstanceId(id)
            || !string.Equals(admin.IdnHost, events.IdnHost, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The profile must identify one SafeYOLO instance and one Tailnet host.");

        return new ConnectionProfile(admin.AbsoluteUri, events.AbsoluteUri, id);
    }

    private static Uri Endpoint(string input, string scheme, string path)
    {
        if (!Uri.TryCreate(input, UriKind.Absolute, out var url) || url.Scheme != scheme
            || url.HostNameType != UriHostNameType.Dns || !url.IdnHost.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase)
            || url.AbsolutePath != path || url.UserInfo.Length != 0 || url.Query.Length != 0 || url.Fragment.Length != 0)
            throw new InvalidDataException("The profile contains an invalid Tailnet endpoint.");
        return url;
    }
}
