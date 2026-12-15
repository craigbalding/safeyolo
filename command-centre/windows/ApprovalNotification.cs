using System.Globalization;
using System.Text.Json;
using System.Xml.Linq;

namespace SafeYolo.Commander;

internal sealed record ApprovalNotification(string Context, string Message, string? Option)
{
    internal XElement CreateToast(string key)
    {
        var review = $"review:{key}";
        return new XElement("toast", new XAttribute("launch", review),
            new XElement("visual", new XElement("binding", new XAttribute("template", "ToastGeneric"),
                new XElement("text", "SafeYOLO approval"),
                Context.Length > 0 ? new XElement("text", Context) : null,
                new XElement("text", new XAttribute("hint-maxLines", 4), Message))),
            new XElement("actions",
                Option != null ? Button("Approve", $"approve:{key}") : null,
                Button("Review…", review)));
    }

    private static XElement Button(string label, string arguments) =>
        new("action", new XAttribute("content", label), new XAttribute("arguments", arguments),
            new XAttribute("activationType", "foreground"));

    internal static ApprovalNotification Create(JsonElement item, string owner, bool canDecide)
    {
        var agent = item.Text("agent");
        var context = Fits(agent, 35) ? $"{agent} · {owner}" : owner;
        var request = item.Field("approval");
        var options = item.Field("options").ValueKind == JsonValueKind.Array ? item.Items("options") : [];
        var action = item.Field("action");
        var kind = action.Text("kind");
        var defaultOption = item.Text("default_option");
        if (defaultOption.Length == 0)
        {
            // Match the native resolver when no named option is supplied.
            defaultOption = options.Length == 1 ? options[0].Text("id")
                : kind == "gateway_route" ? "once" : "persistent";
        }
        var option = options.FirstOrDefault(choice => defaultOption.Length > 0
            && choice.Text("id") == defaultOption && choice.Text("status") is "" or "available");
        if (canDecide && item.Text("status") == "pending" && Fits(agent, 35) && Fits(owner, 100)
            && option.ValueKind != JsonValueKind.Undefined
            && item.Field("assessment_changed").ValueKind != JsonValueKind.True)
        {
            var message = Scope(action, option, request, agent);
            if (message != null && Fits(message, 100))
                return new ApprovalNotification(context, message, defaultOption);
        }

        return new ApprovalNotification(context, "Open the request to review its scope and available options.", null);
    }

    private static string? Scope(JsonElement action, JsonElement option, JsonElement request, string agent)
    {
        var id = option.Text("id");
        var kind = action.Text("kind");
        if (kind == "network_allow" && id == "persistent")
        {
            var host = Destination(action);
            return host == null ? null : $"Allow {agent} to reach {host} until removed.";
        }

        if (kind == "gateway_route" && id is "once" or "session" or "remembered"
            && action.Text("github_operation").Length == 0
            && action.Field("irreversible").ValueKind == JsonValueKind.False
            && option.Field("parameters").Field("ttl_seconds").ValueKind == JsonValueKind.Number
            && option.Field("parameters").Field("ttl_seconds").TryGetInt64(out var ttl) && ttl > 0)
        {
            var destination = Destination(action);
            var method = action.Text("method");
            var path = action.Text("path");
            var service = action.Text("service");
            if (destination == null || !Fits(method, 10) || !Fits(path, 55) || !Fits(service, 30))
                return null;
            var lifetime = id == "session" ? $"until restart or {ttl} s"
                : id == "once" ? $"one use, expires in {ttl} s" : $"expires in {ttl} s";
            return $"Allow {method} {path} on {service} ({destination}) · {lifetime}.";
        }

        if (kind == "operator_action" && request.Text("approval_type") == "desktop_present"
            && id == "once" && action.Text("action_id") == "desktop.present"
            && action.Field("parameters").Text("browser_url").Length == 0
            && action.Field("parameters").Field("ttl_seconds").ValueKind == JsonValueKind.Number
            && action.Field("parameters").Field("ttl_seconds").TryGetInt64(out var seconds) && seconds > 0
            && action.Text("presentation") is "local" or "tailnet")
            return $"Open this agent’s {action.Text("presentation")} desktop preview for up to {seconds} s.";

        return null;
    }

    private static string? Destination(JsonElement action)
    {
        var host = action.Text("host");
        if (Uri.CheckHostName(host) == UriHostNameType.Unknown || !Fits(host, 75)) return null;
        var port = action.Field("port");
        if (port.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) return $"{host} (all ports)";
        return port.ValueKind == JsonValueKind.Number && port.TryGetInt32(out var number) && number is > 0 and <= 65535
            ? $"{(host.Contains(':') ? $"[{host}]" : host)}:{number}"
            : null;
    }

    private static bool Fits(string text, int limit) =>
        text.Length > 0 && text.Length <= limit
        && !text.Any(character => char.IsControl(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format);
}
