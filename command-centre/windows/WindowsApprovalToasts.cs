using System.Xml.Linq;
using Microsoft.Toolkit.Uwp.Notifications;
using Windows.Data.Xml.Dom;
using Windows.UI.Notifications;

namespace SafeYolo.Commander;

internal sealed class WindowsApprovalToasts : IDisposable
{
    private readonly OnActivated activated;
    private readonly string group = Guid.NewGuid().ToString("N")[..16];

    public WindowsApprovalToasts(Action<string> onActivation)
    {
        activated = args => onActivation(args.Argument);
        ToastNotificationManagerCompat.OnActivated += activated;
    }

    public bool TryShow(string key, ApprovalNotification notification, DateTimeOffset expires) =>
        Show(notification.CreateToast(key), expires, group);

    public void ShowOutcome(string message)
    {
        var xml = new XElement("toast",
            new XElement("visual", new XElement("binding", new XAttribute("template", "ToastGeneric"),
                new XElement("text", "SafeYOLO approval"), new XElement("text", message))),
            new XElement("audio", new XAttribute("silent", "true")));
        Show(xml, DateTimeOffset.Now.AddMinutes(2), group);
    }

    public bool TryShowEvent(string summary, string instance, string key)
    {
        var review = $"event:{instance}:{key}";
        var xml = new XElement("toast", new XAttribute("launch", review),
            new XElement("visual", new XElement("binding", new XAttribute("template", "ToastGeneric"),
                new XElement("text", "SafeYOLO event"), new XElement("text", summary))),
            new XElement("actions", new XElement("action", new XAttribute("content", "View events…"),
                new XAttribute("arguments", review), new XAttribute("activationType", "foreground"))));
        return Show(xml, DateTimeOffset.Now.AddMinutes(30), group);
    }

    private static bool Show(XElement xml, DateTimeOffset expires, string group)
    {
        try
        {
            var document = new XmlDocument();
            document.LoadXml(xml.ToString(SaveOptions.DisableFormatting));
            var notifier = ToastNotificationManagerCompat.CreateToastNotifier();
            if (notifier.Setting != NotificationSetting.Enabled) return false;
            notifier.Show(new ToastNotification(document) { ExpirationTime = expires, Group = group });
            return true;
        }
        catch (Exception error) when (error is InvalidOperationException or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException or ArgumentException or TypeInitializationException)
        {
            return false;
        }
    }

    public void Clear()
    {
        try { ToastNotificationManagerCompat.History.RemoveGroup(group); }
        catch (Exception error) when (error is InvalidOperationException or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException or TypeInitializationException) { }
    }

    public void Dispose()
    {
        ToastNotificationManagerCompat.OnActivated -= activated;
        Clear();
    }
}
