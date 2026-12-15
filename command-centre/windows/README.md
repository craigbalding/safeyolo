# SafeYOLO Commander for Windows

Commander runs in the Windows notification area and connects to an existing
SafeYOLO instance. The portable Windows x64 build includes the .NET runtime.

## Connect

Connect Windows to the host's Tailnet. The selected instance must have its
private Commander routes running. See
[Commander connection setup](../../docs/federation-setup.md#supervise-saved-instances-in-command-centre)
if those routes are not configured.

On the SafeYOLO host, run `safeyolo --instance-dir INSTANCE_ROOT configure commander-pair`.
Replace `INSTANCE_ROOT` with the intended instance's directory. Copy a screenshot
of just the pairing Quick Response (QR) code. In Commander, select **Pair device…**.
Windows stores the signing key with its current-user key provider. After
verification, Commander opens **Approvals**. Paired hosts reconnect when
Commander starts.

Use the instance selector to switch between connected hosts. **Add instance…**
opens setup for a second host. The tray monitors all connected instances.

### Use an Admin-token connection

To send the host Admin token over Tailnet, the host operator must first set
`allow_remote_admin_token = true` under `[command_centre]` and restart the
selected instance. Device pairing keeps that token on the host. An existing
loopback SSH tunnel also supports Admin-token connections.

Use the **Connection** tab to select a Tailnet host, import a profile, or
enter endpoints manually. After verification, Commander opens **Approvals**.

If an agent prepared a Commander setup approval, review and approve it on the
SafeYOLO host, then apply it using the same instance and approval ID:

```sh
safeyolo --instance-dir INSTANCE_ROOT approvals show APPROVAL_ID
safeyolo --instance-dir INSTANCE_ROOT approvals approve APPROVAL_ID
safeyolo --instance-dir INSTANCE_ROOT configure commander-setup APPROVAL_ID commander-profile.json
```

In Commander, select **Import profile…**, choose `commander-profile.json`,
verify the filled instance and endpoints, then paste that instance's Admin
token from 1Password and select **Connect**. The profile contains connection
details and the instance ID. It carries no Admin token.

To connect without a profile, select **Choose Tailnet host…**, choose the host
where SafeYOLO runs, and leave the Admin port at `9443` or enter the instance's
custom Admin port. Paste the Admin token from 1Password and select **Connect**.
Commander reads the instance ID from the authenticated Admin endpoint and pins
it for reconnects and approvals. The picker uses events port `9444`. For a
custom events port, edit the WebSocket URL or import the instance profile.

For manual entry:

1. On the SafeYOLO host, use `safeyolo --instance-dir INSTANCE_ROOT configure command-centre`
   to display the running instance's ID and endpoints. See
   [Commander connection setup](../../docs/federation-setup.md#supervise-saved-instances-in-command-centre)
   for enabling live events and using the existing Tailnet or SSH transport.
2. Run `SafeYOLO.Commander.exe` on Windows. Enter the Admin URL, events WebSocket
   URL and expected instance ID. For an existing SSH tunnel, enter its local
   forwarded URLs. The events URL includes `/admin/events`.
3. Paste the selected instance's Admin token from 1Password and select
   **Connect**. Commander keeps the token in memory for the connection.

Windows approval notifications show **Approve** when Commander can identify and
display the default option's scope and duration. **Review…** and clicking the
notification select the exact request in **Approvals**. If the
request changed or was decided elsewhere, Commander reads its current state.
The buttons use the connection in the running Commander app. Windows notification
settings govern these alerts. If app notifications are unavailable, open Commander
from the tray to review pending requests.

If the event stream drops, Commander checks the current lists periodically.
Closing the window keeps the app in the tray. Use **Exit** in the tray menu
to quit.

Open **Diagnostics…** from the window or tray menu to copy recent requests,
connection events and HTTP statuses. The report stays in memory and omits
Admin tokens and request bodies. Failed Admin requests can also display the
server's short error message in the window.

## Approvals and events

In **Approvals**, select a pending request to see its agent, target, effects,
scope and available decision options in the same window. The labelled approval
buttons submit their respective options directly. **Review…** opens the full
evidence. **Deny** and **Decide later** are also available.
Use the search field to find pending requests by agent, action, target or ID.
The tab count shows pending requests across the selected instances.

In **Events**, search the retained activity by event type, severity, agent,
target, summary or request ID. Each group shows first and last seen, a count,
and up to 20 recent occurrences. Agent API responses show the agent and HTTP
outcome when the host recorded it. Use **Show technical references** for the
event type, request ID used to correlate activity, and audit event ID for the
specific record. Hidden references remain searchable. **Show related events**
finds other retained events for each request in the selected group. Match results
stay in the Events tab, and **Back to event details** returns to the group. Event notifications open
their group in this tab. **Ctrl+F** focuses the current search in Approvals or Events, and **Esc**
clears the search when the field has focus.
The host labels events that merit a notification. Routine outcomes are hidden in the default view. Use **Show routine events**
or search to reveal retained routine events. The filter guide describes which
events the host sends. Admin-token connections use the host’s approval attention
claims. Paired connections deduplicate pending approval alerts locally. Repeated incidents update their group in place.

The matching host can replay recent events after a short disconnect, using
its in-memory buffer of up to 256 records or 2 MiB. The Events tab reports
recorded gaps and incomplete replay. Use the host audit log for older history.

On an Admin-token connection, use **Open desktop preview** in **Agents** to
start a preview. Both connection types can open an existing Tailnet desktop
from **Active shares**. Paste the copied unlock code into the preview page.

## Build

From the repository root with the .NET 8 software development kit (SDK):

```powershell
dotnet publish command-centre/windows/Commander.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None
```

The executable is in
`command-centre/windows/bin/Release/net8.0-windows10.0.19041.0/win-x64/publish/`.

### Saved instances

Use **Add instance…** to connect another host. Approvals, Events, and Agents open across all connected hosts. The instance selector filters the views to one host. Connected instances continue to
deliver tray alerts while another host is selected. Closing the window keeps the
tray running. Exiting Commander or locking it pauses alerts.

On an Admin-token connection, you can opt to remember the token with Windows
current-user data protection.
Otherwise, the host and verified instance ID are saved and the token is kept in
memory until disconnect or lock. **Forget…** removes the local connection.
Use `safeyolo configure commander-devices` and `safeyolo configure commander-revoke <device-id>`
on the host to revoke a pairing.

**Active shares** lists current desktop and web shares on hosts with the previews
API. Tailnet shares open with a fresh unlock code. Expiring shares can be extended
within the host's limits. Commander locks when Windows locks or after the configured
Windows idle period. **Unlock…** uses Windows Hello.

Each approval and agent row shows its source host. Approvals can be sorted by
instance, agent, or requested action. Events also support time and severity
filters, with sorts for time, severity, and occurrence count. Filtered event
counts reflect retained matches. Agents show the time of the last successful
inventory refresh and the number of pending requests. A failed refresh marks
the affected host's data as stale.
