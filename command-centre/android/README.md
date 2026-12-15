# SafeYOLO Commander for Android

Android Commander connects to an existing SafeYOLO instance over Tailscale.
The app supports an instance pinned by Quick Response (QR) code, push-driven approval
notifications, and desktop previews in the Android browser.

## Connect and work without push

The selected instance must have its private Commander Tailnet routes running.
See [Commander connection setup](../../docs/federation-setup.md#supervise-saved-instances-in-command-centre)
if those routes are not configured. Replace `INSTANCE_ROOT` in the commands
below with the intended instance's directory.

1. Join the Tailnet on Android and set a device screen lock. On the host, run
   `safeyolo --instance-dir INSTANCE_ROOT configure commander-pair`.
2. In Commander, open **Connection → Scan setup QR** and scan the pairing QR.
   Commander verifies the instance and keeps its signing key in Android Keystore.
   The QR expires after five minutes and can enroll one device.
3. After pairing, Commander opens **Approvals**. **Enable background alerts**
   is optional.

For a deliberate Admin-token connection, the host operator must first enable
`allow_remote_admin_token` as described under [device pairing](#pair-this-device).
Then scan a token-free QR from `safeyolo --instance-dir INSTANCE_ROOT configure commander-qr`,
import a token-free connection profile, or enter HTTPS Admin and WSS events
URLs for the same host. For manual Tailnet entry, the default events port is
9444 and the Admin URL may include its custom port. Paste that instance's
Admin token from 1Password and select **Connect**. Commander verifies the
instance, pins its identity, and encrypts the token with Android Keystore.

Pull down or select **Refresh** to refresh approvals and agents. Commander also
refreshes when you return to the app. **Approvals** supports search and review,
with a current-request check before the decision. **Agents** shows agent and
sandbox status and opens desktop previews in the Android browser. Paste the
copied unlock code on the preview page.

**Events** uses the foreground WebSocket and supports search, grouped
occurrences, and **Show related events**. The host can replay its bounded buffer
on reconnect. The app shows unavailable feeds and possible gaps. **Connection →
Diagnostics** shows recent HTTP and event connection outcomes for copying.

### Switch between SafeYOLO instances

In **Connection**, use **Add or update connection** to scan a QR, import a
profile, or enter another host manually. Commander saves each verified instance
with its own credentials. Use **Switch SafeYOLO instance** to select a saved
host.

Approvals, Events, and Agents open across all saved instances. **Filters and
sort** narrows the view to an instance or agent. Events also support time and
severity filters, with sorts for time, severity, and occurrence count. Event
groups and related requests stay on their source host. Agents show the time of
their last successful inventory refresh and the number of pending requests.
Failed reads mark the affected host's retained data as stale.

Background alerts arrive from every saved instance where you enabled them.
Enable them once per host from **Connection**. Opening an alert uses its source
instance. **More connection options → Forget this connection** removes the
selected connection from this phone. Other saved instances remain available.
If any saved instance uses device pairing, unlocking Commander opens the
combined activity views.

## Optional background approval alerts

Install the matching SafeYOLO CLI and proxy. Enable Commander’s private Tailnet
Admin and events publication. Run the existing Commander setup workflow if
this instance has no published Commander routes.

In Firebase, register an Android app with package name
`com.safeyolo.commander`. Enable the Firebase Cloud Messaging HTTP v1 API and
give the host a service account with permission to send FCM messages for that
project. Place its private service account JSON in the instance's data
directory as `commander-fcm-service-account.json`. Set its permissions to
`0600`. Keep that file on the host.

In the same data directory, save the Firebase Android app configuration as
`commander-firebase.json`. Use the Android app ID, project ID, API key and
sender ID from the selected Firebase project.

```json
{
  "project_id": "your-firebase-project",
  "application_id": "1:1234567890:android:your-app-id",
  "api_key": "your-android-app-api-key",
  "sender_id": "1234567890"
}
```

Restart the selected SafeYOLO proxy to start its push sender. It needs direct
outbound HTTPS to `oauth2.googleapis.com` and `fcm.googleapis.com`. It checks
canonical pending approvals and sends an instance wake-up to the paired
phone. The push channel carries no approval contents or Admin token.

## Connect the phone

1. Connect Android to the same Tailscale network and open Commander.
2. On the host, run the following command using the intended instance root.

   ```sh
   safeyolo --instance-dir INSTANCE_ROOT configure commander-qr
   ```

3. Connect to the instance, then select **Enable background alerts**.
   Allow notifications when Android asks.
   Commander registers the phone for push alerts.
4. Select **Send test notification**. Check the phone for the result, then
   trigger a SafeYOLO approval with Commander closed and the phone locked.

The QR contains the Tailnet URLs and instance ID. Commander encrypts the pasted
Admin token using Android Keystore. The host pairs one phone per instance.

A notification offers **Approve** when Commander can show the default's scope
and duration, and **Review…** opens the exact request and alternatives. Android
may require device unlock before the action runs. Lock-screen visibility
follows Android's notification settings. The phone needs Google Play services
for FCM and a working Tailscale route to load or decide approvals.

To open a desktop, refresh the agents list and select the agent's desktop.
Commander opens the returned Tailnet URL in the default browser and copies the
unlock code.

## Build

With Java Development Kit (JDK) 17 or newer, Gradle 8.11.1, and Android SDK 35 installed, run
`gradle :app:assembleDebug` from this directory. The test APK is
`app/build/outputs/apk/debug/app-debug.apk`. This is a debug build for
sideloading. Firebase app configuration is supplied by the paired host at
runtime.

### Pair this device

With the instance's private Commander Tailnet routes running, use the pairing
steps under [Connect and work without push](#connect-and-work-without-push).
Commander automatically exchanges a signed challenge for a five-minute session.

In **Connection**, Commander lock settings offer 5 minutes to 24 hours of
inactivity, with a one-hour default. Locking with the device defaults on.
**Forget this connection** deletes the phone's saved credentials. To revoke
the host's trust in a device, use `safeyolo configure commander-devices` and
`safeyolo configure commander-revoke DEVICE_ID`. Revocation also removes the
device's push registration.

Tailnet publication requires device credentials by default. To use the
Admin-token connection instead, an operator can deliberately set
`allow_remote_admin_token = true` under `[command_centre]` and restart the
selected instance. This permits the host Admin token over Tailnet. Device
pairing keeps that token on the host.

**Agents → Active shares** shows running web and desktop shares. **Open**
issues a fresh unlock code for the selected Tailnet share. **Extend…** displays
the new deadline before requesting the change. The app displays generic
approval and security alert categories while locked when Firebase is configured.
