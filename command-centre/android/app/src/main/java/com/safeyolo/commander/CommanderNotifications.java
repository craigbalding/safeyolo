package com.safeyolo.commander;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Build;
import android.service.notification.StatusBarNotification;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.Set;

final class CommanderNotifications {
    static final String CHANNEL = "approvals";
    private static final String TAG_PREFIX = "approval:";
    private static final int NOTICE_ID = 1;

    private CommanderNotifications() { }

    static void setup(Context context) {
        NotificationChannel channel = new NotificationChannel(CHANNEL, "SafeYOLO approvals", NotificationManager.IMPORTANCE_HIGH);
        channel.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        context.getSystemService(NotificationManager.class).createNotificationChannel(channel);
    }

    private static Notification.Builder basic(Context context, String title, String body) {
        return new Notification.Builder(context, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(title).setContentText(body)
                .setStyle(new Notification.BigTextStyle().bigText(body))
                .setContentIntent(review(context, "", "", ""))
                .setVisibility(Notification.VISIBILITY_PRIVATE).setAutoCancel(true);
    }

    private static PendingIntent review(Context context, String instance, String id, String request) {
        Intent intent = new Intent(context, CommanderActivity.class)
                .setData(Uri.parse("commander://review/" + Uri.encode(instance) + "/" + Uri.encode(id) + "/" + Uri.encode(request)))
                .putExtra("instance", instance).putExtra("approval", id).putExtra("request", request);
        return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    static void message(Context context, String body) {
        postNotification(context, "commander",
                basic(context, "SafeYOLO Commander", body).build());
    }

    private static void postNotification(Context context, String tag, Notification notification) {
        if (Build.VERSION.SDK_INT >= 33 && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) return;
        context.getSystemService(NotificationManager.class).notify(tag, NOTICE_ID, notification);
    }

    static void category(Context context, String instance, String kind) {
        if (SavedInstances.registered(context, instance) == null) return;
        String title = switch (kind) {
            case "security_high" -> "High-severity security event";
            case "test" -> "SafeYOLO test notification";
            default -> "Approval requested";
        };
        Intent open = new Intent(context, CommanderActivity.class)
                .setData(Uri.parse("commander://alert/" + Uri.encode(instance) + "/" + kind))
                .putExtra("alert_category", kind).putExtra("instance", instance);
        PendingIntent target = PendingIntent.getActivity(context, 0, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        postNotification(context, "commander:" + instance + ":" + kind,
                basic(context, "SafeYOLO Commander", title).setContentIntent(target)
                        .setVisibility(Notification.VISIBILITY_PUBLIC).build());
    }

    static void pending(Context context, InstanceConnection connection, JSONArray requests) throws Exception {
        if (SavedInstances.registered(context, connection.instance) == null) return;
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        Set<String> active = new HashSet<>();
        for (int i = 0; i < requests.length(); i++) {
            JSONObject item = requests.getJSONObject(i);
            String id = item.optString("approval_id");
            String request = item.optString("request_id");
            if (id.isEmpty() || request.isEmpty() || !"pending".equals(item.optString("status"))) continue;
            String tag = TAG_PREFIX + connection.instance + ":" + id;
            active.add(tag);

            JSONArray options = item.optJSONArray("options");
            JSONObject action = item.optJSONObject("action");
            JSONObject selected = defaultOption(item, options, action);
            String scope = scope(item, action, selected);
            String agent = item.optString("agent");
            String title = fits(agent, 35) ? "SafeYOLO · " + agent : "SafeYOLO approval";
            PendingIntent review = review(context, connection.instance, id, request);
            Notification.Builder notification = basic(context, title,
                    scope == null ? "Open Commander to review scope and alternatives." : scope)
                    .setSubText(connection.admin.getAuthority())
                    .setContentIntent(review)
                    .setPublicVersion(basic(context, "SafeYOLO approval pending", "Unlock to view this request.").build())
                    .setOnlyAlertOnce(true);
            if (scope != null && selected != null) {
                String option = selected.getString("id");
                String proof = InstanceConnection.fingerprint(item);
                Intent intent = new Intent(context, ApprovalReceiver.class)
                        .setData(Uri.parse("commander://approve/" + Uri.encode(connection.instance) + "/"
                                + Uri.encode(id) + "/" + Uri.encode(request) + "/" + Uri.encode(proof)))
                        .putExtra("instance", connection.instance).putExtra("approval", id)
                        .putExtra("request", request).putExtra("option", option).putExtra("proof", proof);
                PendingIntent decide = PendingIntent.getBroadcast(context, 0, intent,
                        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
                Notification.Action.Builder approve = new Notification.Action.Builder(
                        Icon.createWithResource(context, android.R.drawable.checkbox_on_background), "Approve", decide);
                if (Build.VERSION.SDK_INT >= 31) approve.setAuthenticationRequired(true);
                notification.addAction(approve.build());
            }
            notification.addAction(new Notification.Action.Builder(
                    Icon.createWithResource(context, android.R.drawable.ic_menu_view), "Review…", review).build());
            postNotification(context, tag, notification.build());
        }
        for (StatusBarNotification notification : manager.getActiveNotifications()) {
            String tag = notification.getTag();
            if (tag != null && tag.startsWith(TAG_PREFIX + connection.instance + ":") && !active.contains(tag))
                manager.cancel(tag, NOTICE_ID);
        }
    }

    static void clear(Context context, String instance) {
        if (instance == null) return;
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        for (StatusBarNotification notification : manager.getActiveNotifications()) {
            String tag = notification.getTag();
            if (tag != null && (tag.startsWith(TAG_PREFIX + instance + ":")
                    || tag.startsWith("commander:" + instance + ":"))) manager.cancel(tag, NOTICE_ID);
        }
    }

    static void dismiss(Context context, String instance, String id) {
        context.getSystemService(NotificationManager.class).cancel(TAG_PREFIX + instance + ":" + id, NOTICE_ID);
    }

    static JSONObject defaultOption(JSONObject item, JSONArray options, JSONObject action) {
        if (options == null || action == null || item.optBoolean("assessment_changed")) return null;
        String id = item.optString("default_option");
        if (id.isEmpty()) {
            JSONObject only = options.length() == 1 ? options.optJSONObject(0) : null;
            id = only != null ? only.optString("id")
                    : "gateway_route".equals(action.optString("kind")) ? "once" : "persistent";
        }
        if (id.isEmpty()) return null;
        return availableOption(options, id);
    }

    static JSONObject availableOption(JSONArray options, String id) {
        if (options == null) return null;
        for (int i = 0; i < options.length(); i++) {
            JSONObject item = options.optJSONObject(i);
            if (item != null && id.equals(item.optString("id")) && "available".equals(item.optString("status", "available")))
                return item;
        }
        return null;
    }

    private static boolean fits(String value, int limit) {
        return !value.isEmpty() && value.length() <= limit
                && value.chars().noneMatch(character -> Character.isISOControl(character)
                    || Character.getType(character) == Character.FORMAT);
    }

    static String scope(JSONObject item, JSONObject action, JSONObject option) {
        if (option == null || action == null) return null;
        String id = option.optString("id");
        String agent = item.optString("agent");
        String host = action.optString("host");
        int port = action.optInt("port", 0);
        String destination = port > 0 ? (host.contains(":") ? "[" + host + "]" : host) + ":" + port : host + " (all ports)";
        String scope = null;
        if ("network_allow".equals(action.optString("kind")) && "persistent".equals(id) && fits(host, 75) && fits(agent, 35)) {
            scope = "Allow " + agent + " to reach " + destination + " until removed.";
        } else if ("operator_action".equals(action.optString("kind"))
                && "service.triage".equals(action.optString("action_id")) && "once".equals(id)) {
            JSONObject parameters = action.optJSONObject("parameters");
            String unit = parameters == null ? "" : parameters.optString("unit");
            int seconds = parameters == null ? 0 : parameters.optInt("ttl_seconds");
            if (fits(unit, 46) && seconds >= 60 && seconds <= 3600) {
                String duration = seconds % 60 == 0 ? seconds / 60 + " min" : seconds + " sec";
                scope = unit + " · Status, logs, processes, listeners · " + duration;
            }
        } else if ("operator_action".equals(action.optString("kind"))
                && "host.health".equals(action.optString("action_id")) && "once".equals(id)) {
            JSONObject parameters = action.optJSONObject("parameters");
            int seconds = parameters == null ? 0 : parameters.optInt("ttl_seconds");
            if (seconds >= 60 && seconds <= 3600) {
                String duration = seconds % 60 == 0 ? seconds / 60 + " min" : seconds + " sec";
                scope = "Host capacity, pressure and process counters · " + duration;
            }
        } else if ("gateway_route".equals(action.optString("kind")) && action.has("irreversible")
                && !action.optBoolean("irreversible") && action.optString("github_operation").isEmpty()
                && fits(host, 75) && fits(agent, 35) && port > 0) {
            JSONObject parameters = option.optJSONObject("parameters");
            long ttl = parameters == null ? 0 : parameters.optLong("ttl_seconds");
            String lifetime = "once".equals(id) ? "one use, expires in " + ttl + " s"
                    : "session".equals(id) ? "until restart or " + ttl + " s"
                    : "remembered".equals(id) ? "expires in " + ttl + " s" : "";
            String method = action.optString("method");
            String path = action.optString("path");
            String service = action.optString("service");
            if (ttl > 0 && !lifetime.isEmpty() && fits(method, 10) && fits(path, 55) && fits(service, 30))
                scope = "Allow " + method + " " + path + " on " + service + " (" + destination + ") · " + lifetime + ".";
        }
        return scope != null && fits(scope, 100) ? scope : null;
    }
}
