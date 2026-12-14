package com.safeyolo.commander;

import android.app.KeyguardManager;
import android.content.Context;

import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

import org.json.JSONObject;

import androidx.work.Data;
import androidx.work.ExistingWorkPolicy;

public final class CommanderMessaging extends FirebaseMessagingService {
    static boolean canRead(Context context, android.content.SharedPreferences saved) {
        return !context.getSystemService(KeyguardManager.class).isDeviceLocked()
                && (!saved.contains("device_id") || DeviceLock.unlocked());
    }

    @Override public void onMessageReceived(RemoteMessage message) {
        String instance = message.getData().get("instance_id");
        var saved = SavedInstances.registered(this, instance);
        if (saved == null) return;
        try {
            var firebase = new JSONObject(saved.getString("firebase", "{}"));
            if (!firebase.getString("sender_id").equals(message.getFrom())) return;
            String kind = message.getData().get("kind");
            if ("test".equals(kind)) {
                CommanderNotifications.category(this, instance, kind);
            } else if ("security_high".equals(kind) || ("approvals".equals(kind) && !canRead(this, saved))) {
                CommanderNotifications.category(this, instance, kind);
            } else if ("approvals".equals(kind)) {
                CommanderWork.enqueue(this, "commander-refresh:" + instance,
                        new Data.Builder().putString("instance", instance).build(),
                        ExistingWorkPolicy.REPLACE);
            }
        } catch (Exception error) {
            InstanceConnection.diagnostic("Ignored an invalid background alert");
        }
    }

    @Override public void onNewToken(String token) {
        CommanderApp.NETWORK.execute(() -> renewRegistered(this));
    }

    static void renewRegistered(Context context) {
        for (SavedInstances.Entry entry : SavedInstances.list(context)) {
            var saved = SavedInstances.registered(context, entry.id());
            if (saved == null || !canRead(context, saved)) continue;
            try {
                var firebase = new JSONObject(saved.getString("firebase", "{}"));
                String token = com.google.android.gms.tasks.Tasks.await(
                        CommanderApp.messaging(context, entry.id(), firebase).getToken(),
                        15, java.util.concurrent.TimeUnit.SECONDS);
                if (token.equals(saved.getString("push_token", ""))) continue;
                var connection = InstanceConnection.load(context, entry.id());
                connection.verify();
                connection.request("/admin/commander-push", new JSONObject().put("operation", "pair")
                        .put("registration_token", token));
                if (SavedInstances.registered(context, entry.id()) != null)
                    saved.edit().putString("push_token", token).apply();
            } catch (Exception ignored) {
                InstanceConnection.diagnostic("Background alert registration could not be renewed for " + entry.id());
            }
        }
    }
}
