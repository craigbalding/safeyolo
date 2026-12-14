package com.safeyolo.commander;

import android.app.Application;
import android.content.Context;

import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;

import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class CommanderApp extends Application {
    static final ExecutorService FLEET = Executors.newFixedThreadPool(4);
    static final ExecutorService NETWORK = Executors.newSingleThreadExecutor();

    @Override public void onCreate() {
        super.onCreate();
        DeviceLock.initialize(this);
        registerReceiver(new android.content.BroadcastReceiver() {
            @Override public void onReceive(Context context, android.content.Intent intent) {
                if (DeviceLock.lockOnScreenOff()) DeviceLock.lock();
            }
        }, new android.content.IntentFilter(android.content.Intent.ACTION_SCREEN_OFF));
        CommanderNotifications.setup(this);
        try { SavedInstances.migrate(this); }
        catch (Exception error) { InstanceConnection.diagnostic("Could not migrate the saved connection"); }
        for (SavedInstances.Entry entry : SavedInstances.list(this)) {
            var saved = SavedInstances.registered(this, entry.id());
            if (saved == null) continue;
            try { messaging(this, entry.id(), new JSONObject(saved.getString("firebase", "{}"))); }
            catch (Exception ignored) { }
        }
    }

    static synchronized com.google.firebase.messaging.FirebaseMessaging messaging(
            Context context, String instance, JSONObject settings) throws Exception {
        FirebaseOptions options = new FirebaseOptions.Builder()
                .setApplicationId(settings.getString("application_id")).setApiKey(settings.getString("api_key"))
                .setProjectId(settings.getString("project_id")).setGcmSenderId(settings.getString("sender_id"))
                .build();
        var global = SavedInstances.settings(context);
        String defaultInstance = global.getString("firebase_default_instance", null);
        if (defaultInstance == null) {
            // Keep the existing default-app registration for one connection.
            String selected = SavedInstances.active(context);
            defaultInstance = SavedInstances.registered(context, selected) == null ? instance : selected;
            if (!global.edit().putString("firebase_default_instance", defaultInstance).commit())
                throw new java.io.IOException("Could not save the Firebase app owner.");
        }
        String name = instance.equals(defaultInstance) ? FirebaseApp.DEFAULT_APP_NAME : instance;
        for (FirebaseApp app : FirebaseApp.getApps(context)) {
            if (!name.equals(app.getName())) continue;
            if (options.equals(app.getOptions()))
                return app.get(com.google.firebase.messaging.FirebaseMessaging.class);
            app.delete();
            break;
        }
        return FirebaseApp.initializeApp(context, options, name)
                .get(com.google.firebase.messaging.FirebaseMessaging.class);
    }
}
