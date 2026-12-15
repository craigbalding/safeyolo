package com.safeyolo.commander;

import android.app.KeyguardManager;
import android.content.Context;
import android.os.SystemClock;

/** Process-local access to a paired connection. Refreshes never count as activity. */
final class DeviceLock {
    private static volatile long lastInteraction = -1;
    private static volatile long generation;
    private static Context app;

    static void initialize(Context context) {
        app = context.getApplicationContext();
    }

    static boolean paired() {
        return SavedInstances.list(app).stream().anyMatch(entry ->
                SavedInstances.profile(app, entry.id()).contains("device_id"));
    }

    static boolean lockOnScreenOff() {
        return SavedInstances.settings(app).getBoolean("commander_lock_screen", true);
    }

    static boolean unlocked() {
        long last = lastInteraction;
        return last >= 0 && !app.getSystemService(KeyguardManager.class).isDeviceLocked()
                && SystemClock.elapsedRealtime() - last < timeoutMinutes() * 60_000L;
    }

    static int timeoutMinutes() {
        return SavedInstances.settings(app).getInt("commander_idle_minutes", 60);
    }

    static void unlock() { lastInteraction = SystemClock.elapsedRealtime(); }

    static void interact() {
        if (unlocked()) unlock();
    }

    static synchronized void lock() {
        lastInteraction = -1;
        generation++;
    }

    static long generation() { return generation; }
}
