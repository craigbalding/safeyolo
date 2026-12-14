package com.safeyolo.commander;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class SavedInstances {
    record Entry(String id, String label) {}

    static SharedPreferences settings(Context context) {
        return context.getSharedPreferences("commander", Context.MODE_PRIVATE);
    }

    private static SharedPreferences index(Context context) {
        return context.getSharedPreferences("commander-instances", Context.MODE_PRIVATE);
    }

    static SharedPreferences profile(Context context, String instance) {
        if (instance == null || !instance.matches("sy-[0-9a-fA-F]{32}"))
            throw new IllegalArgumentException("Invalid saved SafeYOLO instance ID.");
        return context.getSharedPreferences("commander-" + instance, Context.MODE_PRIVATE);
    }

    static synchronized String active(Context context) {
        return index(context).getString("active", null);
    }

    static synchronized SharedPreferences selected(Context context) {
        String id = active(context);
        return id == null ? context.getSharedPreferences("commander-no-instance", Context.MODE_PRIVATE)
                : profile(context, id);
    }

    static synchronized List<Entry> list(Context context) {
        List<Entry> result = new ArrayList<>();
        for (String id : index(context).getStringSet("instances", java.util.Collections.emptySet())) {
            try {
                JSONObject profile = new JSONObject(profile(context, id).getString("profile", "{}"));
                InstanceConnection connection = new InstanceConnection(profile, "validate");
                if (id.equals(connection.instance)) result.add(new Entry(id, connection.admin.getAuthority()));
            } catch (Exception invalid) {
                // A missing or malformed profile cannot be selected.
            }
        }
        result.sort(Comparator.comparing(Entry::label).thenComparing(Entry::id));
        return result;
    }

    static synchronized SharedPreferences registered(Context context, String id) {
        if (id == null || !index(context).getStringSet("instances", java.util.Collections.emptySet()).contains(id))
            return null;
        var saved = profile(context, id);
        return saved.contains("profile") && saved.getBoolean("paired", false) ? saved : null;
    }

    static synchronized void remember(Context context, String id) throws IOException {
        var index = index(context);
        Set<String> ids = new HashSet<>(index.getStringSet("instances", java.util.Collections.emptySet()));
        ids.add(id);
        if (!index.edit().putStringSet("instances", ids).putString("active", id).commit())
            throw new IOException("Could not save the selected connection.");
    }

    static synchronized void select(Context context, String id) throws IOException {
        if (list(context).stream().noneMatch(entry -> entry.id().equals(id)))
            throw new IOException("This SafeYOLO connection is no longer saved.");
        if (!index(context).edit().putString("active", id).commit())
            throw new IOException("Could not switch connections.");
    }

    static synchronized void remove(Context context, String id) throws IOException {
        var index = index(context);
        Set<String> ids = new HashSet<>(index.getStringSet("instances", java.util.Collections.emptySet()));
        ids.remove(id);
        var edit = index.edit().putStringSet("instances", ids);
        if (id.equals(active(context))) edit.remove("active");
        if (!edit.commit()) throw new IOException("Could not remove the saved connection.");
    }

    static synchronized void migrate(Context context) throws Exception {
        var legacy = settings(context);
        if (!legacy.contains("profile")) return;
        JSONObject data = new JSONObject(legacy.getString("profile", "{}"));
        InstanceConnection connection = new InstanceConnection(data, "validate");
        var target = profile(context, connection.instance);
        if (!target.contains("profile")) {
            var edit = target.edit();
            for (String field : new String[]{"profile", "token", "iv", "device_id", "device_key", "firebase"})
                if (legacy.contains(field)) edit.putString(field, legacy.getString(field, null));
            edit.putBoolean("paired", legacy.getBoolean("paired", false));
            if (!edit.commit()) throw new IOException("Could not migrate the saved connection.");
        }
        remember(context, connection.instance);
        if (!legacy.edit().remove("profile").remove("token").remove("iv").remove("device_id")
                .remove("device_key").remove("firebase").remove("paired").commit())
            throw new IOException("Could not finish migrating the saved connection.");
    }

    private SavedInstances() {}
}
