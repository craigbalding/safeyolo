package com.safeyolo.commander;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Arrays;


import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class InstanceConnection {
    static final String SCHEMA = "safeyolo.commander-profile/v1";
    private static final String KEY = "safeyolo-command-centre-token";
    final JSONObject profile;
    final URI admin;
    final URI events;
    final String instance;
    private final String token;
    private final DeviceSession device;

    InstanceConnection(JSONObject profile, String token) throws Exception {
        this(profile, token, null);
    }

    private InstanceConnection(JSONObject profile, String token, DeviceSession device) throws Exception {
        this.profile = profile;
        this.token = token == null ? null : token.trim();
        this.device = device;
        instance = profile.optString("instance_id");
        admin = endpoint(profile.optString("admin_url"), "https", "/");
        events = endpoint(profile.optString("events_url"), "wss", "/admin/events");
        if (!SCHEMA.equals(profile.optString("schema")) || !"tailnet".equals(profile.optString("transport"))
                || profile.has("token") || !instance.matches("sy-[0-9a-fA-F]{32}")
                || !admin.getHost().equalsIgnoreCase(events.getHost()))
            throw new IOException("Scan a token-free SafeYOLO Tailnet profile.");
        if (device == null && (this.token.isEmpty() || this.token.chars().anyMatch(Character::isISOControl)))
            throw new IOException("Paste this instance’s Admin token from 1Password.");
    }

    static JSONObject discover(String adminUrl, String eventsUrl, String token) throws Exception {
        URI admin = endpoint(adminUrl, "https", "/");
        URI events = endpoint(eventsUrl, "wss", "/admin/events");
        if (!admin.getHost().equalsIgnoreCase(events.getHost()))
            throw new IOException("Admin and events must use the same host.");
        String secret = token.trim();
        if (secret.isEmpty() || secret.chars().anyMatch(Character::isISOControl))
            throw new IOException("Paste this instance’s Admin token from 1Password.");
        String id = request(admin, secret, "/admin/instance", null).optString("safeyolo_instance_id");
        if (!id.matches("sy-[0-9a-fA-F]{32}"))
            throw new IOException("SafeYOLO did not return a valid instance identity.");
        return new JSONObject().put("schema", SCHEMA).put("transport", "tailnet")
                .put("admin_url", admin.toString()).put("events_url", events.toString()).put("instance_id", id);
    }

    okhttp3.Request eventRequest(String cursor) throws Exception {
        return new okhttp3.Request.Builder().url(events.toString() + "?replay=" + cursor)
                .header("Authorization", "Bearer " + authorization()).build();
    }

    private String authorization() throws Exception {
        return device == null ? token : device.token(admin, instance);
    }

    static InstanceConnection pair(JSONObject scanned) throws Exception {
        JSONObject profile = new JSONObject(scanned.toString());
        String invite = profile.getString("pairing_invite");
        profile.remove("pairing_invite");
        InstanceConnection selected = new InstanceConnection(profile, "validate");
        if (!invite.matches("[A-Za-z0-9_-]{43}")
                || selected.admin.getPort() != selected.events.getPort()
                || !selected.admin.getHost().endsWith(".ts.net"))
            throw new IOException("Scan the SafeYOLO device pairing QR.");
        return new InstanceConnection(profile, null, DeviceSession.pair(selected.admin, selected.instance, invite));
    }

    private static URI endpoint(String value, String scheme, String path) throws Exception {
        URI uri = new URI(value);
        if (!scheme.equals(uri.getScheme()) || uri.getHost() == null
                || uri.getUserInfo() != null || uri.getFragment() != null || uri.getQuery() != null
                || !(path.equals(uri.getPath()) || ("/".equals(path) && "".equals(uri.getPath()))))
            throw new IOException("The profile contains an invalid Tailnet endpoint.");
        return uri;
    }

    static SharedPreferences preferences(Context context) {
        return SavedInstances.selected(context);
    }

    static void forget(Context context) throws Exception {
        String instance = SavedInstances.active(context);
        if (instance == null) return;
        SharedPreferences saved = SavedInstances.profile(context, instance);
        String alias = saved.getString("device_key", "");
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!alias.isEmpty()) store.deleteEntry(alias);
        if (!saved.edit().clear().commit()) throw new IOException("Could not clear the saved connection.");
        SavedInstances.remove(context, instance);
        DeviceLock.lock();
    }

    private static SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(KEY)) return (SecretKey) store.getKey(KEY, null);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return generator.generateKey();
    }

    void save(Context context, JSONObject firebase) throws Exception {
        SharedPreferences saved = SavedInstances.profile(context, instance);
        if (device != null) {
            if (!saved.edit().putString("profile", profile.toString())
                    .putString("device_id", device.id).putString("device_key", device.alias)
                    .remove("token").remove("iv").putString("firebase", firebase.toString()).commit())
                throw new IOException("Could not save this device connection.");
            SavedInstances.remember(context, instance);
            return;
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        cipher.updateAAD(instance.getBytes(StandardCharsets.UTF_8));
        String value = Base64.encodeToString(cipher.doFinal(token.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
        String iv = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP);
        if (!saved.edit().putString("profile", profile.toString()).putString("token", value)
                .putString("iv", iv).remove("device_id").remove("device_key").putString("firebase", firebase.toString()).commit())
            throw new IOException("Could not save this instance on the device.");
        SavedInstances.remember(context, instance);
    }

    static InstanceConnection load(Context context) throws Exception {
        String instance = SavedInstances.active(context);
        if (instance == null) throw new IOException("Scan the SafeYOLO setup QR first.");
        return load(context, instance);
    }

    static InstanceConnection load(Context context, String instance) throws Exception {
        SharedPreferences saved = SavedInstances.profile(context, instance);
        String profile = saved.getString("profile", null);
        if (profile == null) throw new IOException("Scan the SafeYOLO setup QR first.");
        JSONObject profileJson = new JSONObject(profile);
        if (!instance.equals(profileJson.optString("instance_id")))
            throw new IOException("Saved SafeYOLO instance identity changed.");
        if (saved.contains("device_id"))
            return new InstanceConnection(profileJson, null,
                    new DeviceSession(saved.getString("device_id", ""), saved.getString("device_key", "")));
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128,
                Base64.decode(saved.getString("iv", ""), Base64.DEFAULT)));
        cipher.updateAAD(profileJson.getString("instance_id").getBytes(StandardCharsets.UTF_8));
        String token = new String(cipher.doFinal(Base64.decode(saved.getString("token", ""), Base64.DEFAULT)), StandardCharsets.UTF_8);
        return new InstanceConnection(profileJson, token);
    }

    private static final java.util.ArrayDeque<String> diagnostics = new java.util.ArrayDeque<>();
    static synchronized void diagnostic(String entry) {
        if (diagnostics.size() == 100) diagnostics.removeFirst();
        diagnostics.addLast(new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.ROOT)
                .format(new java.util.Date()) + " · " + entry);
    }
    static synchronized void clearDiagnostics() { diagnostics.clear(); }
    static synchronized String diagnostics() { return String.join("\n", diagnostics); }

    JSONObject request(String path, JSONObject body) throws Exception {
        return request(admin, authorization(), path, body);
    }

    static JSONObject request(URI admin, String token, String path, JSONObject body) throws Exception {
        if (!path.startsWith("/admin/") || path.startsWith("//")) throw new IOException("Invalid Admin path.");
        HttpURLConnection connection = (HttpURLConnection) admin.resolve(path).toURL().openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(body == null ? 12000 : 155000);
        if (token != null) connection.setRequestProperty("Authorization", "Bearer " + token);
        try {
            if (body != null) {
                byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                connection.setFixedLengthStreamingMode(bytes.length);
                try (OutputStream out = connection.getOutputStream()) { out.write(bytes); }
            }
            int status = connection.getResponseCode();
            diagnostic((body == null ? "GET " : "POST ") + path + " · HTTP " + status);
            if (status < 200 || status >= 300) {
                String error = "";
                try (InputStream stream = connection.getErrorStream()) {
                    if (stream != null) error = new JSONObject(read(stream, 8192)).optString("error");
                } catch (Exception ignored) { }
                throw new IOException("SafeYOLO HTTP " + status + (error.isEmpty() ? "" : ". " + (token == null ? error : error.replace(token, "[redacted]"))));
            }
            try (InputStream stream = connection.getInputStream()) {
                return new JSONObject(read(stream, 2 * 1024 * 1024));
            }
        } catch (IOException error) {
            if (error.getMessage() == null || !error.getMessage().startsWith("SafeYOLO HTTP "))
                diagnostic(path + " · " + error.getClass().getSimpleName());
            throw error;
        } finally { connection.disconnect(); }
    }

    static String read(InputStream stream, int limit) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int count;
        while ((count = stream.read(chunk)) != -1) {
            if (buffer.size() + count > limit) throw new IOException("SafeYOLO response exceeded the size limit.");
            buffer.write(chunk, 0, count);
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }

    void verify() throws Exception {
        if (!instance.equals(request("/admin/instance", null).optString("safeyolo_instance_id")))
            throw new IOException("The endpoint returned a different SafeYOLO instance ID.");
    }

    JSONArray pending() throws Exception {
        verify();
        return request("/admin/approvals", null).getJSONArray("approvals");
    }

    JSONObject approval(String id) throws Exception {
        verify();
        return request("/admin/approvals/" + Uri.encode(id), null);
    }

    JSONObject decide(JSONObject reviewed, String decision, String option) throws Exception {
        String id = reviewed.getString("approval_id");
        JSONObject fresh = approval(id);
        if (!id.equals(fresh.optString("approval_id")) || reviewed.optString("request_id").isEmpty()
                || !reviewed.optString("request_id").equals(fresh.optString("request_id")))
            throw new IOException("SafeYOLO returned a different approval request.");
        if (!"pending".equals(fresh.optString("status"))) return fresh;
        if (!fingerprint(reviewed).equals(fingerprint(fresh)))
            throw new IOException("The request changed. Open Commander to review the current scope.");
        JSONObject payload = new JSONObject().put("decision", decision);
        if (option != null) payload.put("option", option);
        JSONObject details = fresh.optJSONObject("result");
        if (details != null && details.opt("selection_revision") instanceof String)
            payload.put("expected_selection_revision", details.getString("selection_revision"));
        try {
            JSONObject outcome = request("/admin/approvals/" + Uri.encode(id), payload);
            if (!id.equals(outcome.optString("approval_id")) || !reviewed.optString("request_id").equals(outcome.optString("request_id"))
                    || !terminal(outcome.optString("status")))
                throw new IOException("SafeYOLO did not confirm the decision for this request.");
            return outcome;
        } catch (IOException error) {
            try {
                JSONObject outcome = approval(id);
                if (terminal(outcome.optString("status")) && reviewed.optString("request_id").equals(outcome.optString("request_id"))) return outcome;
            } catch (Exception ignored) { }
            throw new IOException(error.getMessage() + " Review the recorded outcome before trying again.", error);
        }
    }

    static boolean terminal(String status) {
        return Arrays.asList("approved", "rejected", "expired", "superseded").contains(status);
    }

    static String fingerprint(JSONObject item) throws Exception {
        JSONObject snapshot = new JSONObject();
        for (String field : Arrays.asList("approval_id", "request_id", "agent", "host", "status", "action", "options",
                "approval", "authority", "summary", "details", "default_option", "review_content", "observed_policy_state", "authority_digest", "assessment", "assessment_changed", "guidance", "reviewed_inputs_match_current", "result"))
            if (item.has(field)) snapshot.put(field, item.get(field));
        return Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(canonical(snapshot)
                .getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    private static String canonical(Object value) throws Exception {
        if (value instanceof JSONObject) {
            JSONObject object = (JSONObject) value;
            ArrayList<String> keys = new ArrayList<>();
            object.keys().forEachRemaining(keys::add);
            Collections.sort(keys);
            ArrayList<String> entries = new ArrayList<>();
            for (String key : keys) entries.add(JSONObject.quote(key) + ":" + canonical(object.get(key)));
            return "{" + String.join(",", entries) + "}";
        }
        if (value instanceof JSONArray) {
            JSONArray array = (JSONArray) value;
            ArrayList<String> entries = new ArrayList<>();
            for (int i = 0; i < array.length(); ++i) entries.add(canonical(array.get(i)));
            return "[" + String.join(",", entries) + "]";
        }
        return value instanceof String ? JSONObject.quote((String) value) : String.valueOf(value);
    }
}
