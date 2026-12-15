package com.safeyolo.commander;

import android.Manifest;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.view.ViewGroup;
import androidx.swiperefreshlayout.widget.SwipeRefreshLayout;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.gms.tasks.Tasks;
import com.journeyapps.barcodescanner.ScanContract;
import com.journeyapps.barcodescanner.ScanOptions;

import androidx.activity.ComponentActivity;
import androidx.activity.result.ActivityResultLauncher;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

public final class CommanderActivity extends ComponentActivity {
    private LinearLayout root;
    private LinearLayout lists;
    private TextView status, connectionHeader;
    private EditText token;
    private Runnable afterUnlock;
    private boolean unlocking;
    private boolean showRoutineEvents;
    private final ActivityResultLauncher<Intent> unlockRequest = registerForActivityResult(
            new androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult(), result -> {
                finishUnlock(result.getResultCode() == RESULT_OK);
            });
    private JSONObject candidate;
    private boolean busy, foreground, eventRenderScheduled;
    private SwipeRefreshLayout swipe;
    private LinearLayout settings;
    private EditText search, adminUrl, eventsUrl;
    private TextView pushStatus, selectedInstance;
    private LinearLayout connectionSetup, manualSetup, alertActions;
    private Button refreshButton, setupToggle, accessButton, enableAlerts, testAlert, switchInstanceButton;
    private final Button[] navigationButtons = new Button[4];
    private Button eventNotice;
    private EventRow noticedEvent;
    private int tab = 3;
    private InstanceConnection connected;
    private record Snapshot(InstanceConnection owner, JSONArray approvals, JSONArray agents,
                            boolean approvalsCurrent, boolean agentsCurrent, long updated, boolean verified) {}
    private record ActivityRow(Snapshot source, JSONObject item, String name, String state, int pending) {}
    private record EventRow(String host, EventFeed feed, List<EventFeed.Occurrence> items, int count) {
        EventFeed.Occurrence latest() {
            return items.stream().max(Comparator.comparingLong(item -> item.timestamp)).orElseThrow(IllegalStateException::new);
        }
    }
    private static final class Filters {
        String instance = "", agent = "", state = "";
        int sort, time;
    }
    private final Filters[] filters = {new Filters(), new Filters(), new Filters()};
    private final java.util.HashSet<String> reconnecting = new java.util.HashSet<>();
    private final LinkedHashMap<String, Snapshot> snapshots = new LinkedHashMap<>();
    private final LinkedHashMap<String, EventFeed> feeds = new LinkedHashMap<>();
    private Button filtersButton;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final String[] tabs = {"Approvals", "Events", "Agents", "Connection"};
    private final String[] queries = {"", "", "", ""};
    private final Runnable renderEvents = () -> {
        eventRenderScheduled = false;
        if (tab == 1) render();
    };
    private final java.util.LinkedHashSet<String> refreshReasons = new java.util.LinkedHashSet<>();
    private final Runnable refreshFromEvent = () -> {
        if (DeviceLock.paired() && !DeviceLock.unlocked()) {
            refreshReasons.clear();
            clearLockedView();
            return;
        }
        if (!foreground || refreshReasons.isEmpty()) return;
        if (busy) {
            queueRefresh();
            return;
        }
        String reason = String.join(", ", refreshReasons);
        refreshReasons.clear();
        refresh(reason);
    };
    private EventFeed newFeed(InstanceConnection owner) {
        return new EventFeed(() -> {
            if (eventRenderScheduled) return;
            eventRenderScheduled = true;
            uiHandler.postDelayed(renderEvents, 250);
        }, this::scheduleRefresh, group -> {
            noticedEvent = new EventRow(owner.admin.getAuthority(), feeds.get(owner.instance),
                    new ArrayList<>(group.items), group.count);
            eventNotice.setText("View event · " + owner.admin.getAuthority() + " · " + group.latest().summary);
            eventNotice.setVisibility(View.VISIBLE);
        });
    }

    private void scheduleRefresh(String reason) {
        refreshReasons.add(reason);
        queueRefresh();
    }

    private void queueRefresh() {
        uiHandler.removeCallbacks(refreshFromEvent);
        uiHandler.postDelayed(refreshFromEvent, 800);
    }

    private final ActivityResultLauncher<String[]> importer = registerForActivityResult(
            new androidx.activity.result.contract.ActivityResultContracts.OpenDocument(), uri -> {
        if (uri == null) return;
        try (java.io.InputStream input = getContentResolver().openInputStream(uri)) {
            if (input == null) throw new java.io.IOException("Could not open this profile.");
            String json = InstanceConnection.read(input, 65536);
            selectProfile(new JSONObject(json));
        } catch (Exception error) { status.setText(error.getMessage()); }
    });

    private void selectProfile(JSONObject profile) throws Exception {
        InstanceConnection selected = new InstanceConnection(profile, "profile-validation-only");
        candidate = profile;
        connectionSetup.setVisibility(View.VISIBLE);
        manualSetup.setVisibility(View.VISIBLE);
        showTab(3);
        adminUrl.setText(selected.admin.toString());
        eventsUrl.setText(selected.events.toString());
        token.setText("");
        token.requestFocus();
        status.setText("Selected " + selected.instance + " at " + selected.admin.getAuthority()
                + ". Paste its Admin token from 1Password.");
    }

    private final ActivityResultLauncher<ScanOptions> scanner = registerForActivityResult(new ScanContract(), result -> {
        if (result.getContents() == null) return;
        try {
            JSONObject scanned = new JSONObject(result.getContents());
            if (scanned.has("pairing_invite")) pairDevice(scanned);
            else selectProfile(scanned);
        } catch (Exception error) { status.setText(error.getMessage()); }
    });

    private void pairDevice(JSONObject scanned) {
        if (!getSystemService(android.app.KeyguardManager.class).isDeviceSecure()) {
            status.setText("Set a device screen lock to pair Commander.");
            return;
        }
        run("Pairing Commander…", () -> {
            InstanceConnection connection = InstanceConnection.pair(scanned);
            DeviceLock.lock();
            DeviceLock.unlock();
            connection.verify();
            var saved = SavedInstances.profile(this, connection.instance);
            connection.save(this, new JSONObject(saved.getString("firebase", "{}")));
            saved.edit().putBoolean("paired", false).commit();
            ui(this::resetInstanceView);
            showLists(connection, "device paired");
            ui(() -> { hideConnectionSetup(); showTab(0); status.setText("Commander paired."); });
        });
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(root);
        swipe = new SwipeRefreshLayout(this);
        swipe.addView(scroll);
        swipe.setOnRefreshListener(() -> refresh("swipe to refresh"));
        setContentView(swipe);
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            int pad = (int) (18 * getResources().getDisplayMetrics().density);
            view.setPadding(pad + insets.getSystemWindowInsetLeft(), pad + insets.getSystemWindowInsetTop(),
                    pad + insets.getSystemWindowInsetRight(), pad + insets.getSystemWindowInsetBottom());
            return insets;
        });
        text(root, "SafeYOLO Commander", 24);
        eventNotice = new Button(this);
        eventNotice.setAllCaps(false);
        eventNotice.setVisibility(View.GONE);
        eventNotice.setOnClickListener(v -> {
            EventRow item = noticedEvent;
            noticedEvent = null;
            eventNotice.setVisibility(View.GONE);
            if (item != null) {
                showTab(1);
                eventDetails(item, false, false);
            }
        });
        LinearLayout navigation = new LinearLayout(this);
        navigation.setBaselineAligned(false);
        root.addView(navigation);
        for (int i = 0; i < tabs.length; ++i) {
            final int page = i;
            Button link = new Button(this);
            link.setAllCaps(false);
            link.setText(tabs[i]);
            link.setSingleLine(true);
            link.setAutoSizeTextTypeUniformWithConfiguration(10, 14, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
            int inset = Math.round(3 * getResources().getDisplayMetrics().density);
            link.setPadding(inset, link.getPaddingTop(), inset, link.getPaddingBottom());
            navigationButtons[i] = link;
            link.setOnClickListener(v -> showTab(page));
            navigation.addView(link, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1));
        }
        connectionHeader = text(root, "Disconnected", 15);
        connectionHeader.setLines(2);
        connectionHeader.setEllipsize(android.text.TextUtils.TruncateAt.END);
        connectionHeader.setOnClickListener(view -> {
            var scoped = statusScope();
            if (scoped.size() == 1) new AlertDialog.Builder(this).setTitle("Connection status")
                    .setMessage(connectionStatus()).setPositiveButton("Close", null).show();
        });
        status = text(root, "Scan the token-free setup QR from the SafeYOLO host.", 15);
        status.setLines(2);
        status.setEllipsize(android.text.TextUtils.TruncateAt.END);
        status.setGravity(android.view.Gravity.CENTER_VERTICAL);
        status.setOnClickListener(view -> {
            if (connected != null && status.length() == 0) {
                showConnectionDetails();
            } else {
                new AlertDialog.Builder(this).setTitle("Commander status")
                        .setMessage(status.getText()).setPositiveButton("Close", null).show();
            }
        });
        root.addView(eventNotice);
        search = new EditText(this);
        search.setSingleLine(true);
        search.setHint("Search");
        search.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence value, int start, int count, int after) {}
            public void onTextChanged(CharSequence value, int start, int before, int count) {
                queries[tab] = value.toString();
                if (lists != null) render();
            }
            public void afterTextChanged(android.text.Editable value) {}
        });
        root.addView(search);
        filtersButton = button(root, "Filters and sort", this::showFilters);
        refreshButton = button(root, "Refresh", () -> refresh("Refresh button"));
        settings = new LinearLayout(this);
        settings.setOrientation(LinearLayout.VERTICAL);
        root.addView(settings);
        text(settings, "Version " + BuildConfig.VERSION_NAME + " · Build " + BuildConfig.VERSION_CODE, 14);
        selectedInstance = text(settings, "", 14);
        selectedInstance.setSingleLine(true);
        selectedInstance.setEllipsize(android.text.TextUtils.TruncateAt.END);
        switchInstanceButton = button(settings, "Switch SafeYOLO instance", this::chooseInstance);
        accessButton = button(settings, "Reconnect", () -> {
            if (connected != null && DeviceLock.paired() && DeviceLock.unlocked()) {
                DeviceLock.lock();
                clearLockedView();
            } else {
                refresh("connection requested");
            }
        });
        alertActions = new LinearLayout(this);
        alertActions.setOrientation(LinearLayout.VERTICAL);
        settings.addView(alertActions);
        pushStatus = text(alertActions, "Background alerts are optional.", 15);
        pushStatus.setLines(2);
        setupToggle = button(settings, "Add or update connection", () -> {
            boolean open = connectionSetup.getVisibility() == View.VISIBLE;
            connectionSetup.setVisibility(open ? View.GONE : View.VISIBLE);
            setupToggle.setText(open ? "Add or update connection" : "Hide connection setup");
        });
        connectionSetup = new LinearLayout(this);
        connectionSetup.setOrientation(LinearLayout.VERTICAL);
        connectionSetup.setVisibility(View.GONE);
        settings.addView(connectionSetup);
        button(connectionSetup, "Scan setup QR", () -> {
            if (!busy) scanner.launch(new ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                    .setPrompt("Scan a SafeYOLO setup QR").setBeepEnabled(false));
        });
        button(connectionSetup, "Import connection profile", () -> {
            if (!busy) importer.launch(new String[]{"application/json", "text/plain", "application/octet-stream"});
        });
        button(connectionSetup, "Manual setup", () -> manualSetup.setVisibility(
                manualSetup.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE));
        manualSetup = new LinearLayout(this);
        manualSetup.setOrientation(LinearLayout.VERTICAL);
        manualSetup.setVisibility(View.GONE);
        connectionSetup.addView(manualSetup);
        adminUrl = endpointField("Admin URL (https://…)");
        eventsUrl = endpointField("Events URL (wss://…/admin/events)");
        token = new EditText(this);
        token.setHint("Admin token from 1Password");
        token.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        token.setSingleLine(true);
        token.setSaveEnabled(false);
        manualSetup.addView(token, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        button(manualSetup, "Connect", this::connect);
        enableAlerts = button(alertActions, "Enable background alerts", () -> {
            if (connected == null) { status.setText("Connect to SafeYOLO first."); return; }
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED)
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
            run("Registering this phone…", () -> pair(InstanceConnection.load(this)));
        });
        testAlert = button(alertActions, "Send test notification", () -> run("Sending test notification…", () -> {
            InstanceConnection connection = InstanceConnection.load(this);
            connection.verify();
            connection.request("/admin/commander-push", new JSONObject().put("operation", "test"));
            ui(() -> status.setText("Firebase accepted the test. Check this phone for the notification."));
        }));
        button(settings, "More connection options", this::connectionOptions);
        lists = new LinearLayout(this);
        lists.setOrientation(LinearLayout.VERTICAL);
        root.addView(lists);
        showTab(InstanceConnection.preferences(this).contains("profile") ? 0 : 3);
        openFromNotification(getIntent());
    }

    private void removeBackgroundAlerts() {
        run("Removing this phone…", () -> {
            InstanceConnection connection = InstanceConnection.load(this);
            connection.verify();
            var saved = SavedInstances.profile(this, connection.instance);
            String registration = saved.getString("push_token", "");
            if (registration.isEmpty())
                registration = Tasks.await(CommanderApp.messaging(this, connection.instance,
                        new JSONObject(saved.getString("firebase", "{}"))).getToken(), 15, TimeUnit.SECONDS);
            connection.request("/admin/commander-push", new JSONObject().put("operation", "unpair")
                    .put("registration_token", registration));
            saved.edit().putBoolean("paired", false).remove("push_token").apply();
            CommanderNotifications.clear(this, connection.instance);
            ui(() -> { updatePushStatus(); status.setText("Phone removed from push registration."); });
        });
    }

    private void chooseInstance() {
        if (busy || unlocking) return;
        var entries = SavedInstances.list(this);
        String active = SavedInstances.active(this);
        String[] labels = new String[entries.size()];
        for (int i = 0; i < entries.size(); i++) {
            var entry = entries.get(i);
            boolean duplicateHost = entries.stream().filter(other -> other.label().equals(entry.label())).count() > 1;
            labels[i] = entry.label() + (duplicateHost ? " · " + entry.id() : "")
                    + (entry.id().equals(active) ? " · Selected" : "");
        }
        new AlertDialog.Builder(this).setTitle("Switch SafeYOLO instance")
                .setItems(labels, (dialog, selected) -> {
                    if (busy || unlocking) return;
                    var entry = entries.get(selected);
                    if (entry.id().equals(SavedInstances.active(this))) return;
                    if (!switchInstance(entry.id())) return;
                    refresh("instance switched");
                }).setNegativeButton("Cancel", null).show();
    }

    private boolean switchInstance(String instance) {
        try {
            SavedInstances.select(this, instance);
        } catch (Exception error) {
            status.setText(error.getMessage());
            return false;
        }
        DeviceLock.lock();
        resetInstanceView();
        hideConnectionSetup();
        status.setText("SafeYOLO instance selected.");
        updatePushStatus();
        return true;
    }

    private void resetInstanceView() {
        pruneFleet();
        InstanceConnection.clearDiagnostics();
        uiHandler.removeCallbacks(refreshFromEvent);
        refreshReasons.clear();
        connected = null;
        noticedEvent = null;
        eventNotice.setVisibility(View.GONE);
        candidate = null;
        adminUrl.setText("");
        eventsUrl.setText("");
        token.setText("");
        render();
    }

    private void connectionOptions() {
        var options = new java.util.LinkedHashMap<String, Runnable>();
        if (DeviceLock.paired()) options.put("Commander lock settings", this::lockSettings);
        if (connected != null) options.put("Connection details", this::showConnectionDetails);
        options.put("Diagnostics", this::showDiagnostics);
        if (connected != null && InstanceConnection.preferences(this).getBoolean("paired", false))
            options.put("Remove this phone from notifications", this::removeBackgroundAlerts);
        if (InstanceConnection.preferences(this).contains("profile"))
            options.put("Forget this connection", this::forgetConnection);
        String[] labels = options.keySet().toArray(new String[0]);
        new AlertDialog.Builder(this).setTitle("Connection options").setItems(labels,
                (dialog, selected) -> options.get(labels[selected]).run()).show();
    }

    private void showConnectionDetails() {
        InstanceConnection connection = connected;
        if (connection == null) return;
        new AlertDialog.Builder(this).setTitle("Verified connection")
                .setMessage("Admin URL\n" + connection.admin + "\n\nEvents URL\n" + connection.events
                        + "\n\nInstance ID\n" + connection.instance)
                .setPositiveButton("Close", null).show();
    }

    private void hideConnectionSetup() {
        connectionSetup.setVisibility(View.GONE);
        manualSetup.setVisibility(View.GONE);
    }

    private void forgetConnection() {
        EditText confirmation = new EditText(this);
        confirmation.setHint("Type FORGET");
        new AlertDialog.Builder(this).setTitle("Forget this connection")
                .setMessage("Remove the saved connection and private device key from this phone.")
                .setView(confirmation).setNegativeButton("Cancel", null)
                .setPositiveButton("Forget", (dialog, ignored) -> {
                    if (!"FORGET".contentEquals(confirmation.getText())) {
                        status.setText("Type FORGET to remove the connection.");
                        return;
                    }
                    run("Removing saved connection…", () -> {
                        String forgotten = SavedInstances.active(this);
                        InstanceConnection.forget(this);
                        CommanderNotifications.clear(this, forgotten);
                        ui(() -> {
                            resetInstanceView();
                            hideConnectionSetup();
                            clearLockedView();
                            status.setText("Connection forgotten.");
                            showTab(3);
                        });
                    });
                }).show();
    }

    private EditText endpointField(String hint) {
        EditText field = new EditText(this);
        field.setHint(hint);
        field.setSingleLine(true);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        manualSetup.addView(field);
        return field;
    }

    @Override protected void onResume() {
        super.onResume();
        foreground = true;
        if (InstanceConnection.preferences(this).contains("profile")) {
            if (busy) scheduleRefresh("app resumed");
            else refresh("app resumed");
        }
    }

    @Override protected void onPause() {
        foreground = false;
        feeds.values().forEach(EventFeed::stop);
        uiHandler.removeCallbacksAndMessages(null);
        refreshReasons.clear();
        eventRenderScheduled = false;
        super.onPause();
    }

    private void showTab(int page) {
        tab = page;
        // Tabs are navigation, so changing tabs should dismiss a previous search keyboard.
        search.clearFocus();
        settings.setVisibility(page == 3 ? View.VISIBLE : View.GONE);
        refreshButton.setVisibility(page == 3 ? View.GONE : View.VISIBLE);
        for (int i = 0; i < navigationButtons.length; i++) {
            navigationButtons[i].setSelected(i == page);
            navigationButtons[i].setTypeface(null, i == page ? android.graphics.Typeface.BOLD
                    : android.graphics.Typeface.NORMAL);
        }
        search.setVisibility(page == 3 ? View.GONE : View.VISIBLE);
        filtersButton.setVisibility(page == 3 ? View.GONE : View.VISIBLE);
        search.setHint(page == 0 ? "Search approvals" : page == 1 ? "Search events" : "Search agents");
        search.setText(queries[page]);
        updatePushStatus();
        render();
    }

    private void updatePushStatus() {
        boolean paired = InstanceConnection.preferences(this).getBoolean("paired", false);
        boolean saved = InstanceConnection.preferences(this).contains("profile");
        var savedInstances = SavedInstances.list(this);
        int savedCount = savedInstances.size();
        String selected = SavedInstances.active(this);
        selectedInstance.setVisibility(savedCount > 1 ? View.VISIBLE : View.GONE);
        selectedInstance.setText(savedInstances.stream().filter(entry -> entry.id().equals(selected))
                .map(entry -> "Selected: " + entry.label()).findFirst().orElse("Select a saved instance."));
        switchInstanceButton.setVisibility(savedCount > (saved ? 1 : 0) ? View.VISIBLE : View.GONE);
        boolean locked = DeviceLock.paired() && !DeviceLock.unlocked();
        boolean live = connected != null && !locked;
        accessButton.setVisibility(saved ? View.VISIBLE : View.GONE);
        accessButton.setText(locked ? "Unlock Commander"
                : !live ? "Reconnect" : DeviceLock.paired() ? "Lock now" : "Refresh connection");
        alertActions.setVisibility(saved ? View.VISIBLE : View.GONE);
        enableAlerts.setVisibility(paired ? View.GONE : View.VISIBLE);
        enableAlerts.setEnabled(live);
        testAlert.setVisibility(paired ? View.VISIBLE : View.GONE);
        testAlert.setEnabled(live);
        if (!saved) connectionSetup.setVisibility(View.VISIBLE);
        setupToggle.setVisibility(saved ? View.VISIBLE : View.GONE);
        setupToggle.setText(connectionSetup.getVisibility() == View.VISIBLE ? "Hide connection setup" : "Add or update connection");
        boolean allowed = getSystemService(android.app.NotificationManager.class).areNotificationsEnabled();
        pushStatus.setText(paired && allowed ? "Background alerts enabled for this instance."
                : paired ? "Background alerts disabled in Android settings." : "Background alerts are off. Direct access still works.");
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        openFromNotification(intent);
    }

    private boolean openFromNotification(Intent intent) {
        String category = intent.getStringExtra("alert_category");
        String id = intent.getStringExtra("approval");
        boolean categoryAlert = "approvals".equals(category) || "security_high".equals(category) || "test".equals(category);
        if (!categoryAlert && (id == null || !id.matches("[A-Za-z0-9_-]{1,128}"))) return false;
        String requestedInstance = intent.getStringExtra("instance");
        if (SavedInstances.registered(this, requestedInstance) == null) {
            status.setText("This alert belongs to a connection without background alerts.");
            return true;
        }
        if (categoryAlert) {
            int page = "security_high".equals(category) ? 1 : 0;
            filters[page].instance = requestedInstance;
            showTab(page);
            refresh("notification opened");
            return true;
        }
        String request = intent.getStringExtra("request");
        run("Opening approval…", () -> {
            InstanceConnection connection = InstanceConnection.load(this, requestedInstance);
            if (!connection.instance.equals(requestedInstance))
                throw new IllegalStateException("This notification belongs to a different instance.");
            JSONObject approval = connection.approval(id);
            if (!approval.optString("request_id").equals(request))
                throw new IllegalStateException("This notification no longer identifies the current request.");
            ui(() -> review(connection, approval, true));
        });
        return true;
    }

    private void connect() {
        if (busy) return;
        JSONObject selected = candidate;
        String admin = adminUrl.getText().toString().trim();
        String events = eventsUrl.getText().toString().trim();
        if (events.isEmpty() && admin.startsWith("https://"))
            try {
                java.net.URI address = new java.net.URI(admin);
                if (address.getHost() != null) events = "wss://" + address.getHost() + ":9444/admin/events";
            } catch (java.net.URISyntaxException ignored) { }
        final String eventEndpoint = events;
        final String pasted = token.getText().toString();
        token.setText("");
        run("Verifying SafeYOLO…", () -> {
            boolean sameProfile = selected != null && admin.equals(selected.optString("admin_url"))
                    && eventEndpoint.equals(selected.optString("events_url"));
            JSONObject profile = sameProfile ? selected : InstanceConnection.discover(admin, eventEndpoint, pasted);
            InstanceConnection connection = new InstanceConnection(profile, pasted);
            connection.verify();
            var saved = SavedInstances.profile(this, connection.instance);
            connection.save(this, new JSONObject(saved.getString("firebase", "{}")));
            ui(() -> {
                resetInstanceView();
                setConnected(connection);
                hideConnectionSetup();
                showTab(0);
            });
            showLists(connection, "connection verified");
        });
    }

    private void setConnected(InstanceConnection connection) {
        connected = connection;
        status.setText("");
        updatePushStatus();

    }

    private void pair(InstanceConnection connection) throws Exception {
        connection.verify();
        JSONObject firebase = connection.request("/admin/commander-push", null);
        connection.save(this, firebase);
        String registration = Tasks.await(CommanderApp.messaging(this, connection.instance, firebase).getToken(),
                15, TimeUnit.SECONDS);
        connection.request("/admin/commander-push", new JSONObject().put("operation", "pair")
                .put("registration_token", registration));
        SavedInstances.profile(this, connection.instance).edit().putBoolean("paired", true)
                .putString("push_token", registration).commit();
        ui(() -> { updatePushStatus(); status.setText("Phone paired for background alerts."); });
    }

    private void refresh(String reason) {
        if (busy) { swipe.setRefreshing(false); return; }
        if (!InstanceConnection.preferences(this).contains("profile")) {
            swipe.setRefreshing(false);
            showTab(3);
            return;
        }
        var entries = SavedInstances.list(this);
        var previous = DeviceLock.paired() && !DeviceLock.unlocked()
                ? new LinkedHashMap<String, Snapshot>() : new LinkedHashMap<>(snapshots);
        run("Refreshing SafeYOLO…", () -> {
            long generation = DeviceLock.generation();
            if ("app resumed".equals(reason) || "connection requested".equals(reason))
                CommanderApp.NETWORK.execute(() -> CommanderMessaging.renewRegistered(this));
            InstanceConnection.diagnostic("Refresh approvals and agents · " + reason);
            ui(() -> {
                if (!mayPublish(generation)) return;
                for (var entry : entries) reconnecting.add(entry.id());
                updateConnectionHeader();
            });
            var reads = entries.stream().map(entry -> CompletableFuture.runAsync(() -> {
                Snapshot result = readSnapshot(entry.id(), previous.get(entry.id()), null);
                ui(() -> publishSnapshot(entry.id(), result, generation));
            }, CommanderApp.FLEET)).toArray(CompletableFuture[]::new);
            CompletableFuture.allOf(reads).join();
            ui(() -> {
                if (mayPublish(generation)) {
                    long available = snapshots.values().stream().filter(Snapshot::verified).count();
                    status.setText(available == entries.size() ? "" : "Some saved instances could not be reached. See Diagnostics.");
                    updateConnectionHeader();
                }
            });
        });
    }

    private boolean mayPublish(long generation) {
        return generation == DeviceLock.generation() && (!DeviceLock.paired() || DeviceLock.unlocked());
    }

    private void showLists(InstanceConnection connection, String reason) {
        long generation = DeviceLock.generation();
        InstanceConnection.diagnostic("Refresh approvals and agents · " + reason);
        Snapshot result = readSnapshot(connection.instance, null, connection);
        ui(() -> {
            if (!mayPublish(generation)) return;
            publishSnapshot(connection.instance, result, generation);
            scheduleRefresh("connection updated");
        });
    }

    private Snapshot readSnapshot(String id, Snapshot previous, InstanceConnection connection) {
        InstanceConnection owner = connection == null && previous != null ? previous.owner() : connection;
        JSONArray approvals = previous == null ? new JSONArray() : previous.approvals();
        JSONArray agents = previous == null ? new JSONArray() : previous.agents();
        long updated = previous == null ? 0 : previous.updated();
        boolean approvalsCurrent = false, agentsCurrent = false, verified = false;
        try {
            if (owner == null) owner = InstanceConnection.load(this, id);
            owner.verify();
            verified = true;
            try {
                approvals = owner.request("/admin/approvals", null).getJSONArray("approvals");
                approvalsCurrent = true;
            } catch (Exception error) {
                InstanceConnection.diagnostic(owner.admin.getAuthority() + " · Approvals unavailable");
            }
            try {
                agents = owner.request("/admin/agents", null).getJSONArray("agents");
                updated = System.currentTimeMillis();
                agentsCurrent = true;
            } catch (Exception error) {
                InstanceConnection.diagnostic(owner.admin.getAuthority() + " · Agents unavailable");
            }
        } catch (Exception error) {
            InstanceConnection.diagnostic(id + " · Could not verify instance");
        }
        return new Snapshot(owner, approvals, agents, approvalsCurrent, agentsCurrent, updated, verified);
    }

    private void publishSnapshot(String id, Snapshot result, long generation) {
        if (!mayPublish(generation) || SavedInstances.list(this).stream().noneMatch(entry -> entry.id().equals(id))) return;
        reconnecting.remove(id);
        snapshots.put(id, result);
        if (result.verified()) {
            if (id.equals(SavedInstances.active(this))) {
                connected = result.owner();
                updatePushStatus();
            }
            if (foreground) feeds.computeIfAbsent(id, key -> newFeed(result.owner())).start(result.owner());
        }
        render();
    }

    private void pruneFleet() {
        var ids = SavedInstances.list(this).stream().map(SavedInstances.Entry::id).collect(java.util.stream.Collectors.toSet());
        snapshots.keySet().retainAll(ids);
        feeds.entrySet().removeIf(entry -> {
            if (ids.contains(entry.getKey())) return false;
            entry.getValue().clear();
            return true;
        });
        for (Filters filter : filters) if (!ids.contains(filter.instance)) filter.instance = "";
    }

    private List<SavedInstances.Entry> statusScope() {
        String id = tab == 3 ? SavedInstances.active(this) : filters[tab].instance;
        return SavedInstances.list(this).stream().filter(entry -> id == null || id.isEmpty() || id.equals(entry.id()))
                .collect(java.util.stream.Collectors.toList());
    }

    private String connectionStatus() {
        if (DeviceLock.paired() && !DeviceLock.unlocked()) return "Commander locked";
        var entries = statusScope();
        if (entries.isEmpty()) return "Disconnected";
        long verified = entries.stream().filter(entry -> {
            Snapshot snapshot = snapshots.get(entry.id());
            return snapshot != null && snapshot.verified();
        }).count();
        if (entries.size() != 1) return verified + " of " + entries.size() + " instances connected";
        var entry = entries.get(0);
        String state = verified == 1 ? "Connected · Verified" : reconnecting.contains(entry.id()) ? "Reconnecting…" : "Disconnected";
        return state + "\n" + entry.label();
    }

    private void updateConnectionHeader() {
        connectionHeader.setText(connectionStatus());
    }

    private void render() {
        updateConnectionHeader();
        lists.removeAllViews();
        if (tab == 3) return;
        if (DeviceLock.paired() && !DeviceLock.unlocked()) {
            text(lists, "Unlock Commander from Connection to view activity.", 15);
            return;
        }
        Filters filter = filters[tab];
        var entries = SavedInstances.list(this).stream()
                .filter(entry -> filter.instance.isEmpty() || filter.instance.equals(entry.id())).collect(java.util.stream.Collectors.toList());
        if (entries.isEmpty()) {
            text(lists, "Connect a SafeYOLO instance to see activity.", 15);
            return;
        }
        filtersButton.setText(filter.instance.isEmpty() ? "All instances · Filters and sort"
                : entries.get(0).label() + " · Filters and sort");
        if (tab == 1) {
            renderEventRows(entries, filter);
            return;
        }
        boolean approvals = tab == 0;
        var rows = new ArrayList<ActivityRow>();
        var missing = new ArrayList<String>();
        for (var entry : entries) {
            Snapshot snapshot = snapshots.get(entry.id());
            if (snapshot == null || !(approvals ? snapshot.approvalsCurrent() : snapshot.agentsCurrent()))
                missing.add(entry.label());
            if (snapshot == null || snapshot.owner() == null) continue;
            JSONArray items = approvals ? snapshot.approvals() : snapshot.agents();
            for (int i = 0; i < items.length(); i++) {
                JSONObject item = items.optJSONObject(i);
                if (item == null || (approvals && !"pending".equals(item.optString("status")))) continue;
                JSONObject scope = item.optJSONObject("approval");
                String name = EventFeed.safe(item.optString(approvals ? "agent" : "name", "Agent"));
                String state = approvals ? scope == null ? "" : EventFeed.safe(scope.optString("approval_type")).replace('_', ' ')
                        : EventFeed.safe(item.optString("agent_state", "Unavailable"));
                String fields = name + " " + entry.label() + " " + state + " "
                        + (scope == null ? "" : scope.optString("target")) + " "
                        + item.optString("summary") + " " + item.optString("request_id") + " " + item.optString("approval_id");
                if (!EventFeed.matches(queries[tab], fields) || !EventFeed.matches(filter.agent, name)
                        || (!approvals && !filter.state.isEmpty() && !filter.state.equals(state))) continue;
                rows.add(new ActivityRow(snapshot, item, name, state, approvals ? 0 : pendingFor(snapshot, item)));
            }
        }
        Comparator<ActivityRow> byHost = Comparator.comparing(row -> row.source().owner().admin.getAuthority(), String.CASE_INSENSITIVE_ORDER);
        Comparator<ActivityRow> byAgent = Comparator.comparing(ActivityRow::name, String.CASE_INSENSITIVE_ORDER);
        Comparator<ActivityRow> byState = Comparator.comparing(ActivityRow::state, String.CASE_INSENSITIVE_ORDER);
        rows.sort(approvals ? switch (filter.sort) {
            case 1 -> byAgent.thenComparing(byHost);
            case 2 -> byState.thenComparing(byHost);
            default -> byHost.thenComparing(byAgent);
        } : switch (filter.sort) {
            case 1 -> byHost.thenComparing(byAgent);
            case 2 -> byState.thenComparing(byAgent);
            case 3 -> Comparator.comparingLong((ActivityRow row) -> row.source().updated()).reversed().thenComparing(byAgent);
            case 4 -> Comparator.comparingInt(ActivityRow::pending).reversed().thenComparing(byAgent);
            default -> byAgent.thenComparing(byHost);
        });
        text(lists, rows.size() + (approvals ? " pending approvals" : " agents"), 20);
        if (!missing.isEmpty()) text(lists, "Unavailable or stale · " + String.join(", ", missing), 14);
        if (!approvals) button(lists, "Active shares…", () -> chooseShareHost(entries));
        for (ActivityRow row : rows) {
            InstanceConnection owner = row.source().owner();
            JSONObject item = row.item();
            String host = owner.admin.getAuthority();
            if (approvals) {
                JSONObject scope = item.optJSONObject("approval");
                String target = scope == null ? "" : EventFeed.safe(scope.optString("target"));
                button(lists, row.name() + " · " + row.state() + " · " + target + "\n" + host
                        + (row.source().approvalsCurrent() ? "" : " · Stale"),
                        () -> review(owner, item, row.source().approvalsCurrent()));
            } else {
                text(lists, row.name() + " · " + host, 16);
                String updated = java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
                        .format(new java.util.Date(row.source().updated()));
                text(lists, "Agent " + row.state() + " · Sandbox "
                        + EventFeed.safe(item.optString("sandbox_state", "unavailable")), 14);
                text(lists, "Checked " + updated + (row.source().agentsCurrent() ? "" : " · Stale")
                        + (row.pending() < 0 ? " · Pending count unavailable" : " · " + row.pending() + " pending"), 14);
                String problem = item.optString("runtime_error", item.optString("error"));
                if (!problem.isEmpty() && !"null".equals(problem)) text(lists, EventFeed.safe(problem), 14);
                String next = item.optString("next_action");
                if (!next.isEmpty() && !"null".equals(next)) text(lists, EventFeed.safe(next), 14);
                if (row.source().agentsCurrent() && !item.optString("agent_id").isEmpty())
                    button(lists, "Open " + row.name() + " desktop", () -> preview(owner, item.optString("agent_id")));
            }
        }
    }

    private static int pendingFor(Snapshot snapshot, JSONObject agent) {
        if (!snapshot.approvalsCurrent()) return -1;
        int count = 0;
        for (int i = 0; i < snapshot.approvals().length(); i++) {
            JSONObject item = snapshot.approvals().optJSONObject(i);
            if (item == null || !"pending".equals(item.optString("status"))) continue;
            JSONObject action = item.optJSONObject("action");
            String id = action == null ? "" : action.optString("agent_id");
            if (id.isEmpty() ? item.optString("agent").equals(agent.optString("name"))
                    : id.equals(agent.optString("agent_id"))) count++;
        }
        return count;
    }

    private void chooseShareHost(List<SavedInstances.Entry> entries) {
        if (entries.size() == 1) {
            openSharesOn(entries.get(0));
            return;
        }
        new AlertDialog.Builder(this).setTitle("Active shares")
                .setItems(entries.stream().map(SavedInstances.Entry::label).toArray(String[]::new),
                        (dialog, selected) -> openSharesOn(entries.get(selected)))
                .setNegativeButton("Cancel", null).show();
    }

    private void openSharesOn(SavedInstances.Entry entry) {
        Snapshot snapshot = snapshots.get(entry.id());
        if (snapshot == null || snapshot.owner() == null) {
            status.setText(entry.label() + " · Connection unavailable. Refresh and try again.");
            return;
        }
        activeShares(snapshot.owner());
    }

    private void renderEventRows(List<SavedInstances.Entry> entries, Filters filter) {
        var rows = new ArrayList<EventRow>();
        long start = System.currentTimeMillis() - switch (filter.time) {
            case 1 -> 3_600_000L;
            case 2 -> 86_400_000L;
            case 3 -> 604_800_000L;
            default -> Long.MAX_VALUE;
        };
        boolean narrowed = filter.time > 0 || !filter.agent.isEmpty() || !filter.state.isEmpty();
        int routine = 0;
        for (var entry : entries) {
            EventFeed feed = feeds.get(entry.id());
            text(lists, entry.label() + " · " + (feed == null ? "Event feed unavailable." : feed.coverage()), 14);
            if (feed == null) continue;
            routine += feed.routineGroups();
            for (var group : feed.groups("", showRoutineEvents || !queries[1].trim().isEmpty())) {
                if (!EventFeed.matches(queries[1], entry.label() + " " + group.searchText())) continue;
                var occurrences = group.items.stream().filter(item -> item.timestamp >= start
                        && EventFeed.matches(filter.agent, item.agent)
                        && (filter.state.isEmpty() || filter.state.equalsIgnoreCase(item.severity))).collect(java.util.stream.Collectors.toList());
                if (!occurrences.isEmpty())
                    rows.add(new EventRow(entry.label(), feed, occurrences, narrowed ? occurrences.size() : group.count));
            }
        }
        Comparator<EventRow> newest = Comparator.comparingLong((EventRow row) -> row.latest().timestamp).reversed();
        rows.sort(switch (filter.sort) {
            case 1 -> newest.reversed();
            case 2 -> Comparator.comparingInt((EventRow row) -> severityRank(row.latest().severity)).reversed().thenComparing(newest);
            case 3 -> Comparator.comparingInt(EventRow::count).reversed().thenComparing(newest);
            default -> newest;
        });
        text(lists, rows.size() + " event groups" + (narrowed ? " · Retained matches" : ""), 20);
        if (routine > 0 && queries[1].trim().isEmpty())
            button(lists, showRoutineEvents ? "Hide routine responses" : "Show routine responses", () -> {
                showRoutineEvents = !showRoutineEvents;
                render();
            });
        if (rows.isEmpty()) text(lists, "No retained events match this view.", 14);
        for (EventRow row : rows) {
            var latest = row.latest();
            String context = row.host() + " · " + latest.time
                    + (latest.agent.isEmpty() ? "" : " · " + latest.agent)
                    + (latest.severity.isEmpty() ? "" : " · " + latest.severity);
            button(lists, latest.summary + "\n" + context + (row.count() > 1 ? " · " + row.count() + " occurrences" : ""),
                    () -> eventDetails(row, false, false));
        }
        TextView feedHelp = text(lists, "What the host filters out", 14);
        feedHelp.setPaintFlags(feedHelp.getPaintFlags() | android.graphics.Paint.UNDERLINE_TEXT_FLAG);
        feedHelp.setMinHeight(Math.round(48 * getResources().getDisplayMetrics().density));
        feedHelp.setGravity(android.view.Gravity.CENTER_VERTICAL);
        feedHelp.setFocusable(true);
        feedHelp.setOnClickListener(view -> {
            Uri docs = Uri.parse("https://github.com/craigbalding/safeyolo/blob/master/"
                    + "docs/operator-controls-627-evidence.md#live-operator-events");
            try { startActivity(new Intent(Intent.ACTION_VIEW, docs)); }
            catch (android.content.ActivityNotFoundException error) { status.setText("No browser available to open the event feed docs."); }
        });
    }

    private static int severityRank(String value) {
        return switch (value.toLowerCase(java.util.Locale.ROOT)) {
            case "critical" -> 5;
            case "high" -> 4;
            case "medium" -> 3;
            case "low" -> 2;
            case "informational" -> 1;
            default -> 0;
        };
    }

    private void showFilters() {
        int page = tab;
        if (page == 3 || DeviceLock.paired() && !DeviceLock.unlocked()) return;
        Filters filter = filters[page];
        var entries = SavedInstances.list(this);
        var headings = new ArrayList<String>();
        headings.add("All instances");
        for (var entry : entries) headings.add(entry.label());
        int selected = 0;
        for (int i = 0; i < entries.size(); i++) if (entries.get(i).id().equals(filter.instance)) selected = i + 1;
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * getResources().getDisplayMetrics().density);
        form.setPadding(padding, 0, padding, 0);
        var instance = filterChoice(form, "Instance", headings, selected);
        text(form, "Agent", 14);
        EditText agent = new EditText(this);
        agent.setHint("Any agent");
        agent.setSingleLine(true);
        agent.setText(filter.agent);
        form.addView(agent);
        var states = new ArrayList<String>();
        states.add(page == 1 ? "Any severity" : "Any state");
        if (page == 1) states.addAll(java.util.Arrays.asList("Critical", "High", "Medium", "Low", "Informational"));
        if (page == 2) {
            var found = new java.util.TreeSet<String>();
            for (Snapshot snapshot : snapshots.values())
                for (int i = 0; i < snapshot.agents().length(); i++) {
                    JSONObject item = snapshot.agents().optJSONObject(i);
                    if (item != null) found.add(EventFeed.safe(item.optString("agent_state", "Unavailable")));
                }
            states.addAll(found);
        }
        var state = page == 0 ? null : filterChoice(form, page == 1 ? "Severity" : "Agent state",
                states, Math.max(0, states.indexOf(filter.state)));
        var time = page != 1 ? null : filterChoice(form, "Time range",
                java.util.Arrays.asList("Retained time", "Last hour", "Last 24 hours", "Last 7 days"), filter.time);
        var sort = filterChoice(form, "Sort by", switch (page) {
            case 0 -> java.util.Arrays.asList("Instance", "Agent", "Action");
            case 1 -> java.util.Arrays.asList("Newest first", "Oldest first", "Severity", "Occurrence count");
            default -> java.util.Arrays.asList("Agent name", "Instance", "Agent state", "Last update", "Pending approvals");
        }, filter.sort);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(form);
        new AlertDialog.Builder(this).setTitle("Filters and sort").setView(scroll)
                .setNegativeButton("Cancel", null).setNeutralButton("Reset", (dialog, ignored) -> {
                    filters[page] = new Filters();
                    render();
                }).setPositiveButton("Apply", (dialog, ignored) -> {
                    int index = instance.getSelectedItemPosition();
                    filter.instance = index <= 0 ? "" : entries.get(index - 1).id();
                    filter.agent = agent.getText().toString().trim();
                    filter.state = state == null || state.getSelectedItemPosition() <= 0 ? "" : state.getSelectedItem().toString();
                    filter.time = time == null ? 0 : time.getSelectedItemPosition();
                    filter.sort = sort.getSelectedItemPosition();
                    render();
                }).show();
    }

    private android.widget.Spinner filterChoice(LinearLayout form, String label, List<String> options, int index) {
        text(form, label, 14);
        var spinner = new android.widget.Spinner(this);
        spinner.setContentDescription(label);
        spinner.setMinimumHeight(Math.round(48 * getResources().getDisplayMetrics().density));
        var adapter = new android.widget.ArrayAdapter<>(this, android.R.layout.simple_spinner_item, options);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinner.setAdapter(adapter);
        spinner.setSelection(index);
        form.addView(spinner);
        return spinner;
    }

    private void eventDetails(EventRow row, boolean related, boolean refs) {
        StringBuilder text = new StringBuilder(row.host() + " · Latest " + row.latest().time
                + " · " + row.count() + (row.count() == 1 ? " occurrence" : " occurrences") + "\n\n");
        java.util.HashSet<String> requests = new java.util.HashSet<>();
        for (int index = row.items().size() - 1; index >= 0; index--) {
            EventFeed.Occurrence item = row.items().get(index);
            if (!related) text.append(item.format(refs)).append("\n\n");
            else if (!item.request.isEmpty() && requests.add(item.request)) {
                text.append(item.time).append(" · ").append(item.summary).append("\n\n");
                java.util.List<EventFeed.Occurrence> matches = row.feed().related(item);
                if (matches.isEmpty()) text.append("No other retained events for this request.\n\n");
                else for (EventFeed.Occurrence match : matches) text.append(match.format(refs)).append("\n\n");
            }
        }
        AlertDialog.Builder dialog = new AlertDialog.Builder(this).setTitle(related ? "Related events" : "Event details")
                .setMessage(text.toString()).setNegativeButton("Close", null)
                .setNeutralButton(refs ? "Hide references" : "Show references",
                        (ignored, which) -> eventDetails(row, related, !refs));
        if (related || row.items().stream().anyMatch(event -> !event.request.isEmpty()))
            dialog.setPositiveButton(related ? "Back to details" : "Show related events",
                    (ignored, which) -> eventDetails(row, !related, refs));
        dialog.show();
    }

    private void showDiagnostics() {
        String snapshot = String.join("\n", SavedInstances.list(this).stream().map(entry -> {
            EventFeed feed = feeds.get(entry.id());
            return entry.label() + " · " + (feed == null ? "Event feed unavailable." : feed.coverage() + " " + feed.retainedSummary());
        }).collect(java.util.stream.Collectors.toList())) + "\n" + pushStatus.getText()
                + "\n\n" + InstanceConnection.diagnostics();
        new AlertDialog.Builder(this).setTitle("Connection diagnostics").setMessage(snapshot)
                .setNegativeButton("Close", null).setPositiveButton("Copy", (dialog, which) ->
                        getSystemService(ClipboardManager.class).setPrimaryClip(
                                ClipData.newPlainText("SafeYOLO diagnostics", snapshot))).show();
    }

    private void review(InstanceConnection connection, JSONObject item, boolean fresh) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * getResources().getDisplayMetrics().density);
        content.setPadding(padding, padding / 2, padding, padding / 2);
        JSONObject approval = item.optJSONObject("approval");
        text(content, connection.admin.getAuthority() + " · " + connection.instance, 14);
        text(content, "Agent: " + EventFeed.safe(item.optString("agent")), 16);
        if (approval != null)
            text(content, "Target: " + EventFeed.safe(approval.optString("target")), 16);
        JSONObject action = item.optJSONObject("action");
        if (action != null && "host_operation".equals(action.optString("kind"))) {
            JSONObject work = action.optJSONObject("coord_work");
            if (work != null && !work.optString("title").isEmpty())
                text(content, "Work: " + EventFeed.safe(work.optString("title")), 16);
        }
        text(content, EventFeed.safe(item.optString("summary")), 16);
        if (hostDiagnostic(action)) {
            String reason = EventFeed.safe(item.optString("untrusted_reason_text"));
            if (!reason.isEmpty()) text(content, "Agent’s explanation: " + reason, 14);
        }

        boolean decidable = fresh && "pending".equals(item.optString("status"))
                && approval != null && !"commander_setup".equals(approval.optString("approval_type"));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Approval request")
                .setView(scroll).setNegativeButton("Close", null)
                .setNeutralButton("Review…", (ignored, which) -> approvalDetails(connection, item, fresh))
                .create();
        if (decidable) {
            JSONArray options = item.optJSONArray("options");
            if (options == null && !item.has("options")) {
                button(content, "Approve", () -> {
                    dialog.dismiss();
                    decide(connection, item, "approve", null);
                });
            } else {
                int available = 0;
                for (int i = 0; options != null && i < options.length(); i++) {
                    JSONObject option = options.optJSONObject(i);
                    if (option == null || !option.optString("status", "available").equals("available")) continue;
                    String id = option.optString("id");
                    if (id.isEmpty()) continue;
                    available++;
                    String effect = EventFeed.safe(option.optString("effect"));
                    if (!effect.isEmpty() && !effect.equals(EventFeed.safe(item.optString("summary"))))
                        text(content, effect, 14);
                    button(content, approvalActionLabel(id, action), () -> {
                        dialog.dismiss();
                        decide(connection, item, "approve", id);
                    });
                }
                if (available == 0) text(content, "No approval option is available.", 14);
            }
            button(content, "Deny", () -> {
                dialog.dismiss();
                decide(connection, item, "reject", null);
            });
        }
        dialog.show();
    }

    private static boolean hostDiagnostic(JSONObject action) {
        if (action == null) return false;
        String id = action.optString("action_id");
        return "service.triage".equals(id) || "host.health".equals(id) || "host.inspect".equals(id);
    }

    private static String approvalActionLabel(String id, JSONObject action) {
        if ("once".equals(id) && hostDiagnostic(action)) {
            JSONObject parameters = action.optJSONObject("parameters");
            int seconds = parameters == null ? 0 : parameters.optInt("ttl_seconds");
            if (seconds > 0) {
                String duration = seconds % 60 == 0 ? seconds / 60 + " min" : seconds + " sec";
                return "Approve for " + duration;
            }
        }
        return switch (id) {
            case "once", "exact" -> "Approve once";
            case "persistent" -> "Approve permanently";
            case "diagnostic_one_off" -> "Approve this investigation";
            case "diagnostic_standing" -> "Approve standing access";
            case "run" -> "Approve for this run";
            case "session" -> "Approve for this session";
            case "remembered" -> "Approve with expiry";
            default -> "Approve " + EventFeed.safe(id.replace('_', ' '));
        };
    }

    private void approvalDetails(InstanceConnection connection, JSONObject item, boolean fresh) {
        JSONObject scope = item.optJSONObject("approval");
        StringBuilder evidence = new StringBuilder(connection.admin.getAuthority() + "\n" + connection.instance
                + "\n\nAgent: " + EventFeed.safe(item.optString("agent"))
                + "\nRequested action: " + (scope == null ? "Unavailable" : EventFeed.safe(scope.optString("approval_type")).replace('_', ' '))
                + "\nTarget: " + (scope == null ? "Unavailable" : EventFeed.safe(scope.optString("target")))
                + "\n" + EventFeed.safe(item.optString("summary")));
        for (String field : new String[]{"status", "action", "options", "assessment", "guidance", "result"})
            if (item.has(field)) evidence.append("\n\n").append(field).append("\n").append(item.opt(field));
        if (item.has("untrusted_reason_text")) evidence.append("\n\nAgent’s explanation (untrusted)\n")
                .append(JSONObject.quote(item.optString("untrusted_reason_text")));
        new AlertDialog.Builder(this).setTitle("Review approval")
                .setMessage(evidence.toString()).setNegativeButton("Back", (dialog, ignored) -> review(connection, item, fresh))
                .show();
    }

    private void decide(InstanceConnection connection, JSONObject item, String decision, String option) {
        run("Checking the reviewed request…", () -> {
            if (SavedInstances.list(this).stream().noneMatch(entry -> entry.id().equals(connection.instance)))
                throw new IllegalStateException("This SafeYOLO connection was removed.");
            JSONObject outcome = connection.decide(item, decision, option);
            JSONObject preview = outcome.optJSONObject("operator_preview");
            String result = connection.admin.getAuthority() + " · SafeYOLO recorded: " + outcome.optString("status", "unknown");
            ui(() -> {
                Snapshot snapshot = snapshots.get(connection.instance);
                if (snapshot != null) {
                    JSONArray remaining = new JSONArray();
                    for (int i = 0; i < snapshot.approvals().length(); i++) {
                        JSONObject row = snapshot.approvals().optJSONObject(i);
                        if (row != null && !(row.optString("approval_id").equals(item.optString("approval_id"))
                                && row.optString("request_id").equals(item.optString("request_id")))) remaining.put(row);
                    }
                    snapshots.put(connection.instance, new Snapshot(snapshot.owner(), remaining, snapshot.agents(),
                            snapshot.approvalsCurrent(), snapshot.agentsCurrent(), snapshot.updated(), snapshot.verified()));
                }
                render();
                status.setText(result);
                scheduleRefresh("approval decision recorded");
            });
            if (preview != null) ui(() -> openPreview(preview));
        });
    }

    private void activeShares(InstanceConnection connection) {
        run("Loading active shares…", () -> {
            connection.verify();
            JSONArray shares = connection.request("/admin/previews", null).getJSONArray("items");
            ui(() -> showShares(connection, shares));
        });
    }

    private void showShares(InstanceConnection connection, JSONArray shares) {
        if (DeviceLock.paired() && !DeviceLock.unlocked()) return;
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(24 * getResources().getDisplayMetrics().density);
        content.setPadding(padding, padding, padding, padding);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Active shares")
                .setView(scroll).setNegativeButton("Close", null).create();
        if (shares.length() == 0) text(content, "No active shares.", 16);
        for (int i = 0; i < shares.length(); i++) {
            JSONObject share = shares.optJSONObject(i);
            if (share == null || !share.optString("id").startsWith("preview:")) continue;
            String name = EventFeed.safe(share.optString("agent"));
            String kind = "web_publication".equals(share.optString("kind"))
                    ? "Web port " + share.optInt("guest_port") : "Desktop";
            String audience = "tailnet".equals(share.optString("audience")) ? "Tailnet" : "Host only";
            String label = name + " · " + kind + " · " + audience;
            long expiry = share.optLong("expires_at", 0);
            long remaining = Math.max(0, expiry - System.currentTimeMillis() / 1000);
            text(content, label, 16);
            text(content, expiry == 0 ? "Until stopped or the agent run ends"
                    : remaining / 3600 + " h " + (remaining % 3600) / 60 + " min remaining", 14);
            if ("tailnet".equals(share.optString("audience"))) {
                button(content, "Open · " + name + " " + kind, () -> {
                    dialog.dismiss();
                    run("Opening share…", () -> {
                        connection.verify();
                        JSONObject preview = connection.request("/admin/previews/open",
                                new JSONObject().put("id", share.getString("id")));
                        if (!share.getString("id").equals(preview.optString("id")))
                            throw new IllegalStateException("SafeYOLO returned a different share.");
                        ui(() -> openPreview(preview));
                    });
                });
            }
            if (expiry > 0 && share.optLong("max_add_seconds") > 0) {
                button(content, "Extend… · " + name + " " + kind, () -> {
                    dialog.dismiss();
                    chooseExtension(connection, share, label, expiry);
                });
            }
        }
        dialog.show();
    }

    private void chooseExtension(InstanceConnection connection, JSONObject share, String label, long expiry) {
        long maximum = share.optLong("max_add_seconds");
        java.util.LinkedHashMap<Integer, String> choices = new java.util.LinkedHashMap<>();
        for (int seconds : new int[]{900, 3600, 14400, 86400}) {
            if (seconds <= maximum) choices.put(seconds, "+" + seconds / 60 + " min");
        }
        if (choices.isEmpty()) choices.put((int) maximum, "+" + maximum + " sec");
        new AlertDialog.Builder(this).setTitle("Extend " + label)
                .setItems(choices.values().toArray(new String[0]), (dialog, index) -> {
                    int seconds = new ArrayList<>(choices.keySet()).get(index);
                    String until = java.text.DateFormat.getDateTimeInstance()
                            .format(new java.util.Date((expiry + seconds) * 1000L));
                    new AlertDialog.Builder(this).setTitle("Extend share")
                            .setMessage(label + "\nNew expiry: " + until)
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Extend", (confirm, ignored) -> run("Extending share…", () -> {
                                connection.verify();
                                connection.request("/admin/previews", new JSONObject()
                                        .put("id", share.getString("id"))
                                        .put("revision", share.getString("revision"))
                                        .put("add_seconds", seconds));
                                JSONArray current = connection.request("/admin/previews", null).getJSONArray("items");
                                ui(() -> { status.setText("Share extended."); showShares(connection, current); });
                            })).show();
                }).setNegativeButton("Cancel", null).show();
    }

    private void preview(InstanceConnection connection, String agent) {
        run("Opening desktop preview…", () -> {
            connection.verify();
            JSONObject preview = connection.request("/admin/agents/" + Uri.encode(agent) + "/desktop/present", new JSONObject());
            if (!agent.equals(preview.optString("agent_id"))) throw new IllegalStateException("SafeYOLO returned another agent’s preview.");
            if (!agent.equals(preview.optString("agent_id")))
                throw new IllegalStateException("SafeYOLO returned a preview for a different agent.");
            ui(() -> openPreview(preview));
        });
    }

    private void openPreview(JSONObject preview) {
        Uri url = Uri.parse(preview.optString("url"));
        String code = preview.optString("unlock_code");
        if (!"https".equals(url.getScheme()) || url.getHost() == null
                || !url.getHost().endsWith(".ts.net") || url.getUserInfo() != null || code.isEmpty()) {
            status.setText("SafeYOLO did not return a Tailnet preview for this phone.");
            return;
        }
        try {
            getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("SafeYOLO preview unlock code", code));
            startActivity(new Intent(Intent.ACTION_VIEW, url));
            status.setText("Unlock code copied. Paste it into the browser preview.");
        } catch (Exception error) { status.setText("Could not open the preview browser."); }
    }

    private interface Operation { void run() throws Exception; }
    @Override public void onUserInteraction() {
        super.onUserInteraction();
        DeviceLock.interact();
    }

    private void lockSettings() {
        int[] minutes = {5, 15, 30, 60, 120, 240, 480, 1440};
        String[] labels = {"5 minutes", "15 minutes", "30 minutes", "1 hour", "2 hours", "4 hours", "8 hours", "24 hours"};
        var preferences = SavedInstances.settings(this);
        new AlertDialog.Builder(this).setTitle("Commander lock settings")
                .setItems(new String[]{"Lock after inactivity · " + DeviceLock.timeoutMinutes() + " min",
                        "Lock when device locks · " + (DeviceLock.lockOnScreenOff() ? "On" : "Off")}, (dialog, selected) -> {
                    if (selected == 0) {
                        new AlertDialog.Builder(this).setTitle("Lock after inactivity")
                                .setItems(labels, (ignored, index) ->
                                        preferences.edit().putInt("commander_idle_minutes", minutes[index]).apply())
                                .setNegativeButton("Cancel", null).show();
                    } else {
                        new AlertDialog.Builder(this).setTitle("Lock when device locks")
                                .setItems(new String[]{"On", "Off"}, (ignored, index) ->
                                        preferences.edit().putBoolean("commander_lock_screen", index == 0).apply())
                                .setNegativeButton("Cancel", null).show();
                    }
                }).setNegativeButton("Close", null).show();
    }

    private void clearLockedView() {
        feeds.values().forEach(EventFeed::stop);
        snapshots.clear();
        reconnecting.clear();
        connected = null;
        noticedEvent = null;
        eventNotice.setVisibility(View.GONE);
        if (lists != null) lists.removeAllViews();
        status.setText("Commander locked.");
        updateConnectionHeader();
        if (pushStatus != null) updatePushStatus();
    }

    private void finishUnlock(boolean success) {
        unlocking = false;
        Runnable next = afterUnlock;
        afterUnlock = null;
        if (success) {
            DeviceLock.unlock();
            if (next != null) next.run();
        } else {
            status.setText("Commander locked.");
        }
    }

    private void promptUnlock(Intent credentialPrompt) {
        if (Build.VERSION.SDK_INT >= 30) {
            int methods = android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
                    | android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL;
            var manager = getSystemService(android.hardware.biometrics.BiometricManager.class);
            if (manager != null && manager.canAuthenticate(methods)
                    == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS) {
                new android.hardware.biometrics.BiometricPrompt.Builder(this)
                        .setTitle("Unlock Commander").setAllowedAuthenticators(methods).build()
                        .authenticate(new android.os.CancellationSignal(), getMainExecutor(),
                                new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                                    @Override public void onAuthenticationSucceeded(
                                            android.hardware.biometrics.BiometricPrompt.AuthenticationResult result) {
                                        finishUnlock(true);
                                    }
                                    @Override public void onAuthenticationError(int code, CharSequence error) {
                                        finishUnlock(false);
                                    }
                                });
                return;
            }
        }
        unlockRequest.launch(credentialPrompt);
    }

    private void run(String message, Operation operation) {
        if (busy || unlocking) return;
        if (DeviceLock.paired() && !DeviceLock.unlocked()) {
            clearLockedView();
            var keyguard = getSystemService(android.app.KeyguardManager.class);
            Intent prompt = keyguard.createConfirmDeviceCredentialIntent("Unlock Commander", null);
            if (prompt == null) {
                status.setText("Restore your device screen lock to unlock Commander.");
                return;
            }
            unlocking = true;
            afterUnlock = () -> run(message, operation);
            promptUnlock(prompt);
            return;
        }
        busy = true;
        status.setText(message);
        CommanderApp.NETWORK.execute(() -> {
            try { operation.run(); }
            catch (Exception error) { ui(() -> status.setText(error.getMessage())); }
            finally { ui(() -> { busy = false; swipe.setRefreshing(false); }); }
        });
    }

    private void ui(Runnable action) {
        runOnUiThread(() -> { if (!isFinishing() && !isDestroyed()) action.run(); });
    }

    private TextView text(LinearLayout area, String value, int size) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        area.addView(view);
        return view;
    }

    private Button button(LinearLayout area, String label, Runnable action) {
        Button view = new Button(this);
        view.setText(label);
        view.setAllCaps(false);
        view.setOnClickListener(clicked -> action.run());
        area.addView(view);
        return view;
    }
}
