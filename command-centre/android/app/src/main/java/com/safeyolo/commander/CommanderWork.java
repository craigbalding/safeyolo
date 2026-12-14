package com.safeyolo.commander;

import android.content.Context;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.work.Data;
import androidx.work.ExistingWorkPolicy;
import androidx.work.OneTimeWorkRequest;
import androidx.work.OutOfQuotaPolicy;
import androidx.work.WorkManager;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

import org.json.JSONObject;

public final class CommanderWork extends Worker {
    public CommanderWork(@NonNull Context context, @NonNull WorkerParameters parameters) {
        super(context, parameters);
    }

    static void enqueue(Context context, String identity, Data data, ExistingWorkPolicy policy) {
        var request = new OneTimeWorkRequest.Builder(CommanderWork.class).setInputData(data);
        if (Build.VERSION.SDK_INT >= 31)
            request.setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST);
        WorkManager.getInstance(context).enqueueUniqueWork(identity, policy, request.build());
    }

    @NonNull @Override public Result doWork() {
        Context context = getApplicationContext();
        Data input = getInputData();
        boolean decide = "approve".equals(input.getString("operation"));
        String instance = input.getString("instance");
        try {
            var saved = SavedInstances.registered(context, instance);
            if (saved == null) return Result.success();
            if (!CommanderMessaging.canRead(context, saved)) {
                CommanderNotifications.category(context, instance, "approvals");
                return Result.success();
            }
            InstanceConnection connection = InstanceConnection.load(context, instance);
            if (!decide) {
                InstanceConnection.diagnostic("Refresh approvals · Firebase alert");
                CommanderNotifications.pending(context, connection, connection.pending());
                return Result.success();
            }
            JSONObject item = connection.approval(input.getString("approval"));
            if (!item.optString("request_id").equals(input.getString("request"))
                    || !InstanceConnection.fingerprint(item).equals(input.getString("proof"))) {
                String status = item.optString("status");
                CommanderNotifications.message(context, InstanceConnection.terminal(status)
                        ? "SafeYOLO recorded: " + status
                        : "This approval changed. Open Commander to review.");
                return Result.success();
            }
            JSONObject action = item.optJSONObject("action");
            JSONObject option = CommanderNotifications.defaultOption(item, item.optJSONArray("options"), action);
            if (!"pending".equals(item.optString("status")) || option == null
                    || !option.optString("id").equals(input.getString("option"))
                    || CommanderNotifications.scope(item, action, option) == null) {
                CommanderNotifications.message(context, "This option is no longer available. Open Commander to review.");
                return Result.success();
            }
            JSONObject outcome = connection.decide(item, "approve", option.getString("id"));
            CommanderNotifications.dismiss(context, connection.instance, item.optString("approval_id"));
            CommanderNotifications.message(context, "SafeYOLO recorded: " + outcome.optString("status", "unknown"));
            return Result.success();
        } catch (Exception error) {
            if (decide) CommanderNotifications.message(context,
                    "Could not confirm the approval. Open Commander to check its outcome.");
            else if (instance != null) CommanderNotifications.category(context, instance, "approvals");
            return Result.failure();
        }
    }
}
