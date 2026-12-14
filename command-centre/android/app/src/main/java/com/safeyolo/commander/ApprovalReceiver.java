package com.safeyolo.commander;

import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import androidx.work.Data;
import androidx.work.ExistingWorkPolicy;

public final class ApprovalReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if (context.getSystemService(KeyguardManager.class).isDeviceLocked()) {
            CommanderNotifications.message(context, "Unlock your phone and open Commander to approve.");
            return;
        }
        String id = intent.getStringExtra("approval");
        String instance = intent.getStringExtra("instance");
        if (id == null || instance == null) return;
        CommanderWork.enqueue(context, "commander-approve:" + instance + ":" + id, new Data.Builder()
                .putString("operation", "approve").putString("instance", instance).putString("approval", id)
                .putString("request", intent.getStringExtra("request")).putString("option", intent.getStringExtra("option"))
                .putString("proof", intent.getStringExtra("proof")).build(), ExistingWorkPolicy.KEEP);
    }
}
