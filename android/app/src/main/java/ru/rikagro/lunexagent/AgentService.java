package ru.rikagro.lunexagent;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;

/**
 * Visible, user-started data-sync service. Android may time-limit it on newer OS versions.
 * No boot receiver, AccessibilityService, screen capture, privileged or shell operations.
 */
public class AgentService extends Service {
    public static final String STOP = "ru.rikagro.lunexagent.STOP";
    public static final String CHANNEL = "lunex_agent_status";
    private ScheduledExecutorService executor;
    private volatile boolean active;

    @Override public void onCreate() {
        super.onCreate();
        NotificationManager manager = getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL, "Lunex Agent", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Защищённое соединение с вашим VPS");
        manager.createNotificationChannel(channel);
    }

    private Notification notification(String status) {
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent openIntent = PendingIntent.getActivity(this, 1, open,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Intent stop = new Intent(this, AgentService.class).setAction(STOP);
        PendingIntent stopIntent = PendingIntent.getService(this, 2, stop,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CHANNEL)
                .setContentTitle("Lunex Agent")
                .setContentText(status)
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentIntent(openIntent)
                .setOngoing(true)
                .addAction(android.R.drawable.ic_media_pause, "Остановить", stopIntent)
                .build();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && STOP.equals(intent.getAction())) {
            stopSelf();
            return START_NOT_STICKY;
        }
        // Must enter foreground promptly after startForegroundService().
        Notification n = notification("Связь с VPS активна");
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(23, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(23, n);
        }
        if (active) return START_NOT_STICKY;
        active = true;
        executor = Executors.newSingleThreadScheduledExecutor();
        executor.scheduleWithFixedDelay(this::heartbeat, 0, 30, TimeUnit.SECONDS);
        // The extra receiver is strictly opt-in in the visible UI.
        // Each transfer handles one bounded binary chunk, never an entire APK in RAM.
        executor.scheduleWithFixedDelay(this::pollBinary, 3, 3, TimeUnit.SECONDS);
        return START_NOT_STICKY;
    }

    private void heartbeat() {
        if (!active) return;
        try {
            JSONObject identity = new SecureStore(this).read();
            String id = identity.optString("device_id", "");
            String credential = identity.optString("credential", "");
            if (id.isEmpty() || credential.isEmpty()) {
                markStatus("Нет подключения");
                stopSelf();
                return;
            }
            Gateway.Reply response = Gateway.post("/agent/heartbeat", new JSONObject().put("device_id", id), credential);
            if (response.status == 401 || response.status == 403) {
                markStatus("Доступ отозван");
                stopSelf();
                return;
            }
            if (response.status != 200) {
                markStatus("Ошибка связи HTTP " + response.status);
                return;
            }
            markStatus("Online");
            // Only a built-in, typed host.info job can be processed. Default policy deny.
            Gateway.Reply work = Gateway.post("/agent/work/lease", new JSONObject().put("device_id", id), credential);
            if (work.status != 200) return;
            JSONObject job = work.body.optJSONObject("job");
            if (job != null && "host.info".equals(job.optString("action", ""))) {
                JSONObject result = Gateway.hostInfo();
                Gateway.post("/agent/work/result", new JSONObject()
                        .put("device_id", id).put("job_id", job.getString("id"))
                        .put("lease", job.getString("lease")).put("result", result), credential);
            }
            // Relay is isolated from host.info. Files are stored app-private only.
            Gateway.Reply inbound = Gateway.post("/agent/relay/destination",
                    new JSONObject().put("device_id", id), credential);
            if (inbound.status == 200) {
                JSONObject transfer = inbound.body.optJSONObject("job");
                if (transfer != null) {
                    try {
                        String digest = PrivateInbox.receive(this, transfer);
                        Gateway.post("/agent/relay/ack", new JSONObject()
                                .put("device_id", id).put("id", transfer.getString("id"))
                                .put("lease", transfer.getString("lease"))
                                .put("sha256", digest), credential);
                        markStatus("Online · получен текстовый файл");
                    } catch (Exception rejected) {
                        // No leak of file content or secret-bearing exception text.
                        markStatus("Online · файл не принят");
                    }
                }
            }
        } catch (Exception problem) {
            // Never store exception messages because they may include sensitive URL details.
            markStatus("Нет связи, повторяем через 30 с");
        }
    }

    private void pollBinary() {
        if (!active || !getSharedPreferences("lunex_file_receive", MODE_PRIVATE)
                .getBoolean("allow_receive", false)) return;
        try {
            JSONObject identity = new SecureStore(this).read();
            String id = identity.optString("device_id", "");
            String credential = identity.optString("credential", "");
            if (id.isEmpty() || credential.isEmpty()) return;
            Gateway.Reply inbound = Gateway.postBinary("/agent/binary/destination",
                    new JSONObject().put("device_id", id), credential);
            if (inbound.status == 401 || inbound.status == 403) {
                markStatus("Доступ к устройству отозван");
                stopSelf();
                return;
            }
            if (inbound.status != 200) return;
            JSONObject job = inbound.body.optJSONObject("job");
            if (job == null) return;
            BinaryInbox.Result accepted = BinaryInbox.acceptChunk(this, job);
            JSONObject ack = new JSONObject()
                    .put("device_id", id).put("id", accepted.id)
                    .put("lease", job.getString("lease"))
                    .put("offset", accepted.offset)
                    .put("chunk_sha256", accepted.chunkSha256);
            if (accepted.finalSha256 != null) {
                ack.put("final_sha256", accepted.finalSha256);
            }
            Gateway.Reply result = Gateway.postBinary("/agent/binary/ack", ack, credential);
            if (result.status == 200) {
                markStatus(accepted.finalSha256 != null
                        ? "Online · большой файл получен" : "Online · получение файла");
            } else {
                markStatus("Online · повторим подтверждение части");
            }
        } catch (Exception problem) {
            // Never disclose transfer content, token, filename or exception details.
            markStatus("Online · приём файла временно недоступен");
        }
    }

    private void markStatus(String status) {
        getSharedPreferences("lunex_public_status", MODE_PRIVATE).edit()
                .putString("last_status", status)
                .putLong("last_check", System.currentTimeMillis()).apply();
    }

    @Override public void onDestroy() {
        active = false;
        if (executor != null) executor.shutdownNow();
        markStatus("Остановлен");
        super.onDestroy();
    }
    @Override public IBinder onBind(Intent intent) { return null; }
}
