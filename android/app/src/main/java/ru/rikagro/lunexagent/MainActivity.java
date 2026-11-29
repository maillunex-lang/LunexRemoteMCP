package ru.rikagro.lunexagent;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.res.ColorStateList;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.WindowInsets;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import org.json.JSONObject;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** User-controlled pairing UI. Owner password is never entered or stored in this app. */
public class MainActivity extends Activity {
    private static final String OWNER_URL = "https://rikagro.ru/mcplunex/owner/devices";
    private static final int EXPORT_DOCUMENT_CODE = 7213;
    private File pendingExportFile;
    private static final int BACKGROUND = Color.rgb(9, 23, 33);
    private static final int CARD = Color.rgb(21, 43, 55);
    private static final int MINT = Color.rgb(115, 236, 199);
    private static final int FOREGROUND = Color.rgb(236, 249, 246);
    private static final int SECONDARY = Color.rgb(163, 183, 193);
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService network = Executors.newSingleThreadExecutor();
    private SecureStore store;
    private LinearLayout content;
    private String deviceName = "iQOO 15R";
    private boolean polling, busy;
    private long lastRenderedCheck = -1;
    private long nextPollAt;
    private final Runnable ticker = new Runnable() {
        @Override public void run() {
            if (!polling) return;
            updateFromStorage();
            if (System.currentTimeMillis() > nextPollAt && !busy) {
                try {
                    JSONObject state = store.read();
                    if ("pending".equals(state.optString("state"))) {
                        nextPollAt = System.currentTimeMillis() + 5000;
                        pollExchange();
                    }
                } catch (Exception ignored) {
                    statusMessage("Не удалось прочитать защищённые данные");
                }
            }
            ui.postDelayed(this, 5000);
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(BACKGROUND);
        getWindow().setNavigationBarColor(BACKGROUND);
        store = new SecureStore(this);
        draw();
    }

    @Override protected void onResume() {
        super.onResume();
        polling = true;
        nextPollAt = 0;
        ui.removeCallbacks(ticker);
        ui.post(ticker);
    }

    @Override protected void onPause() {
        polling = false;
        ui.removeCallbacks(ticker);
        super.onPause();
    }

    @Override protected void onDestroy() {
        network.shutdown();
        super.onDestroy();
    }

    private GradientDrawable shape(int color, int stroke, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        if (stroke != Color.TRANSPARENT) d.setStroke(dp(1), stroke);
        return d;
    }
    private int dp(int value) { return Math.round(getResources().getDisplayMetrics().density * value); }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setPadding(0, dp(3), 0, dp(3));
        if (bold) t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        t.setTextIsSelectable(false);
        return t;
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private LinearLayout card(String title) {
        LinearLayout c = column();
        c.setPadding(dp(18), dp(16), dp(18), dp(17));
        c.setBackground(shape(CARD, Color.rgb(49, 77, 89), 19));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(15);
        content.addView(c, lp);
        c.addView(text(title, 18, FOREGROUND, true));
        return c;
    }

    private Button button(String label, boolean primary, View.OnClickListener action) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(15);
        b.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        b.setTextColor(primary ? BACKGROUND : FOREGROUND);
        b.setBackground(shape(primary ? MINT : Color.rgb(39, 67, 79), Color.TRANSPARENT, 13));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(51));
        lp.topMargin = dp(11);
        b.setOnClickListener(action);
        b.setLayoutParams(lp);
        return b;
    }

    private void draw() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BACKGROUND);
        if (Build.VERSION.SDK_INT >= 30) {
            scroll.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                scroll.setPadding(0, bars.top, 0, bars.bottom);
                return insets;
            });
        } else {
            scroll.setFitsSystemWindows(true);
        }
        content = column();
        content.setPadding(dp(21), dp(28), dp(21), dp(45));
        scroll.addView(content);
        setContentView(scroll);

        TextView eyebrow = text("LUNEX  •  REMOTE", 13, MINT, true);
        content.addView(eyebrow);
        content.addView(text("Твои устройства.\nОдна сеть.", 28, FOREGROUND, true));
        TextView subtitle = text("iQOO 15R · Android " + Build.VERSION.RELEASE, 14, SECONDARY, false);
        subtitle.setPadding(0, dp(7), 0, dp(25));
        content.addView(subtitle);

        JSONObject state;
        try { state = store.read(); }
        catch (Exception ex) { state = new JSONObject(); }

        String mode = state.optString("state", "");
        LinearLayout status = card("Соединение с VPS");
        if ("paired".equals(mode)) {
            long seen = getSharedPreferences("lunex_public_status", MODE_PRIVATE).getLong("last_check", 0);
            String current = seen > 0 && System.currentTimeMillis() - seen < 90000
                    ? getSharedPreferences("lunex_public_status", MODE_PRIVATE).getString("last_status", "Проверка")
                    : "Ожидает запуска службы";
            status.addView(text("●  " + current, 17, MINT, true));
            status.addView(text("Устройство сопряжено и ключ защищён Android Keystore.", 13, SECONDARY, false));
            status.addView(button("Включить безопасную связь", true, v -> beginService()));
            status.addView(button("Остановить связь", false, v -> stopService(new Intent(this, AgentService.class))));
        } else if ("pending".equals(mode)) {
            status.addView(text("●  Ожидается подтверждение владельца", 16, MINT, true));
            status.addView(text("Запрос действителен 10 минут. Открой кабинет, введи Request ID и код, затем вернись сюда.", 13, SECONDARY, false));
            final String requestId = state.optString("request_id");
            final String code = state.optString("pairing_code");
            status.addView(text("REQUEST ID", 11, SECONDARY, true));
            status.addView(text(requestId, 14, FOREGROUND, true));
            status.addView(button("Скопировать Request ID", false, v -> copy("Request ID", requestId)));
            status.addView(text("ОДНОРАЗОВЫЙ КОД", 11, SECONDARY, true));
            status.addView(text(code, 27, MINT, true));
            status.addView(button("Скопировать код", false, v -> copy("Код Lunex", code)));
            status.addView(button("Открыть кабинет владельца", true, v -> browser()));
            status.addView(button("Отменить сопряжение", false, v -> {
                store.clear(); draw();
            }));
        } else {
            status.addView(text("○  Телефон пока не подключён", 16, SECONDARY, true));
            status.addView(text("Создай одноразовую заявку, затем подтверди устройство в кабинете Lunex Remote.", 13, SECONDARY, false));
            EditText name = new EditText(this);
            name.setSingleLine(true);
            name.setText(deviceName);
            name.setTextColor(FOREGROUND);
            name.setHintTextColor(SECONDARY);
            name.setHint("Имя устройства");
            name.setSelectAllOnFocus(true);
            status.addView(name);
            status.addView(button("Подключить iQOO 15R", true, v -> {
                String value = name.getText().toString().trim();
                if (!value.matches("[A-Za-z0-9 _.-]{2,64}")) {
                    statusMessage("Используй латиницу, цифры и пробелы");
                    return;
                }
                deviceName = value;
                beginPairing(value);
            }));
        }

        LinearLayout capabilities = card("Безопасность и возможности");
        capabilities.addView(text("✓  HTTPS и собственный VPS", 15, FOREGROUND, false));
        capabilities.addView(text("✓  Разрешение владельца на подключение", 15, FOREGROUND, false));
        capabilities.addView(text("✓  Шифрование ключа в Android Keystore", 15, FOREGROUND, false));
        capabilities.addView(text("✓  Мониторинг и ограниченный host.info", 15, FOREGROUND, false));
        capabilities.addView(text("✓  Приём файлов в закрытую папку по разрешению", 14, FOREGROUND, false));
        capabilities.addView(text("○  Удалённое управление экраном пока выключено", 14, SECONDARY, false));
        capabilities.addView(text("Без root, ADB, открытия портов и доступа к личным файлам.", 12, SECONDARY, false));

        LinearLayout files = card("Файлы из Windows и VPS");
        boolean allowBinary = getSharedPreferences("lunex_file_receive", MODE_PRIVATE)
                .getBoolean("allow_receive", false);
        files.addView(text("Приём APK, ZIP и других файлов идёт частями только по разрешённому заданию. " +
                "Полученные файлы хранятся внутри Lunex Agent, пока ты не сохранишь их вручную.",
                13, SECONDARY, false));
        files.addView(text(allowBinary ? "●  Приём файлов разрешён" :
                "○  Приём файлов выключен", 14,
                allowBinary ? MINT : SECONDARY, true));
        files.addView(button(allowBinary ? "Выключить приём файлов" :
                "Разрешить приём файлов", false, v -> {
            boolean next = !allowBinary;
            getSharedPreferences("lunex_file_receive", MODE_PRIVATE).edit()
                    .putBoolean("allow_receive", next).apply();
            if (next && "paired".equals(mode)) beginService();
            draw();
        }));
        files.addView(button("Обновить список", false, v -> draw()));
        try {
            BinaryInbox.Entry[] entries = BinaryInbox.completedFiles(this);
            if (entries.length == 0) {
                files.addView(text("Пока нет полученных файлов.", 13, SECONDARY, false));
            }
            for (BinaryInbox.Entry entry : entries) {
                files.addView(button("Сохранить: " + entry.displayName, false,
                        v -> chooseExport(entry)));
            }
        } catch (Exception problem) {
            files.addView(text("Не удалось открыть список полученных файлов.", 13, SECONDARY, false));
        }

        LinearLayout health = card("Состояние телефона");
        Intent battery = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        if (battery != null) {
            int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
            if (level >= 0 && scale > 0) health.addView(text("Батарея: " + (level * 100 / scale) + "%", 15, FOREGROUND, false));
        }
        ActivityManager.MemoryInfo memory = new ActivityManager.MemoryInfo();
        ActivityManager manager = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
        if (manager != null) {
            manager.getMemoryInfo(memory);
            health.addView(text("Доступная ОЗУ: " + (memory.availMem / (1024 * 1024)) + " МБ", 15, FOREGROUND, false));
        }
        health.addView(text("Показатели здесь остаются на устройстве.", 12, SECONDARY, false));
        content.addView(text("Lunex Agent 0.1.3 · тестовая версия", 12, SECONDARY, false));
    }

    private static String mimeType(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".apk")) return "application/vnd.android.package-archive";
        if (lower.endsWith(".zip")) return "application/zip";
        if (lower.endsWith(".pdf")) return "application/pdf";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
        if (lower.endsWith(".txt") || lower.endsWith(".md")) return "text/plain";
        if (lower.endsWith(".json")) return "application/json";
        return "application/octet-stream";
    }

    private void chooseExport(BinaryInbox.Entry entry) {
        if (pendingExportFile != null) {
            statusMessage("Сначала заверши сохранение предыдущего файла");
            return;
        }
        pendingExportFile = entry.file;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(mimeType(entry.displayName));
        intent.putExtra(Intent.EXTRA_TITLE, entry.displayName);
        try {
            startActivityForResult(intent, EXPORT_DOCUMENT_CODE);
        } catch (Exception problem) {
            pendingExportFile = null;
            statusMessage("Системный выбор папки недоступен");
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != EXPORT_DOCUMENT_CODE) return;
        File source = pendingExportFile;
        pendingExportFile = null;
        if (resultCode != RESULT_OK || data == null || data.getData() == null ||
            source == null) return;
        Uri destination = data.getData();
        network.execute(() -> {
            try {
                if (!source.getCanonicalFile().getParentFile().equals(
                        BinaryInbox.directory(this).getCanonicalFile()) ||
                    !source.isFile() || source.getName().endsWith(".part") ||
                    source.getName().endsWith(".json") || source.getName().endsWith(".done")) {
                    throw new SecurityException("Invalid private inbox source");
                }
                try (InputStream input = new FileInputStream(source);
                     OutputStream out = getContentResolver().openOutputStream(destination, "w")) {
                    if (out == null) throw new java.io.IOException("No destination stream");
                    byte[] buffer = new byte[64 * 1024];
                    int count;
                    while ((count = input.read(buffer)) != -1) out.write(buffer, 0, count);
                    out.flush();
                }
                runOnUiThread(() -> statusMessage("Файл сохранён через Android"));
            } catch (Exception problem) {
                runOnUiThread(() -> statusMessage("Не удалось сохранить файл"));
            }
        });
    }

    private void browser() {
        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(OWNER_URL)));
    }

    private void copy(String label, String value) {
        ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (clipboard != null) clipboard.setPrimaryClip(ClipData.newPlainText(label, value));
        statusMessage("Скопировано");
    }

    private void statusMessage(String msg) {
        android.widget.Toast.makeText(this, msg, android.widget.Toast.LENGTH_LONG).show();
    }

    private void beginPairing(String name) {
        if (busy) return;
        busy = true;
        network.execute(() -> {
            try {
                String nonce = Gateway.nonce();
                JSONObject payload = new JSONObject().put("label", name)
                        .put("device_type", "android").put("client_nonce", nonce);
                Gateway.Reply response = Gateway.post("/agent/pair/start", payload, null);
                if (response.status != 201) {
                    final int code = response.status;
                    runOnUiThread(() -> statusMessage("VPS отклонил заявку: HTTP " + code));
                    return;
                }
                JSONObject state = new JSONObject().put("state", "pending")
                        .put("request_id", response.body.getString("request_id"))
                        .put("pairing_code", response.body.getString("pairing_code"))
                        .put("client_nonce", nonce)
                        .put("expires_at", System.currentTimeMillis() + 600000);
                try {
                    store.write(state);
                } catch (Exception storageFailure) {
                    // No exception details, request IDs, nonces or credentials in logs/UI.
                    runOnUiThread(() -> statusMessage("Android Keystore: не удалось сохранить заявку"));
                    return;
                }
                runOnUiThread(this::draw);
            } catch (Exception e) {
                // A network failure is different from local Keystore storage failure.
                runOnUiThread(() -> statusMessage("HTTPS: не удалось связаться с VPS"));
            } finally {
                busy = false;
            }
        });
    }

    private void pollExchange() {
        if (busy) return;
        busy = true;
        network.execute(() -> {
            try {
                JSONObject state = store.read();
                if (!"pending".equals(state.optString("state"))) return;
                if (System.currentTimeMillis() > state.optLong("expires_at")) {
                    store.clear();
                    runOnUiThread(() -> { statusMessage("Заявка истекла, создай новую"); draw(); });
                    return;
                }
                Gateway.Reply result = Gateway.post("/agent/pair/exchange",
                        new JSONObject().put("request_id", state.getString("request_id"))
                                .put("client_nonce", state.getString("client_nonce")), null);
                if (result.status == 200) {
                    JSONObject identity = new JSONObject().put("state", "paired")
                            .put("device_id", result.body.getString("device_id"))
                            .put("credential", result.body.getString("credential"));
                    try {
                        store.write(identity);
                    } catch (Exception storageFailure) {
                        runOnUiThread(() -> statusMessage("Android Keystore: не удалось сохранить ключ"));
                        return;
                    }
                    runOnUiThread(() -> { statusMessage("iQOO 15R подключён!"); draw(); });
                } else if (result.status != 202) {
                    final int code = result.status;
                    runOnUiThread(() -> statusMessage("Сопряжение: HTTP " + code));
                }
            } catch (Exception e) {
                // Retry while the pairing screen remains visible. Do not log secrets.
                runOnUiThread(() -> statusMessage("HTTPS: ошибка проверки сопряжения"));
            } finally { busy = false; }
        });
    }

    private void updateFromStorage() {
        if (content == null || busy) return;
        try {
            if (!"paired".equals(store.read().optString("state", ""))) return;
            long seen = getSharedPreferences("lunex_public_status", MODE_PRIVATE).getLong("last_check", 0);
            if (seen != lastRenderedCheck) {
                lastRenderedCheck = seen;
                draw();
            }
        } catch (Exception ignored) {
            // Credentials never printed or logged.
        }
    }

    private void beginService() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 100);
            return;
        }
        startConnection();
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code == 100) startConnection();
    }

    private void startConnection() {
        try {
            startForegroundService(new Intent(this, AgentService.class));
            statusMessage("Служба соединения запущена");
            ui.postDelayed(this::draw, 1800);
        } catch (Exception ex) { statusMessage("Android запретил запуск службы"); }
    }
}
