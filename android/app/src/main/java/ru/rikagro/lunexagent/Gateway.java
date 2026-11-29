package ru.rikagro.lunexagent;

import android.os.Build;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.security.SecureRandom;
import java.util.Base64;
import javax.net.ssl.HttpsURLConnection;

/**
 * Minimal outbound HTTPS client. Fixed trusted origin; no arbitrary URLs,
 * certificate bypass, redirects, file access or command execution.
 */
public final class Gateway {
    public static final String ORIGIN = "https://rikagro.ru";
    private static final String PREFIX = "/mcplunex";
    private Gateway() {}

    public static final class Reply {
        public final int status;
        public final JSONObject body;
        Reply(int status, JSONObject body) { this.status = status; this.body = body; }
    }

    public static String nonce() {
        byte[] bytes = new byte[36];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static Reply post(String route, JSONObject payload, String credential) throws Exception {
        if (!route.matches("/agent/(pair/start|pair/exchange|heartbeat|work/lease|work/result|relay/destination|relay/ack)")) {
            throw new SecurityException("Route not allowed");
        }
        return postLimited(route, payload, credential, 16384);
    }

    /** Larger receive buffer ONLY for a single owner-authorized 64 KiB binary chunk. */
    public static Reply postBinary(String route, JSONObject payload, String credential) throws Exception {
        if (!route.matches("/agent/binary/(destination|ack)")) {
            throw new SecurityException("Binary route not allowed");
        }
        return postLimited(route, payload, credential, 120000);
    }

    private static Reply postLimited(String route, JSONObject payload, String credential,
                                    int responseLimit) throws Exception {
        byte[] data = payload.toString().getBytes("UTF-8");
        if (data.length > 2048) throw new SecurityException("Payload too large");
        URL url = new URL(ORIGIN + PREFIX + route);
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setConnectTimeout(12000);
        conn.setReadTimeout(12000);
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Accept", "application/json");
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        if (credential != null) {
            if (!credential.matches("[A-Za-z0-9_-]{20,160}")) {
                throw new SecurityException("Invalid device credential");
            }
            conn.setRequestProperty("Authorization", "Bearer " + credential);
        }
        conn.setDoOutput(true);
        try {
            try (OutputStream out = conn.getOutputStream()) { out.write(data); }
            int status = conn.getResponseCode();
            if (status >= 300 && status < 400) throw new SecurityException("Unexpected redirect");
            InputStream raw = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
            if (raw == null) return new Reply(status, new JSONObject());
            try (InputStream in = raw; ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
                byte[] chunk = new byte[2048];
                int n;
                while ((n = in.read(chunk)) != -1) {
                    if (bytes.size() + n > responseLimit) throw new SecurityException("Response too large");
                    bytes.write(chunk, 0, n);
                }
                return new Reply(status, new JSONObject(bytes.toString("UTF-8")));
            }
        } finally { conn.disconnect(); }
    }

    public static JSONObject hostInfo() throws Exception {
        String release = Build.VERSION.RELEASE.replaceAll("[^A-Za-z0-9 _.-]", "_");
        if (release.length() > 64) release = release.substring(0, 64);
        return new JSONObject().put("platform", "android").put("system", "Android")
                .put("release", release.isEmpty() ? "Unknown" : release)
                .put("cpu_count", Math.min(512, Math.max(1, Runtime.getRuntime().availableProcessors())));
    }
}
