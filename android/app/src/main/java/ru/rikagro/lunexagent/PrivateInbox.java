package ru.rikagro.lunexagent;

import android.content.Context;
import org.json.JSONObject;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.regex.Pattern;

/** Receive only signed-session relay text into Android app-private inbox. */
public final class PrivateInbox {
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,63}\\.(txt|md|json)");
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{20,100}");
    private static final Pattern SHA = Pattern.compile("[a-f0-9]{64}");
    private static final int MAX_BYTES = 4096;
    private PrivateInbox() {}

    public static String receive(Context context, JSONObject job) throws Exception {
        if (job == null || job.length() != 7 ||
                !job.has("id") || !job.has("filename") || !job.has("text") ||
                !job.has("sha256") || !job.has("lease") ||
                !job.has("deadline_epoch") || !job.has("source")) {
            throw new SecurityException("Invalid relay job");
        }
        String id = job.getString("id");
        String name = job.getString("filename");
        String text = job.getString("text");
        String expected = job.getString("sha256");
        String source = job.getString("source");
        if (!ID.matcher(id).matches() || !NAME.matcher(name).matches() ||
            !SHA.matcher(expected).matches() || !source.matches("[0-9a-f]{32}")) {
            throw new SecurityException("Invalid transfer identity");
        }
        String stem = name.split("\\.")[0].toLowerCase(java.util.Locale.ROOT);
        if (stem.equals("con") || stem.equals("prn") || stem.equals("aux") || stem.equals("nul") ||
                stem.matches("com[1-9]") || stem.matches("lpt[1-9]")) {
            throw new SecurityException("Reserved file name");
        }
        long deadline = job.getLong("deadline_epoch");
        if (System.currentTimeMillis() / 1000 >= deadline || deadline > System.currentTimeMillis()/1000 + 46) {
            throw new SecurityException("Expired relay job");
        }
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        if (data.length > MAX_BYTES || text.indexOf('\0') >= 0) throw new SecurityException("Relay too large");
        if (!new String(data, StandardCharsets.UTF_8).equals(text)) {
            throw new SecurityException("Invalid Unicode content");
        }
        for (char c : text.toCharArray()) if (c < 32 && c != 9 && c != 10 && c != 13) {
            throw new SecurityException("Binary data rejected");
        }
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        StringBuilder hex = new StringBuilder(64);
        for (byte b : sha.digest(data)) hex.append(String.format(java.util.Locale.ROOT,"%02x",b&0xff));
        if (!MessageDigest.isEqual(hex.toString().getBytes(StandardCharsets.US_ASCII),
                expected.getBytes(StandardCharsets.US_ASCII))) {
            throw new SecurityException("SHA-256 mismatch");
        }
        File directory = new File(context.getFilesDir(), "relay-inbox");
        if (!directory.exists() && !directory.mkdir()) throw new IOException("Private inbox unavailable");
        if (!directory.isDirectory()) throw new IOException("Private inbox invalid");
        File target = new File(directory, id + "-" + name);
        if (!target.createNewFile()) throw new SecurityException("Duplicate transfer ID");
        try (FileOutputStream stream = new FileOutputStream(target, false)) {
            stream.write(data);
            stream.getFD().sync();
        } catch (Exception problem) {
            // Best effort cleanup of a newly created incomplete app-private file.
            target.delete();
            throw problem;
        }
        return hex.toString();
    }
}
