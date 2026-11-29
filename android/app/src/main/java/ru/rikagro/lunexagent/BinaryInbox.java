package ru.rikagro.lunexagent;

import android.content.Context;
import android.os.StatFs;
import org.json.JSONObject;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * M6 streaming Android file receiver: no broad storage permissions or arbitrary paths.
 *
 * The authenticated VPS supplies one base64-encoded binary chunk at a time.
 * An owner grant still has to be checked by the gateway on EVERY chunk. This class
 * is only the recipient's last line of defense and never reads external storage.
 *
 * Partial bytes are kept under app-private files/binary-inbox/{transfer-id}.part.
 * Completed files become {transfer-id}-{safe-original-name}. Incoming metadata
 * is bound to the transfer-id and is checked again after app/service restart.
 */
public final class BinaryInbox {
    private static final Pattern TRANSFER_ID =
            Pattern.compile("[A-Za-z0-9_-]{20,100}");
    private static final Pattern FILENAME =
            Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,120}");
    private static final Pattern SHA256 =
            Pattern.compile("[a-f0-9]{64}");
    private static final int CHUNK_LIMIT = 64 * 1024;
    private static final long FILE_LIMIT = 2L * 1024L * 1024L * 1024L;
    private static final long MIN_FREE_HEADROOM = 4L * 1024L * 1024L;
    private static final String PRIVATE_DESTINATION = "app-private:relay-inbox";

    private BinaryInbox() {}

    public static final class Result {
        public final String id;
        public final long offset;
        public final String chunkSha256;
        public final String finalSha256; // non-null only after full verification

        Result(String id, long offset, String chunkSha256, String finalSha256) {
            this.id = id;
            this.offset = offset;
            this.chunkSha256 = chunkSha256;
            this.finalSha256 = finalSha256;
        }
    }

    private static String hex(byte[] digest) {
        char[] chars = "0123456789abcdef".toCharArray();
        char[] out = new char[digest.length * 2];
        for (int i = 0; i < digest.length; i++) {
            out[2*i] = chars[(digest[i] >> 4) & 15];
            out[2*i+1] = chars[digest[i] & 15];
        }
        return new String(out);
    }

    private static String sha256(byte[] input) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(input));
    }

    private static String sha256(File file) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[64 * 1024];
        try (FileInputStream in = new FileInputStream(file)) {
            int read;
            while ((read = in.read(buffer)) != -1) md.update(buffer, 0, read);
        }
        return hex(md.digest());
    }

    private static void validateName(String filename) {
        if (filename == null || !FILENAME.matcher(filename).matches() ||
            filename.endsWith(".") || filename.startsWith(".")) {
            throw new SecurityException("Invalid transfer filename");
        }
        String stem = filename.split("\\.")[0].toLowerCase(Locale.ROOT);
        if (stem.equals("con") || stem.equals("prn") || stem.equals("aux") ||
            stem.equals("nul") || stem.matches("com[1-9]") ||
            stem.matches("lpt[1-9]")) {
            throw new SecurityException("Reserved transfer filename");
        }
    }

    public static File directory(Context context) throws IOException {
        File root = context.getFilesDir();
        File folder = new File(root, "binary-inbox");
        if (!folder.exists() && !folder.mkdir()) {
            throw new IOException("Unable to create private inbox");
        }
        if (!folder.isDirectory() || Files.isSymbolicLink(folder.toPath()) ||
            !folder.getCanonicalFile().getParentFile().equals(root.getCanonicalFile())) {
            throw new IOException("Unsafe private inbox");
        }
        return folder;
    }

    /**
     * Accept exactly one chunk. Always verify bounds and SHA256 BEFORE touching
     * the private file. A retry of an identical already-written chunk is safe.
     *
     * Server payload fields: id, lease, offset, data_base64, chunk_sha256,
     * total_bytes, file_sha256, filename, destination_path, deadline_epoch.
     */
    public static synchronized Result acceptChunk(Context context, JSONObject job) throws Exception {
        if (job == null || job.length() != 10 ||
            !job.has("id") || !job.has("lease") || !job.has("offset") ||
            !job.has("data_base64") || !job.has("chunk_sha256") ||
            !job.has("total_bytes") || !job.has("file_sha256") ||
            !job.has("filename") || !job.has("destination_path") ||
            !job.has("deadline_epoch")) {
            throw new SecurityException("Unexpected chunk envelope");
        }

        String id = job.getString("id");
        String lease = job.getString("lease");
        String filename = job.getString("filename");
        String chunkSha = job.getString("chunk_sha256");
        String fileSha = job.getString("file_sha256");
        String destination = job.getString("destination_path");
        if (!TRANSFER_ID.matcher(id).matches() || !TRANSFER_ID.matcher(lease).matches() ||
            !SHA256.matcher(chunkSha).matches() || !SHA256.matcher(fileSha).matches() ||
            !PRIVATE_DESTINATION.equals(destination)) {
            throw new SecurityException("Invalid chunk identity or destination");
        }
        validateName(filename);

        long offset = job.getLong("offset");
        long total = job.getLong("total_bytes");
        long expiry = job.getLong("deadline_epoch");
        long now = System.currentTimeMillis() / 1000L;
        if (total <= 0 || total > FILE_LIMIT || offset < 0 ||
            offset >= total || now >= expiry || expiry > now + 65) {
            throw new SecurityException("Invalid chunk bounds or deadline");
        }
        String encoded = job.getString("data_base64");
        if (encoded.length() > 90000) throw new SecurityException("Chunk envelope too large");
        byte[] chunk;
        try {
            chunk = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException ex) {
            throw new SecurityException("Invalid chunk encoding");
        }
        if (chunk.length == 0 || chunk.length > CHUNK_LIMIT ||
            chunk.length > total - offset) {
            throw new SecurityException("Invalid binary chunk length");
        }
        if (!MessageDigest.isEqual(sha256(chunk).getBytes(StandardCharsets.US_ASCII),
                                  chunkSha.getBytes(StandardCharsets.US_ASCII))) {
            throw new SecurityException("Binary chunk SHA-256 mismatch");
        }

        File folder = directory(context);
        File part = new File(folder, id + ".part");
        File manifest = new File(folder, id + ".json");
        File completed = new File(folder, id + "-" + filename);
        String identity = filename + "\n" + total + "\n" + fileSha + "\n";

        if (completed.isFile()) {
            // Lost final ACK after a successful, previously verified rename.
            if (completed.length() == total && sha256(completed).equals(fileSha)) {
                File marker = new File(folder, id + ".done");
                if (!marker.exists() && manifest.isFile() &&
                    !manifest.renameTo(marker)) {
                    throw new IOException("Unable to recover completion marker");
                }
                return new Result(id, offset, chunkSha, fileSha);
            }
            throw new SecurityException("Transfer ID already completed");
        }

        if (!manifest.exists()) {
            if (offset != 0 || part.exists()) {
                throw new SecurityException("Partial transfer metadata missing");
            }
            if (!manifest.createNewFile()) throw new IOException("Manifest already exists");
            try (FileOutputStream stream = new FileOutputStream(manifest)) {
                stream.write(identity.getBytes(StandardCharsets.UTF_8));
                stream.getFD().sync();
            } catch (Exception problem) {
                manifest.delete();
                throw problem;
            }
        } else {
            if (Files.isSymbolicLink(manifest.toPath()) ||
                manifest.length() != identity.getBytes(StandardCharsets.UTF_8).length) {
                throw new SecurityException("Transfer metadata tampered");
            }
            byte[] metadata = new byte[(int) manifest.length()];
            try (FileInputStream in = new FileInputStream(manifest)) {
                java.io.DataInputStream data = new java.io.DataInputStream(in);
                data.readFully(metadata);
                if (in.read() != -1 ||
                    !MessageDigest.isEqual(metadata, identity.getBytes(StandardCharsets.UTF_8))) {
                    throw new SecurityException("Transfer metadata mismatch");
                }
            }
        }

        StatFs storage = new StatFs(folder.getAbsolutePath());
        if (storage.getAvailableBytes() < chunk.length + MIN_FREE_HEADROOM) {
            throw new IOException("Insufficient app-private storage");
        }
        if (part.exists() && Files.isSymbolicLink(part.toPath())) {
            throw new SecurityException("Redirected partial file");
        }
        if (!part.exists() && !part.createNewFile()) {
            throw new IOException("Unable to create partial file");
        }

        try (RandomAccessFile output = new RandomAccessFile(part, "rw")) {
            long length = output.length();
            if (length == offset) {
                output.seek(offset);
                output.write(chunk);
                output.getFD().sync();
            } else if (length >= offset + chunk.length) {
                // Source or gateway retried after our write but before receiving ACK.
                byte[] previous = new byte[chunk.length];
                output.seek(offset);
                output.readFully(previous);
                if (!MessageDigest.isEqual(previous, chunk)) {
                    throw new SecurityException("Chunk replay differs");
                }
            } else {
                throw new SecurityException("Unexpected chunk offset");
            }
        }

        if (offset + chunk.length == total) {
            if (part.length() != total || !sha256(part).equals(fileSha)) {
                throw new SecurityException("Full-file SHA-256 mismatch");
            }
            if (!part.renameTo(completed)) {
                throw new IOException("Unable to commit completed transfer");
            }
            File marker = new File(folder, id + ".done");
            if (!manifest.renameTo(marker)) {
                // Completed verified content stays private, but do not claim export ready.
                throw new IOException("Unable to persist completion marker");
            }
            return new Result(id, offset, chunkSha, fileSha);
        }
        return new Result(id, offset, chunkSha, null);
    }

    public static final class Entry {
        public final File file;
        public final String displayName;
        Entry(File file, String displayName) {
            this.file = file;
            this.displayName = displayName;
        }
    }

    /** Only files bearing our locally committed completion markers are exportable. */
    public static Entry[] completedFiles(Context context) throws IOException {
        File folder = directory(context);
        File[] markers = folder.listFiles(f -> f.isFile() &&
                !Files.isSymbolicLink(f.toPath()) &&
                f.getName().endsWith(".done") && f.length() <= 300);
        if (markers == null) return new Entry[0];
        java.util.ArrayList<Entry> result = new java.util.ArrayList<>();
        for (File marker : markers) {
            String id = marker.getName().substring(0, marker.getName().length() - 5);
            if (!TRANSFER_ID.matcher(id).matches()) continue;
            try {
                byte[] raw = new byte[(int) marker.length()];
                try (FileInputStream in = new FileInputStream(marker)) {
                    java.io.DataInputStream data = new java.io.DataInputStream(in);
                    data.readFully(raw);
                    if (in.read() != -1) continue;
                }
                String[] fields = new String(raw, StandardCharsets.UTF_8).split("\\n");
                if (fields.length != 3) continue;
                validateName(fields[0]);
                long expected = Long.parseLong(fields[1]);
                if (!SHA256.matcher(fields[2]).matches()) continue;
                File finalFile = new File(folder, id + "-" + fields[0]);
                if (finalFile.isFile() && !Files.isSymbolicLink(finalFile.toPath()) &&
                    finalFile.length() == expected) {
                    result.add(new Entry(finalFile, fields[0]));
                    if (result.size() >= 20) break;
                }
            } catch (Exception ignored) {
                // Malformed private metadata is not exposed as downloadable content.
            }
        }
        return result.toArray(new Entry[0]);
    }
}
