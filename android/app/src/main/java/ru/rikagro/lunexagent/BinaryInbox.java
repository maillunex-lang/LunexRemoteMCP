package ru.rikagro.lunexagent;

import android.content.Context;
import org.json.JSONObject;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Pattern;

/** App-private, bounded binary chunk writer. No external storage, SAF or shell. */
public final class BinaryInbox {
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,120}");
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{20,100}");
    private static final Pattern SHA = Pattern.compile("[a-f0-9]{64}");
    private static final int CHUNK_BYTES = 64 * 1024;
    private static final long MAX_BYTES = 2L * 1024 * 1024 * 1024;
    private BinaryInbox() {}

    private static String hex(byte[] value) {
        StringBuilder builder=new StringBuilder(64);
        for (byte b : value) {
            builder.append(String.format(Locale.ROOT,"%02x",b & 0xff));
        }
        return builder.toString();
    }

    private static boolean sameDigest(String a,String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII),
                b.getBytes(StandardCharsets.US_ASCII));
    }

    private static void validateName(String id,String filename) {
        if (!ID.matcher(id).matches() || !NAME.matcher(filename).matches()
                || filename.startsWith(".") || filename.endsWith(".") || filename.contains("..")) {
            throw new SecurityException("Invalid binary transfer name");
        }
        String stem=filename.split("\\.")[0].toLowerCase(Locale.ROOT);
        if (stem.equals("con") || stem.equals("prn") || stem.equals("aux")
                || stem.equals("nul") || stem.matches("com[1-9]") || stem.matches("lpt[1-9]")) {
            throw new SecurityException("Reserved file name");
        }
    }

    /**
     * Receives one lease in the private storage directory.
     * Returns the complete file SHA-256 only on the last chunk.
     */
    public static String accept(Context context, JSONObject job) throws Exception {
        if (job == null || job.length() != 10
                || !job.has("id") || !job.has("lease") || !job.has("offset")
                || !job.has("data_base64") || !job.has("chunk_sha256")
                || !job.has("total_bytes") || !job.has("file_sha256")
                || !job.has("filename") || !job.has("destination_path")
                || !job.has("deadline_epoch")) {
            throw new SecurityException("Invalid binary transfer shape");
        }
        String id=job.getString("id");
        String filename=job.getString("filename");
        validateName(id,filename);
        if (!"app-private:relay-inbox".equals(job.getString("destination_path"))) {
            throw new SecurityException("Destination not approved");
        }
        long deadline=job.getLong("deadline_epoch");
        long now=System.currentTimeMillis()/1000;
        if (deadline<=now || deadline>now+61) throw new SecurityException("Expired file lease");
        long total=job.getLong("total_bytes");
        long offset=job.getLong("offset");
        String fileSha=job.getString("file_sha256");
        String chunkSha=job.getString("chunk_sha256");
        if (total<=0 || total>MAX_BYTES || offset<0 || offset>=total
                || !SHA.matcher(fileSha).matches() || !SHA.matcher(chunkSha).matches()) {
            throw new SecurityException("Invalid length or digest");
        }
        String encoded=job.getString("data_base64");
        if (encoded.length()>87384) throw new SecurityException("Oversized chunk");
        byte[] raw=Base64.getDecoder().decode(encoded);
        if (raw.length<1 || raw.length>CHUNK_BYTES || offset+raw.length>total) {
            throw new SecurityException("Invalid chunk length");
        }
        byte[] expectedChunk=MessageDigest.getInstance("SHA-256").digest(raw);
        if (!sameDigest(hex(expectedChunk),chunkSha)) {
            throw new SecurityException("Chunk checksum invalid");
        }

        File inbox=new File(context.getFilesDir(),"binary-inbox");
        if (!inbox.exists() && !inbox.mkdir()) throw new IOException("Private inbox unavailable");
        if (!inbox.isDirectory()) throw new IOException("Invalid private inbox");
        File temp=new File(inbox,id+"-"+filename+".part");
        File completed=new File(inbox,id+"-"+filename);
        if (completed.exists()) {
            // Previous acknowledgement may have been lost. Only acknowledge
            // when the already committed file exactly matches declared SHA.
            if (completed.length()!=total || offset+raw.length!=total) {
                throw new SecurityException("Already completed");
            }
            MessageDigest repeatDigest=MessageDigest.getInstance("SHA-256");
            try (FileInputStream in=new FileInputStream(completed)) {
                byte[] buffer=new byte[1024*1024];
                int n;
                while ((n=in.read(buffer))!=-1) repeatDigest.update(buffer,0,n);
            }
            String matched=hex(repeatDigest.digest());
            if (!sameDigest(matched,fileSha)) throw new SecurityException("Completed checksum mismatch");
            return matched;
        }
        String finalHash=null;
        try (RandomAccessFile output=new RandomAccessFile(temp,"rw")) {
            long length=output.length();
            if (length != offset) {
                // A server retry may resend the last persisted chunk. Verify it
                // without rewriting; the ACK is idempotent on this device.
                if (offset+raw.length != length) {
                    throw new SecurityException("Chunk sequence mismatch");
                }
                byte[] prior=new byte[raw.length];
                output.seek(offset);
                output.readFully(prior);
                if (!MessageDigest.isEqual(prior,raw)) {
                    throw new SecurityException("Repeated chunk mismatch");
                }
            } else {
                output.seek(offset);
                output.write(raw);
                output.getFD().sync();
            }
            if (offset+raw.length==total) {
                MessageDigest digest=MessageDigest.getInstance("SHA-256");
                output.seek(0);
                byte[] buf=new byte[1024*1024];
                int n;
                while ((n=output.read(buf))!=-1) digest.update(buf,0,n);
                finalHash=hex(digest.digest());
                if (!sameDigest(finalHash,fileSha)) {
                    throw new SecurityException("Full-file SHA-256 mismatch");
                }
            }
        }
        if (finalHash!=null) {
            if (!temp.renameTo(completed)) throw new IOException("Cannot publish verified private file");
        }
        return finalHash;
    }
}
