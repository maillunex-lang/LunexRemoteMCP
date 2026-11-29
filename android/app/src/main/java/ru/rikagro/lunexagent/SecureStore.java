package ru.rikagro.lunexagent;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** All device credentials and pending pairing nonces encrypted via Android Keystore AES-GCM. */
public final class SecureStore {
    private static final String ALIAS = "LunexAgentPrivateKeyV1";
    private static final String FIELD = "secret_blob";
    private final SharedPreferences preferences;

    public SecureStore(Context context) {
        preferences = context.getApplicationContext().getSharedPreferences("lunex_state", Context.MODE_PRIVATE);
    }

    private SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey) store.getKey(ALIAS, null);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build());
        return generator.generateKey();
    }

    public synchronized JSONObject read() throws Exception {
        String encoded = preferences.getString(FIELD, "");
        if (encoded.isEmpty()) return new JSONObject();
        byte[] all = Base64.decode(encoded, Base64.NO_WRAP);
        if (all.length < 14 || all.length > 4096) throw new SecurityException("Invalid encrypted identity");
        byte[] iv = new byte[12], encrypted = new byte[all.length - 12];
        System.arraycopy(all, 0, iv, 0, iv.length);
        System.arraycopy(all, iv.length, encrypted, 0, encrypted.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, iv));
        return new JSONObject(new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8));
    }

    public synchronized void write(JSONObject state) throws Exception {
        byte[] plain = state.toString().getBytes(StandardCharsets.UTF_8);
        if (plain.length > 2048) throw new SecurityException("Identity too large");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // Android Keystore requires the cipher to generate a fresh random IV.
        // Caller-supplied IVs on ENCRYPT_MODE are rejected by default.
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] encrypted = cipher.doFinal(plain);
        byte[] iv = cipher.getIV();
        if (iv == null || iv.length != 12) {
            throw new SecurityException("Unexpected AES-GCM IV length");
        }
        byte[] all = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, all, 0, iv.length);
        System.arraycopy(encrypted, 0, all, iv.length, encrypted.length);
        if (!preferences.edit().putString(FIELD, Base64.encodeToString(all, Base64.NO_WRAP)).commit()) {
            throw new IllegalStateException("Could not save encrypted state");
        }
    }

    public synchronized void clear() {
        preferences.edit().remove(FIELD).commit();
    }
}
