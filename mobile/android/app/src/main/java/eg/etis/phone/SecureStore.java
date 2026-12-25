package eg.etis.phone;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Keeps the pairing token encrypted with a key that never leaves the Android Keystore. Messages are never saved. */
final class SecureStore {
    private static final String KEY = "etis-pairing";
    private final SharedPreferences preferences;

    SecureStore(Context context) { preferences = context.getSharedPreferences("etis", Context.MODE_PRIVATE); }

    String get(String name) { return preferences.getString(name, ""); }
    void put(String name, String value) { preferences.edit().putString(name, value).apply(); }

    boolean paired() { return !token().isEmpty(); }

    void pair(String address, String token, String pin) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] sealed = cipher.doFinal(token.getBytes(StandardCharsets.US_ASCII));
        preferences.edit().putString("address", address).putString("pin", pin)
            .putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
            .putString("token", Base64.encodeToString(sealed, Base64.NO_WRAP)).apply();
    }

    String token() {
        String sealed = get("token");
        if (sealed.isEmpty()) return "";
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, Base64.decode(get("iv"), Base64.NO_WRAP)));
            return new String(cipher.doFinal(Base64.decode(sealed, Base64.NO_WRAP)), StandardCharsets.US_ASCII);
        } catch (Exception e) { return ""; } // an unreadable token means pairing again
    }

    void forget() { preferences.edit().remove("token").remove("iv").remove("pin").apply(); }

    private static SecretKey key() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.getKey(KEY, null) instanceof SecretKey existing) return existing;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());
        return generator.generateKey();
    }
}
