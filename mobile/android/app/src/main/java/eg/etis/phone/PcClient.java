package eg.etis.phone;

import android.annotation.SuppressLint;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.json.JSONException;
import org.json.JSONObject;

/** HTTPS to the paired PC. The certificate is checked against the pairing code or the saved pin, before anything is sent. */
final class PcClient {
    static final class Failure extends Exception {
        final String code;
        Failure(String code) { this(code, null); }
        Failure(String code, Throwable cause) { super(code, cause); this.code = code; }
    }

    interface Check { boolean accepts(byte[] fingerprint); }

    /** The certificate is self-signed on the PC, so no public authority can vouch for it. The pin replaces that check and is stricter. */
    @SuppressLint("CustomX509TrustManager")
    private static final class Pinned implements X509TrustManager {
        final Check check;
        volatile byte[] seen;
        volatile boolean refused; // Android may replace the exception on its way out, so the refusal is recorded here
        Pinned(Check check) { this.check = check; }
        @Override public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException { throw new CertificateException(); }
        @Override public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
            refused = true;
            if (chain == null || chain.length == 0) throw new CertificateException("no certificate");
            byte[] fingerprint = sha256(chain[0].getEncoded());
            if (!check.accepts(fingerprint)) throw new CertificateException("not the paired PC");
            refused = false;
            seen = fingerprint;
        }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }

    static byte[] sha256(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); } catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
    }
    static String hex(byte[] data) {
        StringBuilder text = new StringBuilder();
        for (byte b : data) text.append(Character.forDigit(b >> 4 & 15, 16)).append(Character.forDigit(b & 15, 16));
        return text.toString();
    }

    /** Returns {token, pin}. */
    static String[] pair(String address, String code) throws Failure {
        Pinned pinned = new Pinned(f -> PairingCode.prefix(f).equals(code.substring(0, 12)));
        try {
            JSONObject answer = send(address, pinned, "POST", "/phone/v1/pair", null, new JSONObject().put("secret", code.substring(12)));
            String token = answer.getString("token");
            if (!token.matches("[0-9a-f]{64}")) throw new Failure("service_unavailable");
            return new String[] {token, hex(pinned.seen)};
        } catch (JSONException e) { throw new Failure("service_unavailable"); }
    }

    static JSONObject request(String address, String pin, String token, String method, String path, JSONObject body) throws Failure {
        return send(address, new Pinned(f -> hex(f).equals(pin)), method, path, token, body);
    }

    @SuppressLint("BadHostnameVerifier") // the pinned certificate, not a name, identifies the PC
    private static JSONObject send(String address, Pinned pinned, String method, String path, String token, JSONObject body) throws Failure {
        HttpsURLConnection connection = null;
        try {
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(null, new TrustManager[] {pinned}, null);
            connection = (HttpsURLConnection) new URL("https://" + address + path).openConnection(Proxy.NO_PROXY);
            connection.setSSLSocketFactory(tls.getSocketFactory());
            connection.setHostnameVerifier((host, session) -> true);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(40000);
            connection.setRequestMethod(method);
            if (token != null) connection.setRequestProperty("Authorization", "Bearer " + token);
            if (body != null) {
                byte[] data = body.toString().getBytes(StandardCharsets.UTF_8);
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                connection.setFixedLengthStreamingMode(data.length);
                connection.getOutputStream().write(data);
            }
            int status = connection.getResponseCode();
            JSONObject answer = new JSONObject(read(status < 400 ? connection.getInputStream() : connection.getErrorStream()));
            if (status == 200) return answer;
            throw new Failure(answer.optString("error", "service_unavailable"));
        } catch (JSONException | GeneralSecurityException e) {
            throw new Failure("service_unavailable", e);
        } catch (IOException e) {
            throw new Failure(pinned.refused ? "wrong_certificate" : "offline", e);
        } finally { if (connection != null) connection.disconnect(); }
    }

    private static String read(InputStream stream) throws IOException {
        if (stream == null) return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] part = new byte[8192];
        try (InputStream in = stream) {
            for (int n; (n = in.read(part)) > 0; ) { out.write(part, 0, n); if (out.size() > 1_000_000) throw new IOException("too_large"); }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
