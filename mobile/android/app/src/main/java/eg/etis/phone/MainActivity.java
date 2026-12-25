package eg.etis.phone;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsets;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONException;
import org.json.JSONObject;

/** Shows the bundled interface. The web view has no network access; PcClient talks to the paired PC. */
public class MainActivity extends Activity {
    private static final String ORIGIN = "https://app.etis.invalid/";
    private static String type(String file) {
        return switch (file) { case "index.html" -> "text/html"; case "app.css" -> "text/css"; case "app.js", "strings.js" -> "text/javascript"; default -> null; };
    }
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private SecureStore store;
    WebView view;
    private volatile String shared;

    @SuppressLint("SetJavaScriptEnabled") // bundled files only; every other address is refused below
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        store = new SecureStore(this);
        if (state == null) shared = sharedText(getIntent());
        view = new WebView(this);
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setBlockNetworkLoads(true);
        settings.setSafeBrowsingEnabled(false); // nothing is browsed, so nothing is reported to a server either
        view.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        view.addJavascriptInterface(new Bridge(), "EtisAndroid");
        view.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) { return true; }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                String address = request.getUrl().toString();
                String name = address.startsWith(ORIGIN) ? address.substring(ORIGIN.length()) : "";
                String type = type(name);
                try { if (type != null) return new WebResourceResponse(type, "utf-8", getAssets().open(name)); } catch (IOException ignored) { }
                return new WebResourceResponse("text/plain", "utf-8", 404, "Not found", Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
        });
        // Android 15 draws apps under the system bars; keep the interface between them and above the keyboard.
        if (Build.VERSION.SDK_INT >= 30) view.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime() | WindowInsets.Type.displayCutout());
            ((android.view.ViewGroup.MarginLayoutParams) v.getLayoutParams()).setMargins(bars.left, bars.top, bars.right, bars.bottom);
            v.requestLayout();
            return WindowInsets.CONSUMED;
        });
        setContentView(view);
        view.loadUrl(ORIGIN + "index.html");
    }

    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        String text = sharedText(intent);
        if (text == null) return;
        shared = text;
        view.evaluateJavascript("window.etisShared && window.etisShared()", null);
    }

    @Override protected void onDestroy() { worker.shutdown(); view.destroy(); super.onDestroy(); }

    private static String sharedText(Intent intent) {
        if (intent == null || !Intent.ACTION_SEND.equals(intent.getAction())) return null;
        CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
        if (text == null || text.length() == 0) return null;
        return text.subSequence(0, Math.min(text.length(), 5000)).toString();
    }

    private final class Bridge {
        @JavascriptInterface public void call(String message) {
            try {
                JSONObject request = new JSONObject(message);
                worker.execute(() -> reply(request.optInt("id"), handle(request.optString("method"), request.optJSONObject("args"))));
            } catch (JSONException | java.util.concurrent.RejectedExecutionException ignored) { }
        }
    }

    private void reply(int id, JSONObject answer) {
        runOnUiThread(() -> { if (!isDestroyed()) view.evaluateJavascript("window.etisReply(" + id + "," + answer + ")", null); });
    }

    private JSONObject handle(String method, JSONObject args) {
        JSONObject answer = new JSONObject();
        try {
            Object value = JSONObject.NULL;
            try {
                switch (method) {
                    case "state" -> value = new JSONObject().put("paired", store.paired()).put("address", store.get("address"))
                        .put("language", store.get("language").isEmpty() ? Locale.getDefault().getLanguage().equals("ar") ? "ar" : "en" : store.get("language"));
                    case "language" -> store.put("language", "en".equals(args.optString("language")) ? "en" : "ar");
                    case "shared" -> { if (shared != null) value = shared; shared = null; }
                    case "pair" -> {
                        String address = PairingCode.address(args.optString("address")), code = args.optString("code");
                        if (address == null) throw new PcClient.Failure("bad_address");
                        if (!PairingCode.valid(code)) throw new PcClient.Failure("bad_code");
                        String[] result = PcClient.pair(address, code);
                        store.pair(address, result[0], result[1]);
                    }
                    case "address" -> {
                        String address = PairingCode.address(args.optString("address"));
                        if (address == null) throw new PcClient.Failure("bad_address");
                        PcClient.request(address, store.get("pin"), store.token(), "GET", "/phone/v1/status", null);
                        store.put("address", address);
                    }
                    case "check" -> value = PcClient.request(store.get("address"), store.get("pin"), store.token(), "POST", "/phone/v1/analyze", args);
                    case "forget" -> store.forget();
                    default -> throw new PcClient.Failure("service_unavailable");
                }
                answer.put("ok", true).put("value", value);
            } catch (PcClient.Failure failure) {
                if (failure.code.equals("not_paired")) store.forget();
                answer.put("ok", false).put("error", failure.code);
            } catch (JSONException e) { throw e;
            } catch (Exception e) { answer.put("ok", false).put("error", "service_unavailable"); }
        } catch (JSONException impossible) { return new JSONObject(); }
        return answer;
    }
}
