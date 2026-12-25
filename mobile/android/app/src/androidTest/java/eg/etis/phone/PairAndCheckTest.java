package eg.etis.phone;

import static org.junit.Assert.*;

import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.os.Bundle;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.File;
import java.io.FileOutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import org.junit.runner.RunWith;

/** The whole app against the real phone gateway (mobile/e2e/server.mjs), with an invented message. */
@RunWith(AndroidJUnit4.class)
public class PairAndCheckTest {
    private final Bundle given = InstrumentationRegistry.getArguments();
    private final Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();

    private static String js(ActivityScenario<MainActivity> app, String script) throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        String[] value = new String[1];
        app.onActivity(a -> a.view.evaluateJavascript(script, v -> { value[0] = v; done.countDown(); }));
        assertTrue(done.await(20, TimeUnit.SECONDS));
        return value[0];
    }
    private static void until(ActivityScenario<MainActivity> app, String condition) throws Exception {
        for (int i = 0; i < 120; i++) { if ("true".equals(js(app, condition))) return; Thread.sleep(500); }
        fail(condition + " | page: " + js(app, "document.body.innerText"));
    }
    private void picture(String name) throws Exception {
        Thread.sleep(800);
        Bitmap image = InstrumentationRegistry.getInstrumentation().getUiAutomation().takeScreenshot();
        try (FileOutputStream out = new FileOutputStream(new File(context.getExternalFilesDir(null), name + ".png"))) { image.compress(Bitmap.CompressFormat.PNG, 100, out); }
    }

    @Test public void pairShareCheckAndRefuseAnotherPc() throws Exception {
        String address = given.getString("address"), code = given.getString("code");
        SecureStore store = new SecureStore(context);
        Intent share = new Intent(context, MainActivity.class).setAction(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "Invented <b>test</b> message https://parcel-fees.test/pay");
        try (ActivityScenario<MainActivity> app = ActivityScenario.launch(share)) {
            until(app, "document.body.dataset.ready === 'true'");
            picture("1-pair");
            // A code for another PC: its certificate part does not match, so the secret part is never sent.
            String other = (code.charAt(0) == '2' ? "3" : "2") + code.substring(1);
            try { PcClient.pair(address, other); fail("another PC's certificate was accepted"); }
            catch (PcClient.Failure expected) { assertEquals("Failure " + android.util.Log.getStackTraceString(expected), "wrong_certificate", expected.code); }
            js(app, "document.getElementById('address').value='" + address + "';document.getElementById('code').value='" + other + "';document.getElementById('pair-button').click()");
            until(app, "!document.getElementById('problem').hidden");
            assertEquals(js(app, "ETIS_STRINGS[document.documentElement.lang].app.errors.wrong_certificate"), js(app, "document.getElementById('problem').textContent"));
            assertFalse(store.paired());
            js(app, "document.getElementById('code').value='" + code + "';document.getElementById('pair-button').click()");
            until(app, "!document.getElementById('checking').hidden");
            until(app, "document.getElementById('text').value.startsWith('Invented <b>test</b>')");
            js(app, "document.getElementById('check-button').click()");
            until(app, "document.getElementById('result').dataset.verdict === 'HIGH'");
            picture("2-result");
        }
        assertTrue(store.paired());
        String raw = context.getSharedPreferences("etis", Context.MODE_PRIVATE).getAll().toString();
        assertFalse("the token must be stored encrypted", raw.contains(store.token()));
        assertFalse("messages must not be stored", raw.contains("Invented"));
        try { PcClient.request(address, "00".repeat(32), store.token(), "GET", "/phone/v1/status", null); fail("a different certificate was accepted"); }
        catch (PcClient.Failure expected) { assertEquals("wrong_certificate", expected.code); }
        assertEquals("ready", PcClient.request(address, store.get("pin"), store.token(), "GET", "/phone/v1/status", null).getString("status"));
        store.forget();
        assertFalse(store.paired());
    }
}
