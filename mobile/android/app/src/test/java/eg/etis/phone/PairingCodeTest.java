package eg.etis.phone;

import static org.junit.Assert.*;
import org.junit.Test;

public class PairingCodeTest {
    @Test public void onlyPrivateAddressesAreAccepted() {
        assertEquals("192.168.1.20:8443", PairingCode.address(" 192.168.1.20 "));
        assertEquals("10.0.2.2:9000", PairingCode.address("10.0.2.2:9000"));
        for (String bad : new String[] {"8.8.8.8", "192.168.1.300", "172.32.0.1", "example.com", "192.168.1.2/x", "192.168.1.2:99999", "", null}) assertNull(bad, PairingCode.address(bad));
    }
    @Test public void codeAlphabetHasNoLookalikes() {
        assertTrue(PairingCode.valid("23456789ABCDEFGHJKLM"));
        for (String bad : new String[] {"0OI1ABCDEFGHJKLMNPQR", "ABC", null}) assertFalse(PairingCode.valid(bad));
    }
    @Test public void prefixMatchesThePcEncoding() {
        // Same vector as etis-frontend/tests/phone-gateway.test.mjs and the iPhone tests.
        assertEquals("47ZNMFMUZAUT", PairingCode.prefix(PcClient.sha256("etis".getBytes())));
    }
}
