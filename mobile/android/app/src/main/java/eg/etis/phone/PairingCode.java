package eg.etis.phone;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The address and the 20-character code shown on the PC (docs/design/apps-v1.md section 2). */
final class PairingCode {
    private static final String ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final Pattern CODE = Pattern.compile("[2-9A-HJ-NP-Z]{20}");
    private static final Pattern ADDRESS = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?::(\\d{1,5}))?");

    private PairingCode() { }

    static boolean valid(String code) { return code != null && CODE.matcher(code).matches(); }

    /** "ip:port" for a private address, or null. The app never talks to a public address. */
    static String address(String typed) {
        Matcher m = ADDRESS.matcher(typed == null ? "" : typed.trim());
        if (!m.matches()) return null;
        int[] part = new int[4];
        for (int i = 0; i < 4; i++) { part[i] = Integer.parseInt(m.group(i + 1)); if (part[i] > 255) return null; }
        int port = m.group(5) == null ? 8443 : Integer.parseInt(m.group(5));
        boolean local = part[0] == 10 || part[0] == 192 && part[1] == 168 || part[0] == 172 && part[1] >= 16 && part[1] <= 31;
        return local && port > 0 && port < 65536 ? part[0] + "." + part[1] + "." + part[2] + "." + part[3] + ":" + port : null;
    }

    /** First 12 characters of a certificate fingerprint: 60 bits, most significant bit first. */
    static String prefix(byte[] fingerprint) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 12; i++) {
            int value = 0;
            for (int bit = i * 5; bit < i * 5 + 5; bit++) value = value << 1 | fingerprint[bit / 8] >> 7 - bit % 8 & 1;
            text.append(ALPHABET.charAt(value));
        }
        return text.toString();
    }
}
