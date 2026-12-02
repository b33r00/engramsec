package engramsec.burp;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Masks credentials in a raw HTTP message BEFORE it is written to the drop directory.
 * Mirrors the EngramSec Python rules (tools/webcore.py sanitize_headers / redact_text,
 * burp_bridge.sanitize_raw_http). EngramSec re-applies its own sanitizer on import, so
 * this is defence in depth: secrets never reach disk unredacted.
 *
 * Pure Java (no Burp types) so it is unit-tested without Burp.
 */
public final class Redactor {
    static final String MASK = "<redacted>";
    private static final String WORDS =
            "pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|session|"
                    + "sessid|jwt|bearer|credential|private[_-]?key|signature|sig|otp|code_verifier|"
                    + "client_secret|cookie|csrf|xsrf";
    private static final Pattern SENSITIVE_HEADER =
            Pattern.compile("(?i)(authorization|cookie|token|secret|api[-_]?key|session|auth|csrf|xsrf)");
    /** key=value / key: value / "key": "value" pairs whose key looks sensitive. */
    private static final Pattern KV = Pattern.compile(
            "(?i)(\\b[\\w.-]*(?:" + WORDS + ")[\\w.-]*)(\"?\\s*[=:]\\s*\"?)(?!" + Pattern.quote(MASK) + ")([^&\\s\"';,}]+)");
    private static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic)\\s+[A-Za-z0-9._~+/=-]{6,}");
    private static final Pattern JWT = Pattern.compile("\\beyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]*");

    private Redactor() {
    }

    /** Redact free text (header values that are not wholly sensitive, bodies, request lines). */
    public static String text(String s) {
        if (s == null || s.isEmpty()) {
            return s;
        }
        String out = BEARER.matcher(s).replaceAll("$1 " + MASK);
        out = JWT.matcher(out).replaceAll(MASK);
        Matcher m = KV.matcher(out);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(m.group(1) + m.group(2) + MASK));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Redact a raw HTTP/1.x message given as ISO-8859-1 text (1 byte = 1 char, so binary
     * bodies survive unchanged apart from matched secrets).
     */
    public static String http(String raw) {
        if (raw == null || raw.isEmpty()) {
            return raw;
        }
        String norm = raw.replace("\r\n", "\n");
        int split = norm.indexOf("\n\n");
        String head = split >= 0 ? norm.substring(0, split) : norm;
        String body = split >= 0 ? norm.substring(split + 2) : null;
        String[] lines = head.split("\n", -1);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            String ln = lines[i];
            if (i > 0) {
                out.append("\r\n");
            }
            if (i == 0) {
                out.append(text(ln));
                continue;
            }
            int c = ln.indexOf(':');
            if (c <= 0) {
                out.append(text(ln));
                continue;
            }
            String name = ln.substring(0, c).trim();
            if (SENSITIVE_HEADER.matcher(name).find()) {
                out.append(name).append(": ").append(MASK);
            } else {
                out.append(name).append(": ").append(text(ln.substring(c + 1).trim()));
            }
        }
        if (body != null) {
            out.append("\r\n\r\n").append(text(body));
        }
        return out.toString();
    }
}
