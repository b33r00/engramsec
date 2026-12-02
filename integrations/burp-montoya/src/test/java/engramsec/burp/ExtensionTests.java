package engramsec.burp;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;

/** Dependency-free tests (no JUnit download): run with `java -cp build engramsec.burp.ExtensionTests`. */
public final class ExtensionTests {
    private static int pass;
    private static int fail;

    private static void check(String name, boolean ok) {
        if (ok) {
            pass++;
        } else {
            fail++;
        }
        System.out.println("  [" + (ok ? "PASS" : "FAIL") + "] " + name);
    }

    public static void main(String[] a) throws Exception {
        String req = "POST /api/login?session=abc123&q=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer TOPSECRET123\r\n"
                + "Cookie: sid=s3cr3tcookie\r\nX-Api-Key: kkk999\r\nContent-Type: application/json\r\n\r\n"
                + "{\"user\":\"bob\",\"password\":\"hunter2\",\"api_key\":\"zzz777\"}";
        String r = Redactor.http(req);
        check("Authorization masked", !r.contains("TOPSECRET123") && r.contains("Authorization: <redacted>"));
        check("Cookie masked", !r.contains("s3cr3tcookie"));
        check("X-Api-Key masked", !r.contains("kkk999"));
        check("query secret masked", !r.contains("abc123") && r.contains("q=1"));
        check("JSON body secrets masked", !r.contains("hunter2") && !r.contains("zzz777") && r.contains("bob"));
        String resp = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=newsecret\r\n\r\n<html>token=abcdef123 ok</html>";
        String rr = Redactor.http(resp);
        check("Set-Cookie masked", !rr.contains("newsecret"));
        check("free-text token masked", !rr.contains("abcdef123") && rr.contains("<html>"));
        check("JWT masked", !Redactor.text("x eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123 y").contains("eyJhbGci"));

        Path dir = Files.createTempDirectory("esdrop");
        try {
            Path f = new DropWriter(dir).write(DropWriter.itemsOf("https://app.test/api/login?token=qqq111", "POST",
                    req.getBytes(StandardCharsets.ISO_8859_1), resp.getBytes(StandardCharsets.ISO_8859_1)));
            byte[] data = Files.readAllBytes(f);
            String manifest = Files.readString(dir.resolve(f.getFileName() + ".sha256")).trim();
            check("manifest = SHA-256 of the drop file", manifest.equals(DropWriter.sha256(data)));
            check("drop file is 0600", PosixFilePermissions.toString(Files.getPosixFilePermissions(f)).equals("rw-------"));
            String js = new String(data, StandardCharsets.UTF_8);
            check("format tag present", js.contains("\"format\":\"engramsec-burp-drop/1\""));
            check("URL query secret masked in item url", !js.contains("qqq111"));
            String decoded = new String(java.util.Base64.getDecoder().decode(
                    js.replaceAll("(?s).*\"request_b64\":\"([^\"]*)\".*", "$1")), StandardCharsets.ISO_8859_1);
            check("stored request is redacted", !decoded.contains("TOPSECRET123") && !decoded.contains("hunter2"));
            check("no temp files left", Files.list(dir).noneMatch(p -> p.getFileName().toString().startsWith(".")));
            List<DropWriter.Item> many = new ArrayList<>();
            for (int i = 0; i < DropWriter.MAX_ITEMS + 5; i++) {
                many.add(new DropWriter.Item("https://app.test/" + i, "GET", "GET / HTTP/1.1\r\n\r\n".getBytes(), null,
                        "t"));
            }
            String js2 = Files.readString(new DropWriter(dir).write(many));
            check("item cap enforced and reported", js2.contains("\"truncated_items\":5"));
            boolean refused = false;
            try {
                new DropWriter(dir.resolve("missing")).write(many);
            } catch (java.io.IOException e) {
                refused = true;
            }
            check("missing drop directory refused", refused);
            check("q() escapes control characters", DropWriter.q("a\"b\n\u0001").equals("\"a\\\"b\\n\\u0001\""));
        } finally {
            try (var s = Files.walk(dir)) {
                s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
        System.out.println("PASS=" + pass + "  FAIL=" + fail);
        System.exit(fail == 0 ? 0 : 1);
    }
}
