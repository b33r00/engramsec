package engramsec.burp;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

/**
 * Writes operator-selected HTTP items to the EngramSec drop directory (format
 * engramsec-burp-drop/1). Contract, enforced again by burp_bridge.import_drop:
 * <ul>
 *   <li>redaction happens here, before anything touches disk;</li>
 *   <li>the JSON file is written to a temp name, made 0600 and atomically renamed;</li>
 *   <li>a sibling {@code <file>.sha256} manifest (hex digest) is written last; EngramSec
 *       refuses a file without a matching manifest (fail closed);</li>
 *   <li>at most MAX_ITEMS items, each message truncated at MAX_BYTES (flagged);</li>
 *   <li>no network, no listener, no bulk export: only what the operator selected.</li>
 * </ul>
 * Pure Java (no Burp types) so it is unit-tested without Burp.
 */
public final class DropWriter {
    public static final String FORMAT = "engramsec-burp-drop/1";
    public static final int MAX_ITEMS = 50;
    public static final int MAX_BYTES = 256 * 1024;
    private static final SecureRandom RNG = new SecureRandom();

    /** One selected request/response (raw bytes as Burp holds them). */
    public record Item(String url, String method, byte[] request, byte[] response, String source) {
    }

    private final Path dropDir;

    public DropWriter(Path dropDir) {
        this.dropDir = dropDir;
    }

    /** Resolve the drop directory from PENTEST_MCP_BURP_DROP or -Dengramsec.drop. */
    public static Path configuredDropDir() {
        String p = System.getProperty("engramsec.drop", System.getenv("PENTEST_MCP_BURP_DROP"));
        if (p == null || p.isBlank()) {
            return null;
        }
        Path path = Path.of(p);
        return path.isAbsolute() ? path : null;
    }

    public Path write(List<Item> items) throws IOException {
        if (items == null || items.isEmpty()) {
            throw new IOException("nothing selected");
        }
        if (!Files.isDirectory(dropDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("drop directory does not exist (or is a symlink): " + dropDir);
        }
        List<Item> use = items.size() > MAX_ITEMS ? items.subList(0, MAX_ITEMS) : items;
        StringBuilder js = new StringBuilder();
        js.append("{\"format\":").append(q(FORMAT))
                .append(",\"created\":").append(q(Instant.now().toString()))
                .append(",\"producer\":").append(q("engramsec-burp-montoya"))
                .append(",\"truncated_items\":").append(items.size() - use.size())
                .append(",\"items\":[");
        for (int i = 0; i < use.size(); i++) {
            Item it = use.get(i);
            if (i > 0) {
                js.append(',');
            }
            byte[] req = redactBytes(it.request());
            byte[] resp = it.response() == null ? null : redactBytes(it.response());
            js.append("{\"url\":").append(q(Redactor.text(it.url())))
                    .append(",\"method\":").append(q(it.method()))
                    .append(",\"source\":").append(q(it.source() == null ? "burp" : it.source()))
                    .append(",\"request_truncated\":").append(it.request() != null && it.request().length > MAX_BYTES)
                    .append(",\"response_truncated\":").append(it.response() != null && it.response().length > MAX_BYTES)
                    .append(",\"request_b64\":").append(q(b64(req)))
                    .append(",\"response_b64\":").append(resp == null ? "null" : q(b64(resp)))
                    .append('}');
        }
        js.append("]}");
        byte[] data = js.toString().getBytes(StandardCharsets.UTF_8);
        String name = "engramsec-" + Instant.now().toEpochMilli() + "-" + HexFormat.of().formatHex(rand(4)) + ".json";
        Path tmp = dropDir.resolve("." + name + ".tmp");
        Path dst = dropDir.resolve(name);
        writePrivate(tmp, data);
        try {
            Files.move(tmp, dst, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, dst);
        }
        Path mtmp = dropDir.resolve("." + name + ".sha256.tmp");
        writePrivate(mtmp, (sha256(data) + "\n").getBytes(StandardCharsets.US_ASCII));
        Files.move(mtmp, dropDir.resolve(name + ".sha256"), StandardCopyOption.ATOMIC_MOVE);
        return dst;
    }

    static byte[] redactBytes(byte[] raw) {
        if (raw == null) {
            return new byte[0];
        }
        byte[] cut = raw.length > MAX_BYTES ? java.util.Arrays.copyOf(raw, MAX_BYTES) : raw;
        return Redactor.http(new String(cut, StandardCharsets.ISO_8859_1)).getBytes(StandardCharsets.ISO_8859_1);
    }

    private static void writePrivate(Path p, byte[] data) throws IOException {
        Files.deleteIfExists(p);
        try {
            Files.createFile(p, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            Files.createFile(p);
        }
        Files.write(p, data);
    }

    static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] rand(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    /** Minimal JSON string encoder (no external dependencies). */
    static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }

    /** Helper for the CLI fixture/tests: build items from raw files. */
    public static List<Item> itemsOf(String url, String method, byte[] req, byte[] resp) {
        List<Item> l = new ArrayList<>();
        l.add(new Item(url, method, req, resp, "fixture"));
        return l;
    }
}
