package engramsec.burp;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Command-line fixture (no Burp needed): writes a drop file from raw request/response
 * files exactly as the extension would. Used by EngramSec's Python tests to prove the
 * Java producer and the Python importer agree on the format.
 *
 * Usage: java -cp build engramsec.burp.DropFixture DROP_DIR URL METHOD REQUEST_FILE [RESPONSE_FILE]
 */
public final class DropFixture {
    private DropFixture() {
    }

    public static void main(String[] a) throws Exception {
        if (a.length < 4) {
            System.err.println("usage: DropFixture DROP_DIR URL METHOD REQUEST_FILE [RESPONSE_FILE]");
            System.exit(2);
        }
        byte[] req = Files.readAllBytes(Path.of(a[3]));
        byte[] resp = a.length > 4 ? Files.readAllBytes(Path.of(a[4])) : null;
        Path out = new DropWriter(Path.of(a[0])).write(DropWriter.itemsOf(a[1], a[2], req, resp));
        System.out.println(out.getFileName());
    }
}
