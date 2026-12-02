# Burp Montoya extension: design and V2.1 status

Status (V2.1): **source implemented and compile-verified; NOT verified inside a running Burp.**

| Verified on the development host | How |
|---|---|
| Compiles against the real Montoya API | `javac -Xlint:all,-serial -Werror` with the Montoya classes from the operator's local Burp Professional jar (`~/Burpsuite-Professional/burpsuite_pro_v2026.jar`). Burp was never launched. The API signatures used were read from the jar's bundled API sources. |
| Gradle build | `gradle --offline selfTest jar -PburpJar=…`; no network and no downloaded dependencies. |
| Java redactor and drop writer | 17 dependency-free Java tests (`ExtensionTests`). |
| Java → Python contract | The real Java `DropWriter` writes a drop file and the Python `burp_bridge.import_drop()` accepts it (`tests/test_v21_local_validation.py`, B5). |
| Python importer | Manifest fail-closed, scope per item, re-redaction, replay dedup, drop-dir permissions (`tests/test_v2_integrations.py`). |

**Blockers / not verified:**
- Loading the extension into Burp, the context-menu UX, and Burp-side behaviour with real proxy-history items have not been exercised. That needs an operator to load the jar into Burp interactively.
- The Burp REST API's (`/v0.1`) endpoint and field names are still unverified against a running instance. Only the key-in-path layout is confirmed by the public docs, and the jar's REST implementation is obfuscated.
- Scope sync (EngramSec → Burp target scope) is **not implemented** (it stays a design item).
- 2026-12-02: the jar is registered in the operator's Burp alongside the official MCP server (`BURP_MCP_INTEGRATION.md`). The running Burp has no `PENTEST_MCP_BURP_DROP`, so a send cannot succeed yet, and no drop has been written or imported from a live Burp.

## Why an extension at all

The REST API exposes only scan tasks and their issues. It does not expose:
- proxy history;
- Repeater;
- the site map;
- Burp's own target scope.

Three things therefore need a Montoya extension:
1. Importing operator-selected proxy history or Repeater items as evidence.
2. Pushing the EngramSec scope into Burp's target scope.
3. Sending a request from Burp to an EngramSec finding.

## Design

| Concern | Decision |
|---|---|
| Transport | The extension opens no listener. It writes JSON files into a drop directory chosen by the operator (`$PENTEST_MCP_BURP_DROP`). EngramSec reads them on an explicit `burp_bridge(action='import_drop')`. A file drop keeps both processes local and avoids a second network API. |
| Selection | Context-menu action "Send to EngramSec" works only on items the operator selects. There is no bulk export and no automatic forwarding of proxy traffic. |
| Scope | On import, EngramSec re-checks every item's URL with `Config.scope_check`. Out-of-scope items are rejected and reported. Burp's scope is never treated as authorization. |
| Scope sync (EngramSec → Burp) | One-way and read-only from EngramSec's side. The extension can show the normalized EngramSec scope (`scope_show` export) and offer to apply it to Burp's target scope. The operator clicks to apply. |
| Redaction | Applied before the file is written, so secrets never reach disk unredacted. Credential headers and cookies are masked in Java, and EngramSec repeats the same masking (`burp_bridge.sanitize_raw_http`) on import. |
| Evidence | Each imported item becomes an `http_exchange` evidence record (hash-chained). It can be attached to an existing finding (`attach_to`), or it creates a candidate observation. It is never verified automatically. |
| Integrity | Each drop file carries a SHA-256 manifest. A mismatch is rejected (fail closed). Processed files are moved to `processed/` and never deleted. |
| Packaging | Montoya API (Java 21), Gradle (offline, local Burp jar as `compileOnly`). No network dependencies at runtime. Distribution and signing are the owner's responsibility; no jar is committed. |

## Files (V2.1)

- `integrations/burp-montoya/` (Gradle project, `build.gradle` takes `-PburpJar`):
  - `EngramSecExtension.java`: `BurpExtension.initialize`, which sets the name and registers the menu.
  - `SendToEngramSecMenu.java`: `ContextMenuItemsProvider`. It acts on selected items, or on the item open in the message editor.
  - `DropWriter.java`: format `engramsec-burp-drop/1`. Files are 0600 and renamed atomically, with a `.sha256` manifest written last. Limits: 50 items and 256 KB per message (truncation is flagged).
  - `Redactor.java`: mirrors `tools/webcore.py`.
  - `DropFixture.java`: a CLI producer for tests. It is excluded from the jar.
- `burp_bridge.import_drop()` (MCP: `burp_bridge(action='import_drop')`) reads only `$PENTEST_MCP_BURP_DROP`. The directory must be absolute, a real directory, owned by the user and not group/world-writable. Each file:
  - is verified against its manifest (fail closed);
  - is checked for format;
  - has each item scope-checked;
  - is re-sanitized;
  - becomes `http_exchange` evidence plus a CANDIDATE observation.

  Processed files are archived as `processed/<sha256>.json`, never deleted. Rejected files stay in place and are reported.

## Tests (implemented)

- Representative redaction cases against the Java redactor (credential headers, cookies, query, JSON body, free-text key=value, JWT). Not every Python case is mirrored.
- A manifest mismatch is rejected.
- An out-of-scope item is rejected.
- A replayed drop file is not imported twice (deduplicated by content hash).
- Java producer → Python importer round trip (real `javac`/`java`).
