package engramsec.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/**
 * EngramSec Burp extension (Montoya API). Registers one context-menu action that writes
 * operator-selected, redacted request/response pairs to the EngramSec drop directory.
 * Opens no listener and makes no network connections. EngramSec re-checks scope on
 * import; Burp's scope is never treated as authorization.
 */
public final class EngramSecExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("EngramSec drop");
        api.userInterface().registerContextMenuItemsProvider(new SendToEngramSecMenu(api));
        api.logging().logToOutput("EngramSec drop loaded; drop directory: "
                + (DropWriter.configuredDropDir() == null ? "NOT SET (PENTEST_MCP_BURP_DROP)" : "configured"));
    }
}
