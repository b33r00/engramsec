package engramsec.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import java.awt.Component;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JMenuItem;

/**
 * Context-menu action "Send to EngramSec": exports ONLY the items the operator selected
 * (or the request/response open in the message editor). Nothing is forwarded
 * automatically; there is no bulk export of proxy history.
 */
public final class SendToEngramSecMenu implements ContextMenuItemsProvider {
    private final MontoyaApi api;

    public SendToEngramSecMenu(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
        if (selected.isEmpty()) {
            event.messageEditorRequestResponse().ifPresent(m -> selected.add(m.requestResponse()));
        }
        if (selected.isEmpty()) {
            return List.of();
        }
        JMenuItem item = new JMenuItem("Send to EngramSec (" + selected.size() + " selected)");
        item.addActionListener(e -> export(selected));
        return List.of(item);
    }

    private void export(List<HttpRequestResponse> selected) {
        Path drop = DropWriter.configuredDropDir();
        if (drop == null) {
            api.logging().logToError("EngramSec: set PENTEST_MCP_BURP_DROP to an absolute drop directory");
            return;
        }
        List<DropWriter.Item> items = new ArrayList<>();
        for (HttpRequestResponse rr : selected) {
            if (rr == null || rr.request() == null) {
                continue;
            }
            byte[] resp = rr.hasResponse() ? rr.response().toByteArray().getBytes() : null;
            items.add(new DropWriter.Item(rr.request().url(), rr.request().method(),
                    rr.request().toByteArray().getBytes(), resp, "burp-selection"));
        }
        try {
            Path written = new DropWriter(drop).write(items);
            // log the file name only; contents are already redacted and never logged
            api.logging().logToOutput("EngramSec: wrote " + items.size() + " item(s) to " + written.getFileName()
                    + "; import with burp_bridge(action='import_drop')");
        } catch (Exception ex) {
            api.logging().logToError("EngramSec: export failed: " + ex.getClass().getSimpleName());
        }
    }
}
