package com.xsshunts.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.xsshunts.burp.scanner.XSSScanCheck;
import com.xsshunts.burp.ui.ContextMenuProvider;
import com.xsshunts.burp.ui.XSSHuntSTab;

/**
 * XSSHuntS — Burp Suite extension.
 *
 * Brings the xsshunts XSS scanner into Burp Suite:
 *  - Right-click any request and send it to the XSSHuntS scan queue.
 *  - Native active/passive scan check: payload reflection, CSP weakness
 *    analysis, JSONP gadget detection and WAF fingerprint tagging.
 *  - Dialog-confirmed verification: runs the xsshunts engine binary
 *    (`-r request.txt --scan all`) which launches a real headless browser
 *    and only reports XSS when a browser dialog fires.
 *  - Findings are shown in the XSSHuntS tab and can be exported.
 */
public final class XSSHuntSBurpExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("XSSHuntS");

        XSSHuntSTab tab = new XSSHuntSTab(api);
        api.userInterface().registerSuiteTab("XSSHuntS", tab.panel());
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuProvider(tab));
        api.scanner().registerScanCheck(new XSSScanCheck(api));

        api.logging().logToOutput("XSSHuntS extension loaded. Right-click requests and choose XSSHuntS.");
    }
}
