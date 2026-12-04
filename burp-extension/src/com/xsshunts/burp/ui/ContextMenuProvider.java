package com.xsshunts.burp.ui;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.http.message.HttpRequestResponse;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Right-click menu for every HTTP message view in Burp — Proxy history,
 * Site map, and especially <b>Repeater</b>: right-click inside a Repeater
 * message editor and the request currently shown (including your manual
 * edits) is sent to XSSHuntS as the scan target.
 */
public final class ContextMenuProvider implements ContextMenuItemsProvider {

    private final XSSHuntSTab tab;

    public ContextMenuProvider(XSSHuntSTab tab) {
        this.tab = tab;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        // Dedup by request identity while keeping order.
        Map<String, HttpRequestResponse> unique = new LinkedHashMap<>();

        for (HttpRequestResponse rr : event.selectedRequestResponses()) {
            if (rr != null && rr.request() != null) {
                unique.putIfAbsent(keyOf(rr), rr);
            }
        }
        // Repeater / Intruder / extension message editors: the request shown in
        // the editor may not appear in selectedRequestResponses(), so pull it
        // explicitly. For editable editors (Repeater) Burp returns the current
        // edited contents.
        event.messageEditorRequestResponse().ifPresent(editor -> {
            try {
                HttpRequestResponse rr = editor.requestResponse();
                if (rr != null && rr.request() != null) {
                    unique.putIfAbsent(keyOf(rr), rr);
                }
            } catch (Exception ignored) {
                // response-only editors and exotic contexts
            }
        });

        if (unique.isEmpty()) {
            return List.of();
        }
        List<HttpRequestResponse> requests = new ArrayList<>(unique.values());
        String source = sourceLabel(event);

        List<Component> items = new ArrayList<>();

        JMenuItem send = new JMenuItem("Send to XSSHuntS");
        send.addActionListener(e -> tab.enqueue(requests, source));
        items.add(send);

        JMenuItem scanNow = new JMenuItem("Send to XSSHuntS && Scan Now");
        scanNow.addActionListener(e -> {
            tab.enqueue(requests, source);
            javax.swing.SwingUtilities.invokeLater(tab::scanAll);
        });
        items.add(scanNow);

        return items;
    }

    private static String keyOf(HttpRequestResponse rr) {
        return rr.request().method() + " " + rr.request().url() + "#" + rr.request().toString().hashCode();
    }

    /** Human-friendly name of the tool the menu was opened in. */
    private static String sourceLabel(ContextMenuEvent event) {
        if (event.isFromTool(ToolType.REPEATER)) {
            return "Repeater";
        }
        if (event.isFromTool(ToolType.PROXY)) {
            return "Proxy";
        }
        if (event.isFromTool(ToolType.TARGET)) {
            return "Site map";
        }
        if (event.isFromTool(ToolType.SCANNER)) {
            return "Scanner";
        }
        if (event.isFromTool(ToolType.INTRUDER)) {
            return "Intruder";
        }
        if (event.isFromTool(ToolType.EXTENSIONS)) {
            return "extension editor";
        }
        return "Burp";
    }
}
