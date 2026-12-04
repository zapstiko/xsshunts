package com.xsshunts.burp.ui;

import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.http.message.HttpRequestResponse;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/**
 * Right-click menu: "Send to XSSHuntS" and "Send to XSSHuntS & Scan Now".
 */
public final class ContextMenuProvider implements ContextMenuItemsProvider {

    private final XSSHuntSTab tab;

    public ContextMenuProvider(XSSHuntSTab tab) {
        this.tab = tab;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected == null || selected.isEmpty()) {
            return List.of();
        }
        List<Component> items = new ArrayList<>();

        JMenuItem send = new JMenuItem("Send to XSSHuntS");
        send.addActionListener(e -> tab.enqueue(new ArrayList<>(selected)));
        items.add(send);

        JMenuItem scanNow = new JMenuItem("Send to XSSHuntS && Scan Now");
        scanNow.addActionListener(e -> {
            tab.enqueue(new ArrayList<>(selected));
            javax.swing.SwingUtilities.invokeLater(tab::scanAll);
        });
        items.add(scanNow);

        return items;
    }
}
