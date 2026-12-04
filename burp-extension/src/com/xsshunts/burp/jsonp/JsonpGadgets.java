package com.xsshunts.burp.jsonp;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Embeds the JSONP gadget database (345 endpoints from public XSSNow/JSONBee
 * collections) and matches gadget domains against CSP sources.
 */
public final class JsonpGadgets {

    private JsonpGadgets() {}

    /** One known JSONP endpoint usable for CSP allowlist bypasses. */
    public record JsonpGadget(String domain, String code) {}

    private static List<JsonpGadget> gadgets;
    private static boolean loaded;

    public static synchronized List<JsonpGadget> all() {
        if (!loaded) {
            gadgets = load();
            loaded = true;
        }
        return gadgets;
    }

    private static List<JsonpGadget> load() {
        List<JsonpGadget> out = new ArrayList<>();
        InputStream in = JsonpGadgets.class.getResourceAsStream("/com/xsshunts/burp/jsonp/jsonp_gadgets.tsv");
        if (in == null) {
            return out;
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                int tab = line.indexOf('\t');
                if (tab <= 0) {
                    continue;
                }
                String domain = line.substring(0, tab).trim();
                String code = line.substring(tab + 1).replace("\\n", "\n");
                if (!domain.isEmpty() && !code.isEmpty()) {
                    out.add(new JsonpGadget(domain, code));
                }
            }
        } catch (IOException ignored) {
        }
        return out;
    }

    /** Returns gadget domains that appear (case-insensitive) in the given CSP value. */
    public static List<String> domainsInCsp(String cspHeader) {
        List<String> out = new ArrayList<>();
        if (cspHeader == null || cspHeader.isEmpty()) {
            return out;
        }
        String lower = cspHeader.toLowerCase();
        for (JsonpGadget gadget : all()) {
            String domain = gadget.domain().toLowerCase();
            if (lower.contains(domain)) {
                if (!out.contains(domain)) {
                    out.add(domain);
                }
            }
        }
        return out;
    }

    /** Returns gadget codes whose domain is allowlisted by the CSP script sources. */
    public static List<String> codesForCsp(String cspHeader) {
        List<String> out = new ArrayList<>();
        if (cspHeader == null || cspHeader.isEmpty()) {
            return out;
        }
        String lower = cspHeader.toLowerCase();
        for (JsonpGadget gadget : all()) {
            if (lower.contains(gadget.domain().toLowerCase())) {
                if (!out.contains(gadget.code())) {
                    out.add(gadget.code());
                }
            }
        }
        return out;
    }
}
