package com.xsshunts.burp.engine;

import java.util.ArrayList;
import java.util.List;

/**
 * Normalizes Burp request text into HTTP/1.1 raw form the Go engine can
 * parse (rawrequest.Parse). HTTP/2 requests carry ":pseudo" headers which
 * are converted into a request line plus a Host header.
 */
public final class RawRequests {

    private RawRequests() {}

    public static String normalize(String raw) {
        if (raw == null || raw.isBlank()) {
            return raw;
        }
        String text = raw.replace("\r\n", "\n").replace("\r", "\n");
        String[] lines = text.split("\n", -1);

        String first = lines[0].trim();
        boolean hasPseudo = false;
        String pseudoMethod = null;
        String pseudoPath = null;
        String pseudoAuthority = null;

        List<String> rest = new ArrayList<>();
        boolean bodyStarted = false;
        StringBuilder body = new StringBuilder();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (!bodyStarted && line.isEmpty()) {
                bodyStarted = true;
                continue;
            }
            if (bodyStarted) {
                body.append(line).append("\n");
                continue;
            }
            String trimmed = line.trim();
            if (trimmed.startsWith(":")) {
                hasPseudo = true;
                String lower = trimmed.toLowerCase();
                if (lower.startsWith(":method:")) {
                    pseudoMethod = valueAfter(trimmed, ":method:");
                } else if (lower.startsWith(":path:")) {
                    pseudoPath = valueAfter(trimmed, ":path:");
                } else if (lower.startsWith(":authority:")) {
                    pseudoAuthority = valueAfter(trimmed, ":authority:");
                }
                continue;
            }
            rest.add(line);
        }

        if (!hasPseudo) {
            // Strip a possible scheme prefix in the request line (Burp sometimes
            // emits "GET https://host/path HTTP/1.1" for proxy requests) - the
            // engine expects origin-form.
            return rebuild(first, rest, body.toString());
        }

        String method = pseudoMethod != null ? pseudoMethod : "GET";
        String path = pseudoPath != null ? pseudoPath : "/";
        String newFirst = method + " " + path + " HTTP/1.1";
        if (pseudoAuthority != null) {
            boolean hasHost = rest.stream().anyMatch(l -> l.toLowerCase().startsWith("host:"));
            if (!hasHost) {
                rest.add(0, "Host: " + pseudoAuthority);
            }
        }
        return rebuild(newFirst, rest, body.toString());
    }

    private static String rebuild(String firstLine, List<String> headers, String bodyText) {
        StringBuilder out = new StringBuilder(firstLine.trim()).append("\n");
        for (String h : headers) {
            if (h.toLowerCase().startsWith("content-length:")) {
                continue; // engine recomputes it
            }
            out.append(h).append("\n");
        }
        String body = bodyText;
        if (body != null && !body.isEmpty()) {
            out.append("\n").append(body);
        } else {
            out.append("\n");
        }
        return out.toString();
    }

    private static String valueAfter(String line, String prefixLower) {
        int idx = line.toLowerCase().indexOf(prefixLower);
        if (idx < 0) {
            return null;
        }
        return line.substring(idx + prefixLower.length()).trim();
    }
}
