package com.xsshunts.burp.model;

/**
 * One finding from the xsshunts engine JSON report
 * (mirrors internal/models.Finding in the Go tool).
 */
public final class Finding {

    public String method;
    public String url;
    public String vector;
    public String parameter;
    public String payload;
    public String context;
    public String confirmation;
    public String dialog;
    public String evidence;
    public String severity;
    public String discovered_at;

    public boolean confirmed() {
        return "dialog".equalsIgnoreCase(confirmation);
    }

    public String severityOrFallback() {
        return severity == null || severity.isBlank() ? (confirmed() ? "high" : "low") : severity;
    }
}
