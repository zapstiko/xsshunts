package com.xsshunts.burp.model;

/**
 * A request queued in the XSSHuntS tab, ready to be handed to the engine.
 */
public final class QueuedRequest {

    private static int counter = 1;

    public final int id;
    public final String method;
    public final String url;
    public final String scheme;
    public final String rawRequest;

    public QueuedRequest(String method, String url, String scheme, String rawRequest) {
        synchronized (QueuedRequest.class) {
            this.id = counter++;
        }
        this.method = method;
        this.url = url;
        this.scheme = scheme;
        this.rawRequest = rawRequest;
    }

    public static void resetCounter() {
        synchronized (QueuedRequest.class) {
            counter = 1;
        }
    }
}
