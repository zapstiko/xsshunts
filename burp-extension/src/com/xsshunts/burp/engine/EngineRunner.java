package com.xsshunts.burp.engine;

import com.google.gson.Gson;
import com.xsshunts.burp.model.Finding;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Runs the xsshunts Go engine against a raw request and parses its JSON
 * report. Equivalent to:
 *
 *   xsshunts -r request.txt --request-scheme https --scan all \
 *     --headless true --threads 1 -o /tmp/.../report.json
 *
 * The engine launches a real headless browser and only reports a finding as
 * "confirmed" when a browser dialog fires (dialog-verified XSS).
 */
public final class EngineRunner {

    /**
     * Root of the parsed engine JSON report. Handles every schema the engine
     * family emits:
     *
     *  - main engine, full scan:      findings[] (xss==1 → dialog-verified),
     *                                 parameters[], total_xss
     *  - main engine, mining (-m):    reflected_parameters[]
     *  - chromedp variant (cmd/...):  confirmed[] / candidates[]
     */
    public static final class Report {
        public String mode;
        public List<String> waf_detected;
        public List<Finding> confirmed;
        public List<Finding> candidates;

        // main engine, full scan: xss==1 marks dialog-verified findings
        public List<EngineFinding> findings;
        public Integer total_xss;

        // main engine, mining mode (-m)
        public List<ReflectedParam> reflected_parameters;
    }

    /** Entry of the main engine's "findings" array (models.XSSFinding). */
    public static final class EngineFinding {
        public int xss;                 // 1 = browser dialog verified
        public double confidence;
        public String context;
        public String parameter;
        public String endpoint;
        public String request_url;
        public String location;         // request method
        public String payload_name;
        public String payload_key;
        public String payload_value;
        public String proof_of_concept;
        public String finding_uuid;
        public String created_at;
    }

    /** Entry of the mining-mode "reflected_parameters" array. */
    public static final class ReflectedParam {
        public String parameter;
        public String endpoint;
        public String location;
        public List<ParamContext> contexts;
    }

    public static final class ParamContext {
        public String context;
        public String method;
        public String tag;
    }

    /** Maps an engine finding to the UI finding model. */
    private static Finding toFinding(EngineFinding ef) {
        Finding f = new Finding();
        boolean verified = ef.xss == 1;
        f.method = ef.location;
        f.url = ef.request_url != null ? ef.request_url : ef.endpoint;
        f.parameter = ef.parameter;
        f.payload = ef.payload_value;
        f.context = ef.context;
        f.confirmation = verified ? "dialog" : "reflection";
        f.dialog = verified ? "browser dialog" : null;
        f.evidence = ef.payload_name;
        f.severity = severityFromConfidence(ef.confidence, verified);
        return f;
    }

    private static String severityFromConfidence(double confidence, boolean verified) {
        if (!verified) {
            return "low";
        }
        if (confidence >= 9.0) {
            return "critical";
        }
        if (confidence >= 7.0) {
            return "high";
        }
        if (confidence >= 5.0) {
            return "medium";
        }
        return "low";
    }

    public record EngineResult(
            List<Finding> confirmed,
            List<Finding> candidates,
            List<String> waf,
            int exitCode,
            boolean timedOut,
            String stderrTail) {
    }

    private final Path binary;
    private volatile Process current;

    public EngineRunner(Path binary) {
        this.binary = binary;
    }

    /** Strips ANSI color/escape sequences from an engine output line. */
    static String cleanLine(String raw) {
        if (raw == null) {
            return "";
        }
        return raw
                .replaceAll("\u001B\\[[0-9;]*[A-Za-z]", "")   // CSI (colors, cursor)
                .replaceAll("\u001B\\][^\u0007]*\u0007", "")  // OSC (title)
                .replace("\u0007", "")
                .replace("\r", "");
    }

    public void stop() {
        Process p = current;
        if (p != null) {
            p.descendants().forEach(ProcessHandle::destroyForcibly);
            p.destroyForcibly();
        }
    }

    /**
     * Runs the engine against a raw request and parses its JSON report.
     * Convenience overload without live output streaming.
     */
    public EngineResult scan(String rawRequest, String scheme, boolean miningOnly, long timeoutSec)
            throws IOException, InterruptedException {
        return scan(rawRequest, scheme, miningOnly, timeoutSec, null);
    }

    /**
     * Runs the engine against a raw request and parses its JSON report.
     *
     *   xsshunts -r request.txt --request-scheme https --scan all \
     *     --headless true --threads 1 -o /tmp/.../report.json
     *
     * The engine launches a real headless browser and only reports a finding
     * as "confirmed" when a browser dialog fires (dialog-verified XSS).
     *
     * @param rawRequest HTTP/1.1 raw request text (normalized).
     * @param scheme     "http", "https" or "" (auto).
     * @param miningOnly mining + reflection analysis only (-m), no payload testing.
     * @param timeoutSec maximum wall time for the whole engine run.
     * @param outputLine if non-null, receives every cleaned engine output line
     *                   (stdout + stderr) as it is produced, for live verbose
     *                   display in the UI.
     */
    public EngineResult scan(String rawRequest, String scheme, boolean miningOnly, long timeoutSec,
                             java.util.function.Consumer<String> outputLine)
            throws IOException, InterruptedException {
        Path dir = Files.createTempDirectory("xsshunts-burp-");
        Path requestFile = dir.resolve("request.txt");
        Path reportFile = dir.resolve("report.json");
        Files.writeString(requestFile, rawRequest, StandardCharsets.UTF_8);

        List<String> args = new ArrayList<>();
        args.add(binary.toString());
        args.add("-r");
        args.add(requestFile.toString());
        if (scheme != null && !scheme.isBlank()) {
            args.add("--request-scheme");
            args.add(scheme);
        }
        args.add("--scan");
        args.add("all");
        args.add("--headless");
        args.add("true");
        args.add("--threads");
        args.add("1");
        if (miningOnly) {
            args.add("-m");
        }
        args.add("-o");
        args.add(reportFile.toAbsolutePath().toString());

        ProcessBuilder pb = new ProcessBuilder(args);
        pb.redirectErrorStream(false);
        Process process = pb.start();
        current = process;

        StringBuilder stderr = new StringBuilder();
        StringBuilder outBuf = new StringBuilder();
        StringBuilder errBuf = new StringBuilder();

        // Feeds complete lines (ANSI-stripped) to the callback; keeps the
        // last 64 KB of stderr for error reporting.
        final java.util.function.Consumer<String> emit = line -> {
            String cleaned = cleanLine(line);
            if (cleaned.isBlank()) {
                return;
            }
            if (outputLine != null) {
                try {
                    outputLine.accept(cleaned);
                } catch (Exception ignored) {
                }
            }
        };

        Thread outDrain = new Thread(() -> {
            try (var in = process.getInputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) {
                    for (int i = 0; i < n; i++) {
                        if (buf[i] == '\n') {
                            emit.accept(outBuf.toString());
                            outBuf.setLength(0);
                        } else {
                            outBuf.append((char) (buf[i] & 0xFF));
                        }
                    }
                }
                if (outBuf.length() > 0) {
                    emit.accept(outBuf.toString());
                    outBuf.setLength(0);
                }
            } catch (IOException ignored) {
            }
        });
        outDrain.setDaemon(true);
        outDrain.start();

        Thread errDrain = new Thread(() -> {
            try (var in = process.getErrorStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) {
                    String chunk = new String(buf, 0, n, StandardCharsets.UTF_8);
                    synchronized (stderr) {
                        stderr.append(chunk);
                        if (stderr.length() > 64 * 1024) {
                            stderr.delete(0, stderr.length() - 64 * 1024);
                        }
                    }
                    for (int i = 0; i < chunk.length(); i++) {
                        char c = chunk.charAt(i);
                        if (c == '\n') {
                            emit.accept(errBuf.toString());
                            errBuf.setLength(0);
                        } else {
                            errBuf.append(c);
                        }
                    }
                }
                if (errBuf.length() > 0) {
                    emit.accept(errBuf.toString());
                    errBuf.setLength(0);
                }
            } catch (IOException ignored) {
            }
        });
        errDrain.setDaemon(true);
        errDrain.start();

        boolean finished = process.waitFor(timeoutSec, TimeUnit.SECONDS);
        boolean timedOut = false;
        if (!finished) {
            timedOut = true;
            process.descendants().forEach(ProcessHandle::destroyForcibly);
            process.destroyForcibly();
            process.waitFor(10, TimeUnit.SECONDS);
        }
        current = null;

        int exitCode = timedOut ? -1 : process.exitValue();
        errDrain.join(2000);
        outDrain.join(2000);

        List<Finding> confirmed = new ArrayList<>();
        List<Finding> candidates = new ArrayList<>();
        List<String> waf = new ArrayList<>();
        if (Files.exists(reportFile)) {
            try {
                String json = Files.readString(reportFile, StandardCharsets.UTF_8);
                Report parsed = new Gson().fromJson(json, Report.class);
                if (parsed != null) {
                    if (parsed.waf_detected != null) {
                        waf.addAll(parsed.waf_detected);
                    }
                    // schema 1: chromedp variant (confirmed/candidates)
                    if (parsed.confirmed != null) {
                        confirmed.addAll(parsed.confirmed);
                    }
                    if (parsed.candidates != null) {
                        candidates.addAll(parsed.candidates);
                    }
                    // schema 2: main engine full scan (findings[] with xss flag)
                    if (confirmed.isEmpty() && candidates.isEmpty() && parsed.findings != null) {
                        for (EngineFinding ef : parsed.findings) {
                            if (ef.xss == 1) {
                                confirmed.add(toFinding(ef));
                            } else {
                                candidates.add(toFinding(ef));
                            }
                        }
                    }
                    // schema 3: main engine mining mode (-m, reflected_parameters)
                    if (confirmed.isEmpty() && candidates.isEmpty() && parsed.reflected_parameters != null) {
                        for (ReflectedParam rp : parsed.reflected_parameters) {
                            Finding f = new Finding();
                            f.parameter = rp.parameter;
                            f.url = rp.endpoint;
                            f.method = rp.location == null ? "GET" : rp.location;
                            f.confirmation = "reflection";
                            if (rp.contexts != null && !rp.contexts.isEmpty()) {
                                ParamContext c = rp.contexts.get(0);
                                f.context = c.context == null ? "" : c.context;
                                if (c.tag != null && !c.tag.isEmpty()) {
                                    f.context += " (tag: <" + c.tag + ">)";
                                }
                            }
                            candidates.add(f);
                        }
                    }
                }
            } catch (Exception e) {
                // keep whatever we have; report parse failure via stderr tail
                synchronized (stderr) {
                    stderr.append("\nreport parse error: ").append(e.getMessage());
                }
            }
        }

        String tail;
        synchronized (stderr) {
            String s = stderr.toString();
            tail = s.length() > 4000 ? s.substring(s.length() - 4000) : s;
        }

        try {
            Files.walk(dir)
                    .sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
        }

        return new EngineResult(confirmed, candidates, waf, exitCode, timedOut, tail);
    }
}
