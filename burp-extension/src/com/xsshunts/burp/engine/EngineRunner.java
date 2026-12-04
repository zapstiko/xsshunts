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

    /** Root of the parsed engine JSON report. */
    public static final class Report {
        public String mode;
        public List<String> waf_detected;
        public List<Finding> confirmed;
        public List<Finding> candidates;

        // parameter_mining mode (-m) reports reflected parameters instead.
        public List<ReflectedParam> reflected_parameters;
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

    public void stop() {
        Process p = current;
        if (p != null) {
            p.descendants().forEach(ProcessHandle::destroyForcibly);
            p.destroyForcibly();
        }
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
     */
    public EngineResult scan(String rawRequest, String scheme, boolean miningOnly, long timeoutSec)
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
        Thread errDrain = new Thread(() -> {
            try (var in = process.getErrorStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) {
                    synchronized (stderr) {
                        stderr.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                        if (stderr.length() > 64 * 1024) {
                            stderr.delete(0, stderr.length() - 64 * 1024);
                        }
                    }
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

        List<Finding> confirmed = new ArrayList<>();
        List<Finding> candidates = new ArrayList<>();
        List<String> waf = new ArrayList<>();
        if (Files.exists(reportFile)) {
            try {
                String json = Files.readString(reportFile, StandardCharsets.UTF_8);
                Report parsed = new Gson().fromJson(json, Report.class);
                if (parsed != null) {
                    if (parsed.confirmed != null) {
                        confirmed.addAll(parsed.confirmed);
                    }
                    if (parsed.candidates != null) {
                        candidates.addAll(parsed.candidates);
                    }
                    if (parsed.waf_detected != null) {
                        waf.addAll(parsed.waf_detected);
                    }
                    // mining mode (-m): map reflected parameters to candidates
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
