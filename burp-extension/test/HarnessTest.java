import com.xsshunts.burp.engine.EngineRunner;
import com.xsshunts.burp.engine.RawRequests;
import com.xsshunts.burp.model.Finding;
import com.xsshunts.burp.model.QueuedRequest;

import java.nio.file.Path;
import java.util.List;

/**
 * Headless smoke test for the engine-runner path used by the Burp tab.
 * Does not need Burp: exercises RawRequests.normalize + EngineRunner.scan.
 */
public final class HarnessTest {

    public static void main(String[] args) throws Exception {
        String binary = args.length > 0 ? args[0] : "/tmp/xsshunts-bin";

        // 1) HTTP/1.1 raw request
        String raw = "GET /search?q=test HTTP/1.1\n"
                + "Host: 127.0.0.1:18081\n"
                + "User-Agent: Mozilla/5.0 (xsshunts-burp-test)\n"
                + "Accept: */*\n"
                + "Connection: close\n\n";
        String normalized = RawRequests.normalize(raw);
        System.out.println("--- normalized http1 request ---");
        System.out.println(normalized);

        // 2) HTTP/2-style request with pseudo headers (Burp HTTP2.toString)
        String h2 = ":method: GET\n"
                + ":path: /search?q=test\n"
                + ":authority: 127.0.0.1:18081\n"
                + "user-agent: Mozilla/5.0 (xsshunts-burp-test)\n"
                + "accept: */*\n\n";
        String normalizedH2 = RawRequests.normalize(h2);
        System.out.println("--- normalized http2 request ---");
        System.out.println(normalizedH2);
        if (!normalizedH2.startsWith("GET /search?q=test HTTP/1.1")) {
            throw new AssertionError("http2 normalization failed");
        }
        if (!normalizedH2.contains("Host: 127.0.0.1:18081")) {
            throw new AssertionError("host header missing after http2 normalization");
        }

        // 3) run the engine against the local target (reflection-only, fast),
        //    streaming live output lines like the Burp tab does
        EngineRunner runner = new EngineRunner(Path.of(binary));
        java.util.List<String> seen = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        EngineRunner.EngineResult result = runner.scan(normalizedH2, "http", true, 120,
                line -> {
                    seen.add(line);
                    if (line.contains("Payload") || line.contains("testing parameter") || line.contains("reflects")) {
                        System.out.println("ENGINE| " + line);
                    }
                });

        if (seen.isEmpty()) {
            throw new AssertionError("expected verbose engine output lines");
        }

        System.out.println("--- engine result ---");
        System.out.println("exit=" + result.exitCode()
                + " timedOut=" + result.timedOut()
                + " confirmed=" + result.confirmed().size()
                + " candidates=" + result.candidates().size()
                + " waf=" + result.waf());
        if (!result.stderrTail().isBlank()) {
            System.out.println("stderr tail:\n" + result.stderrTail());
        }
        for (Finding f : result.candidates()) {
            System.out.println("CANDIDATE param=" + f.parameter + " severity=" + f.severity
                    + " payload=" + abbrev(f.payload));
        }

        if (result.candidates().isEmpty()) {
            throw new AssertionError("expected reflection candidates from the vulnerable target");
        }
        System.out.println("HARNESS_OK");
    }

    private static String abbrev(String s) {
        if (s == null) {
            return "";
        }
        return s.length() > 60 ? s.substring(0, 57) + "..." : s;
    }
}
