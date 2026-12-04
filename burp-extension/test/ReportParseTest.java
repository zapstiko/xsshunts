import com.xsshunts.burp.engine.EngineRunner;
import com.xsshunts.burp.model.Finding;
import com.google.gson.Gson;

import java.lang.reflect.Method;

/**
 * Regression test for engine report parsing (no Burp needed).
 *
 * Run: javac -cp build:libs/gson-2.10.1.jar -d /tmp/rt test/ReportParseTest.java
 *      java  -cp /tmp/rt:build:libs/gson-2.10.1.jar ReportParseTest
 *
 * Covers the three report schemas the engine family emits:
 *  1. main engine full scan:  findings[] (xss==1 = dialog-verified)
 *  2. main engine mining -m:  reflected_parameters[]
 *  3. chromedp variant:       confirmed[] / candidates[]
 */
public final class ReportParseTest {

    // Real full-scan finding captured from an actual engine run against a
    // vulnerable target (q reflects raw in html context; dialog confirmed).
    static final String REAL_FULL_SCAN = """
            {
              "scanner": "XSSHuntS (xsshunts)",
              "version": "1.5.1",
              "total_parameters": 8,
              "total_findings": 1,
              "total_xss": 1,
              "findings": [
                {
                  "confidence": 7.5,
                  "context": "html",
                  "created_at": "2026-12-04 08:33:59",
                  "endpoint": "http://127.0.0.1:18081/search",
                  "finding_uuid": "01a23f02-3619-74d6-b8f0-f38a68c713a9",
                  "http": "GET /search?q=%22%27%3E%3CImg%2FSrc%2FOnerror%3Dalert%609%60%3E\\nHost: 127.0.0.1:18081\\n",
                  "location": "GET",
                  "parameter": "q",
                  "payload_key": "htmlBasicIMGSDQuote",
                  "payload_name": "HTML Basic IMG Tag (Single + Double Quote)",
                  "payload_value": "\\"'><Img/Src/Onerror=alert`9`>",
                  "proof_of_concept": "http://127.0.0.1:18081/search?q=%22%27%3E%3CImg%2FSrc%2FOnerror%3Dalert%609%60%3E",
                  "request_url": "http://127.0.0.1:18081/search?q=%22%27%3E%3CImg%2FSrc%2FOnerror%3Dalert%609%60%3E",
                  "xss": 1
                }
              ]
            }
            """;

    static final String MINING = """
            {"mode":"parameter_mining","reflected_parameters":[
              {"parameter":"q","endpoint":"http://x/search","location":"GET",
               "contexts":[{"context":"html","method":"GET","tag":"p"}]}]}
            """;

    static final String CHROMEDP = """
            {"waf_detected":["Cloudflare"],
             "confirmed":[{"method":"GET","url":"http://x/","parameter":"q","payload":"p",
               "confirmation":"dialog","dialog":"alert(1)","severity":"critical"}],
             "candidates":[{"method":"GET","url":"http://x/","parameter":"q","payload":"c",
               "confirmation":"reflection","severity":"low"}]}
            """;

    static int failures = 0;

    static void check(boolean cond, String label) {
        System.out.println((cond ? "PASS " : "FAIL ") + label);
        if (!cond) {
            failures++;
        }
    }

    public static void main(String[] args) throws Exception {
        Gson gson = new Gson();

        // 1) main engine full scan
        EngineRunner.Report r = gson.fromJson(REAL_FULL_SCAN, EngineRunner.Report.class);
        check(r.findings != null && r.findings.size() == 1, "full scan: findings size=1");
        check(r.total_xss != null && r.total_xss == 1, "full scan: total_xss=1");
        Finding f = toFinding(r.findings.get(0));
        check(f.confirmed(), "full scan: finding is dialog-verified");
        check("q".equals(f.parameter), "full scan: parameter=q");
        check("high".equals(f.severity), "full scan: severity=high (confidence 7.5)");
        check("GET".equals(f.method), "full scan: method=GET");
        check(f.payload != null && f.payload.contains("Onerror"), "full scan: payload parsed");
        check(f.url != null && f.url.contains("Onerror"), "full scan: request_url parsed");

        // zero-xss finding -> candidate, low severity
        String cand = """
                {"findings":[{"xss":0,"confidence":8.2,"context":"html","parameter":"q",
                 "endpoint":"http://x/","request_url":"http://x/?q=p","location":"GET",
                 "payload_value":"x","payload_name":"n","created_at":"t"}]}
                """;
        Finding c = toFinding(gson.fromJson(cand, EngineRunner.Report.class).findings.get(0));
        check(!c.confirmed(), "full scan: xss==0 -> candidate");
        check("low".equals(c.severity), "full scan: xss==0 -> severity low");

        // 2) mining mode
        EngineRunner.Report m = gson.fromJson(MINING, EngineRunner.Report.class);
        check(m.reflected_parameters != null && m.reflected_parameters.size() == 1,
                "mining: reflected_parameters parsed");

        // 3) chromedp variant
        EngineRunner.Report x = gson.fromJson(CHROMEDP, EngineRunner.Report.class);
        check(x.confirmed.size() == 1 && x.confirmed.get(0).confirmed(), "chromedp: confirmed parsed");
        check(x.candidates.size() == 1, "chromedp: candidates parsed");
        check("Cloudflare".equals(x.waf_detected.get(0)), "chromedp: waf parsed");

        System.out.println(failures == 0 ? "REPORT_PARSE_TEST_OK" : failures + " FAILURES");
        if (failures > 0) {
            System.exit(1);
        }
    }

    static Finding toFinding(EngineRunner.EngineFinding ef) throws Exception {
        Method m = EngineRunner.class.getDeclaredMethod("toFinding", EngineRunner.EngineFinding.class);
        m.setAccessible(true);
        return (Finding) m.invoke(null, ef);
    }
}
