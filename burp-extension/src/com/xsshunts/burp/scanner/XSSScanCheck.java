package com.xsshunts.burp.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.ScanCheck;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import com.xsshunts.burp.jsonp.JsonpGadgets;
import com.xsshunts.burp.payloads.PayloadLibrary;

import java.util.ArrayList;
import java.util.List;

public final class XSSScanCheck implements ScanCheck {

    private final MontoyaApi api;

    public XSSScanCheck(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public AuditResult passiveAudit(HttpRequestResponse baseRequestResponse) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpResponse response = baseRequestResponse.response();
        if (response == null) {
            return AuditResult.auditResult(issues);
        }
        String body = response.bodyToString() == null ? "" : response.bodyToString().toLowerCase();
        String contentType = "";
        if (response.header("Content-Type") != null) {
            contentType = response.header("Content-Type").value().toLowerCase();
        }

        String csp = headerValue(response, "Content-Security-Policy");
        String cspReportOnly = headerValue(response, "Content-Security-Policy-Report-Only");

        if (contentType.contains("html")) {
            if (csp == null && cspReportOnly == null) {
                issues.add(make(baseRequestResponse, "XSSHuntS: No Content-Security-Policy",
                        "The response does not contain a Content-Security-Policy header or meta tag.\n\n"
                                + "Without a CSP, successful HTML injection directly leads to script execution.",
                        AuditIssueSeverity.LOW));
            } else if (csp == null && !cspReportOnly.isEmpty()) {
                issues.add(make(baseRequestResponse, "XSSHuntS: CSP is Report-Only",
                        "A Content-Security-Policy-Report-Only header is present but the policy is not enforced.",
                        AuditIssueSeverity.LOW));
            } else if (csp != null) {
                String lower = csp.toLowerCase();
                if (lower.contains("'unsafe-inline'") && lower.contains("'unsafe-eval'")) {
                    issues.add(make(baseRequestResponse, "XSSHuntS: Weak CSP ('unsafe-inline' + 'unsafe-eval')",
                            "The Content-Security-Policy allows both 'unsafe-inline' and 'unsafe-eval':\n\n" + csp,
                            AuditIssueSeverity.MEDIUM));
                } else if (lower.contains("'unsafe-inline'")) {
                    issues.add(make(baseRequestResponse, "XSSHuntS: CSP allows 'unsafe-inline'",
                            "The Content-Security-Policy contains 'unsafe-inline':\n\n" + csp,
                            AuditIssueSeverity.MEDIUM));
                } else if (lower.contains("*")) {
                    issues.add(make(baseRequestResponse, "XSSHuntS: CSP wildcard source",
                            "The Content-Security-Policy contains a wildcard source:\n\n" + csp,
                            AuditIssueSeverity.MEDIUM));
                }
            }

            List<String> jsonpDomains = JsonpGadgets.domainsInCsp(csp);
            if (!jsonpDomains.isEmpty()) {
                issues.add(make(baseRequestResponse,
                        "XSSHuntS: JSONP gadget host allowlisted by CSP (" + jsonpDomains.size() + " gadgets)",
                        "The CSP allowlists host(s) with known JSONP endpoints: "
                                + String.join(", ", jsonpDomains),
                        AuditIssueSeverity.MEDIUM));
            }

            String waf = detectWaf(headersLower(response), body);
            if (waf != null) {
                issues.add(make(baseRequestResponse,
                        "XSSHuntS: WAF fingerprint detected (" + waf + ")",
                        "The response fingerprints as " + waf
                                + ". Active scanning will apply documented evasion payloads.",
                        AuditIssueSeverity.INFORMATION));
            }
        }
        return AuditResult.auditResult(issues);
    }

    @Override
    public AuditResult activeAudit(HttpRequestResponse baseRequestResponse, AuditInsertionPoint insertionPoint) {
        List<AuditIssue> issues = new ArrayList<>();
        List<HttpRequestResponse> evidence = new ArrayList<>();
        String canary = "xsshunts" + Long.toHexString(System.nanoTime());

        List<String> payloads = new ArrayList<>();
        payloads.add(canary);
        payloads.addAll(PayloadLibrary.bypassPayloads());

        int tested = 0;
        for (String payload : payloads) {
            if (tested >= 12) {
                break;
            }
            try {
                HttpRequest testRequest = insertionPoint.buildHttpRequestWithPayload(ByteArray.byteArray(payload));
                HttpRequestResponse sentRR = api.http().sendRequest(testRequest);
                evidence.add(sentRR);
                tested++;

                HttpResponse response = sentRR.response();
                if (response == null) {
                    continue;
                }
                String body = response.bodyToString() == null ? "" : response.bodyToString();

                if (body.toLowerCase().contains(payload.toLowerCase())) {
                    List<HttpRequestResponse> evidenceList = new ArrayList<>();
                    evidenceList.add(sentRR);
                    issues.add(AuditIssue.auditIssue(
                            "XSSHuntS: XSS payload reflected in response",
                            "The parameter " + insertionPoint.name() + " reflects the payload without encoding:\n\n"
                                    + payload + "\n\n"
                                    + "Full bypass payloads (SMIL events, polyglots, mXSS) are likely to succeed.",
                            "HTML-encode reflected values before output.",
                            baseRequestResponse.request().url(),
                            AuditIssueSeverity.LOW,
                            AuditIssueConfidence.TENTATIVE,
                            "xsshunts",
                            "xsshunts-reflection",
                            AuditIssueSeverity.LOW,
                            evidenceList));
                }
            } catch (Exception e) {
                api.logging().logToError("XSSHuntS active scan error: " + e.getMessage());
            }
        }
        return AuditResult.auditResult(issues);
    }

    @Override
    public ConsolidationAction consolidateIssues(AuditIssue newIssue, AuditIssue existingIssue) {
        if (newIssue.name().equals(existingIssue.name())
                && newIssue.baseUrl() != null
                && newIssue.baseUrl().equals(existingIssue.baseUrl())) {
            return ConsolidationAction.KEEP_EXISTING;
        }
        return ConsolidationAction.KEEP_NEW;
    }

    private static String headerValue(HttpResponse response, String name) {
        if (response.header(name) != null) {
            String value = response.header(name).value();
            return value == null ? null : value;
        }
        return null;
    }

    private static java.util.Map<String, String> headersLower(HttpResponse response) {
        java.util.Map<String, String> out = new java.util.HashMap<>();
        for (burp.api.montoya.http.message.HttpHeader header : response.headers()) {
            out.put(header.name().toLowerCase(), header.value() == null ? "" : header.value().toLowerCase());
        }
        return out;
    }

    private static String detectWaf(java.util.Map<String, String> headers, String bodyLower) {
        if (headers.containsKey("cf-ray")) return "Cloudflare";
        if (headers.containsKey("x-azure-ref")) return "Azure WAF / Front Door";
        if (headers.containsKey("x-sigsci-requestid") || headers.containsKey("x-sigsci-msg")) return "Fastly (SigSci)";
        if (headers.containsKey("x-sl-compstate")) return "Radware AppWall";
        String server = headers.getOrDefault("server", "");
        if (server.contains("cloudfront")) return "AWS WAF / CloudFront";
        if (server.contains("big-ip") || server.contains("bigip")) return "F5 BIG-IP";
        if (bodyLower.contains("datadome")) return "DataDome";
        if (bodyLower.contains("kasada")) return "Kasada";
        if (bodyLower.contains("perimeterx") || bodyLower.contains("px-captcha")) return "HUMAN (PerimeterX)";
        if (bodyLower.contains("cloudbric")) return "Cloudbric";
        if (bodyLower.contains("barracuda")) return "Barracuda";
        if (bodyLower.contains("netscaler")) return "Citrix NetScaler";
        if (bodyLower.contains("fortiweb")) return "FortiWeb";
        if (bodyLower.contains("mod_security")) return "ModSecurity";
        return null;
    }

    private static AuditIssue make(HttpRequestResponse rr, String name, String detail, AuditIssueSeverity severity) {
        return AuditIssue.auditIssue(
                name,
                detail,
                "Review the finding and apply the corresponding mitigation.",
                rr.request().url(),
                severity,
                AuditIssueConfidence.FIRM,
                "xsshunts",
                "xsshunts-passive",
                AuditIssueSeverity.INFORMATION,
                List.of(rr));
    }
}
