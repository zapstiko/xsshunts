# XSSHuntS (`xsshunts`)

**Automated Multi-Vector Cross-Site Scripting (XSS) Scanner & Auditor — written in Go, powered by Playwright.**

XSSHuntS is an automated multi-vector XSS scanner and auditor written in Go. It drives real headless browser instances through [Playwright Go](https://github.com/playwright-community/playwright-go) — Firefox, Chromium or WebKit — and hooks the browser event loop to intercept genuine JavaScript execution (`alert`, `confirm`, `prompt`). Findings are confirmed inside the DOM, eliminating the false positives typical of regex-only scanners.

> **Authorized testing only.** Use XSSHuntS strictly against systems you own or have explicit written permission to test.

---

## Features

- **7-phase audit pipeline** — parameter mining → reflection analysis → GET/DOM → POST forms → path → fragment → headers
- **Dialog-confirmed XSS** — real payload execution verified via `alert` / `confirm` / `prompt` interception
- **Parameter mining** — URL query parameters, HTML form controls, inline-script variables (`let`/`const`/`var`, `window.*`, `get()` calls), live `window` globals, and hidden-parameter probing with built-in / custom wordlists
- **Reflection engine** — canary tokens, syntactic context mapping (`html`, `attribute`, `javascript`, `url`, `dom_js_html`)
- **Special-character matrix** — classifies `' " < > / ; ( ) { } = `` as *allowed*, *escaped*, *filtered*, *replaced* or *absent*
- **POST form automation** — fills real forms via `requestSubmit()` or builds synthetic forms, with base64 HTML reproduction PoCs
- **Path / fragment / header vectors** — URL path segment injection, SPA hash routes, and 17 HTTP headers (`User-Agent`, `Cookie`, `X-Forwarded-*`, `Referer`, …)
- **Crawler & concurrency** — BFS spider with form/link discovery and a concurrent multi-tab worker pool
- **WAF / rate-limit awareness** — fingerprints Cloudflare, AWS WAF/CloudFront, Akamai, Imperva, ModSecurity, Wordfence, Sucuri, F5, and 429 throttling; automatically doubles delays and backs off
- **Authenticated scans** — cookie strings/files (Netscape, JSON, `k=v`), custom headers, per-target cookie handling
- **Reports** — console summary and JSON export with raw HTTP request blocks, confidence scores and PoCs
- **Self-update** — `--update` checks GitHub, downloads the latest release, verifies its SHA-256 checksum and replaces the running binary
- **CLI** — full flag set (`-u`, `--scan`, `-m`, `-p`, `-d`, `-c`, `-H`, `--crawl`, `--show-*`, …)
- **WAF detection & bypass** — identifies Cloudflare, AWS WAF/CloudFront, Akamai, Imperva/Incapsula, F5 BIG-IP, Azure WAF/Front Door, Fastly SigSci, Radware, Barracuda, Citrix NetScaler, FortiWeb, Cloudbric, DataDome, Kasada, HUMAN (PerimeterX), ModSecurity, Wordfence, Sucuri and generic WAFs; applies documented evasion techniques (SMIL events, case/junk-whitespace mixing, comment/unicode/entity encoding, tag splitting, HPP, double-encoding, polyglots) plus dynamically generated variants, dialog-confirmed (`--scan waf`, `--show-waf`)
- **Auto-speed** — a first-check latency probe automatically raises scan speed on fast targets (100ms floor); WAF/rate-limit auto-throttling still protects against blocking (`--auto-speed`)
- **CSP analysis & bypass** — detects enforced/report-only CSP (headers + meta), flags weaknesses, lists applicable bypass techniques, and actively tests dialog-confirmed bypasses such as nonce reuse, `data:` scripts, AngularJS CDN gadgets and inline execution (`--scan csp`, `--show-csp`)
- **Burp Suite request import** — scan raw HTTP requests exported from Burp Suite (`-r request.txt`), reusing their headers, cookies, query parameters and urlencoded form fields
- **XSSNow community payload database** — 1000+ payloads imported from [XSSNow](https://github.com/dr34mhacks/XSSNow) (`--payloads-xssnow`) plus custom payload files (`--payload-file payloads.txt`)
- **345 JSONP gadgets** — known JSONP endpoints auto-tested when their host is allowlisted by the target's CSP
- **Restriction-aware payload generator** — context templates (html/attr/js/url/css), WAF-specific evasion sets, character restriction filters and length limits (`--generate`)
- **Bypass payload set** — public X/Twitter & GitHub disclosures: SMIL `animate`/`discard`/`set`, CSS animation events, `iframe srcdoc`, `details`/`marquee`/`autofocus` events, SVG entity scripts, JS unicode escapes, `onafterscriptexecute`, video/audio sources, Brutelogic & 0xsobky universal polyglots, mXSS (`noscript`/`style`)
- **Bypass payload set** — public X/Twitter & GitHub disclosures: SMIL `animate`/`discard`/`set`, CSS animation events, `iframe srcdoc`, `details`/`marquee`/`autofocus` events, SVG entity scripts, JS unicode escapes, `onafterscriptexecute`, video/audio sources, Brutelogic & 0xsobky universal polyglots, mXSS (`noscript`/`style`)
- **Resilient setup** — if Playwright's download CDN is blocked, xsshunts bootstraps its driver from the npm registry and automatically uses an installed Chrome/Edge/Chromium, with fast launch timeouts instead of long hangs
- **Two engines in one repo** — the main Playwright engine plus an experimental Chromium-only `chromedp` engine (`cmd/xsshunts-chromedp`)

---

## Audit Pipeline

```
[Step 0: Mining]  ──>  [Step 1: Canary Probing]  ──>  [Step 2: GET & DOM XSS]
                                                               │
[Step 5: Fragment] <──  [Step 4: Path XSS]  <──  [Step 3: POST Form XSS]
        │
        └───> [Step 6: Header XSS]  ───> [Verification & Reporting]
```

| Step | Module | Attack Vector & Description |
| --- | --- | --- |
| **0** | `modules/mining.go` | **Parameter Mining**: extracts query params, form controls, global `window` JS variables, and probes hidden parameters using wordlists. |
| **1** | `modules/reflections.go` | **Reflection Analysis & Character Probing**: injects unique canary tokens, maps syntactic contexts, and probes the special-character reflection matrix. |
| **2** | `modules/getdom.go` | **Reflected GET & DOM XSS**: context-tuned payloads into query/DOM parameters with dialog interception. |
| **3** | `modules/forms.go` | **POST-Based Form XSS**: automates DOM form submission (`requestSubmit()`) and generates base64 HTML reproduction PoCs. |
| **4** | `modules/links.go` | **Path-Based XSS**: injects payloads into URL path segments and directory rewrites. |
| **5** | `modules/fragment.go` | **Fragment-Based XSS**: tests URL hash fragments (`#payload`) against SPA routers and DOM sinks. |
| **6** | `modules/headers.go` | **Header-Based XSS**: injects payloads into HTTP request headers (`User-Agent`, `Referer`, `Origin`, `Cookie`, `X-Forwarded-*`, …). |
| **CSP** | `modules/csp.go` | **CSP Analysis & Bypass** (optional, `--scan csp` or `all`): parses policies, reports weaknesses/techniques, and tests nonce reuse, `data:` scripts, AngularJS CDN gadgets and inline payloads with dialog confirmation. |
| **WAF** | `modules/wafbypass.go` | **WAF Detection & Bypass** (optional, `--scan waf` or `all`): detects the WAF fingerprint and applies documented evasion techniques plus dynamically generated payload variants, confirmed via dialog interception. |

---

## Installation

### Prerequisites

- Go **1.26+**
- Network access to download Playwright browser engines
- Node.js on `PATH` (only used as a fallback when Playwright's CDN is unavailable)

```bash
# Install the binary
go install github.com/zapstiko/xsshunts@latest

# Download the Playwright browser engines (Firefox, Chromium, WebKit)
xsshunts --install-browsers
```

### Build from source

```bash
git clone https://github.com/zapstiko/xsshunts.git
cd xsshunts
go build -o xsshunts .
./xsshunts --install-browsers
```

Keep the binary current at any time with:

```bash
xsshunts --update   # download, verify and replace in place
```

### Alternate Chromium engine (experimental)

The repository also preserves a Chromium-only engine built on `chromedp`, useful when Playwright browsers are unavailable but a local Chrome/Chromium is installed:

```bash
go build -o xsshunts-chromedp ./cmd/xsshunts-chromedp
./xsshunts-chromedp -u "https://target.com/page?id=1" --scan get,post
```

> This engine is kept for reference/fallback. The Playwright binary is the primary, full-featured implementation.

---

## Usage Examples

### 1. Basic single target scan (GET & POST)

```bash
xsshunts -u "https://target.com/page?id=12"
```

### 2. Custom POST data fields

```bash
xsshunts -u "https://target.com/login" --scan post -d "username=admin&search=keyword"
```

### 3. Full multi-vector audit with JSON report

```bash
xsshunts -u "https://target.com/app" --scan all -o scan_report.json
```

### 4. Selecting a browser engine

```bash
xsshunts -u "https://target.com/app" -b chromium --scan all
xsshunts -u "https://target.com/app" -b webkit  --scan all
```

You can also use an installed Chrome/Edge channel instead of downloading Chromium:

```bash
xsshunts -u "https://target.com/app" -b chromium --channel chrome
```

### 5. Visible GUI browser mode (debugging)

```bash
xsshunts -u "https://target.com/search?q=test" --headless false -v
```

### 6. Fine-tuning request delays

```bash
xsshunts -u "https://target.com" --scan all --delay-min 1500 --delay-max 3000
```

### 7. Custom wordlist parameter mining

```bash
xsshunts -u "https://target.com/view" -w "wordlists/common.txt" --scan get,post
```

### 8. Parameter mining & reflection probing only

```bash
xsshunts -u "https://target.com/view" -m
```

### 9. Multi-target scanning & STDIN pipelines

```bash
xsshunts -f targets.txt

cat targets.txt | xsshunts -s
cat targets.txt | xsshunts -s -m
```

### 10. Authenticated scanning (cookies & custom headers)

```bash
xsshunts -u "https://target.com/profile" -c "PHPSESSID=abc123xyz; role=admin"
xsshunts -u "https://target.com/profile" --cookie-file cookies.txt
xsshunts -u "https://target.com/api" -H "Authorization: Bearer my_jwt_token" -H "X-API-Key: secret"
```

### 11. Custom header injection targets

```bash
xsshunts -u "https://target.com" --scan header --include-header "X-Client-IP,X-Custom-Auth"
```

### 12. Crawler / spider & concurrency

```bash
xsshunts -u "https://target.com" --crawl --depth 2 -t 3
xsshunts -u "https://target.com" --crawl --depth 3 --max-urls 100 -t 5 -m
```

### 13. Update to the latest version

```bash
# Check for, download, verify and install the latest release in place
xsshunts --update
```

### 14. Scan a request exported from Burp Suite

In Burp Suite, right-click the request → **Copy to file** (or **Save item**), then:

```bash
# Scan the raw request, reusing its headers, cookies and form fields
xsshunts -r request.txt --scan all

# Read the raw request from stdin
cat request.txt | xsshunts -r - --scan all

# Force the scheme for relative request lines (default: auto-detect)
xsshunts -r request.txt --request-scheme http
```

GET and POST requests are supported. Query parameters, `application/x-www-form-urlencoded` bodies, cookies and headers are reused during testing. JSON/multipart bodies are not fuzzed (URL, cookie and header vectors are still tested).

### 15. CSP analysis & bypass

```bash
# Analyze the policy and test applicable dialog-confirmed bypasses
xsshunts -u "https://target.com/app?q=test" --scan csp

# Include CSP testing in a full audit
xsshunts -u "https://target.com/app?q=test" --scan all

# Print the complete CSP bypass technique knowledge base
xsshunts --show-csp
```

CSP analysis understands enforced and Report-Only policies from headers and `<meta http-equiv>` tags, then evaluates `script-src`/`default-src`, nonces, `'strict-dynamic'`, wildcards, `data:`, `base-uri`, `object-src`, `form-action`, Trusted Types and third-party allowlists. Active bypass payloads are only recorded when a browser dialog confirms execution.

### 16. WAF detection & bypass

```bash
# The WAF is detected automatically during the scan; documented techniques
# and dynamically generated evasion variants are then tested.
xsshunts -u "https://target.com/app?q=test" --scan waf

# Included in a full audit, plus print the WAF bypass knowledge base
xsshunts -u "https://target.com/app?q=test" --scan all
xsshunts --show-waf
```

### 17. Auto-speed

```bash
# Probe target latency first; delays are reduced automatically when safe
xsshunts -u "https://target.com/app?q=test" --auto-speed --scan all

# Combine with concurrency
xsshunts -u "https://target.com" --auto-speed -t 3 --scan get,post
```

### 18. XSSNow community payload database & custom payload files

```bash
# Use the embedded 1000+ payload database imported from XSSNow
xsshunts -u "https://target.com/?q=test" --payloads-xssnow --scan get

# Use your own payload file (one payload per line, '#' comments)
xsshunts -u "https://target.com/?q=test" --payload-file payloads.txt --scan get
cat payloads.txt | xsshunts -u "https://target.com/?q=test" --payload-file - --scan get
```

### 19. Payload generator (restriction-aware)

```bash
# Cloudflare evasion payloads for HTML context
xsshunts --generate --gen-context html --gen-waf cloudflare

# Payloads without quotes/parens, max 40 chars
xsshunts --generate --gen-context attr --gen-no-quotes --gen-no-parens --gen-maxlen 40

# Feed generated payloads straight into a scan
xsshunts --generate --gen-context html --gen-waf cloudflare --gen-count 50 > payloads.txt
xsshunts -u "https://target.com/?q=test" --payload-file payloads.txt --scan get
```

### 20. Inspect the built-in knowledge bases

```bash
xsshunts --show-payloads
xsshunts --show-params
xsshunts --show-headers
xsshunts --show-csp
xsshunts --show-waf
```

---

## Command Line Options

```
Target Options:
  -u, --url URL                   Target URL to scan
  -f, --file FILE                 Load targets from file (one URL per line)
  -r, --request FILE              Raw HTTP request from Burp Suite ('-' reads stdin)
  --request-scheme http|https     Scheme for relative raw requests (default: auto)

Browser & Engine Options:
  -b, --browser {firefox,chromium,webkit}
                                  Browser engine (default: firefox)
  --channel NAME                  Use an installed browser channel (chrome, msedge)
  --headless true|false           Run browser headless (default: true)
  --timeout MS                    Page navigation timeout in milliseconds (default: 15000)
  --delay-min MS                  Minimum request delay in ms (default: 3000)
  --delay-max MS                  Maximum request delay in ms (default: 5000)
  -t, --threads, --concurrency N  Concurrent browser workers (1-5, default: 1)
  --auto-speed                    Probe target latency first and automatically raise scan speed

Payload Generator Options:
  --generate                      Generate payloads and exit
  --gen-context CTX               Generator context: html, attr, js, url, css (default: html)
  --gen-waf NAME                  Evasion set: generic, cloudflare, akamai, aws, modsec
  --gen-maxlen N                  Maximum generated payload length
  --gen-no-quotes                 Exclude payloads containing quotes
  --gen-no-parens                 Exclude payloads containing parentheses
  --gen-no-angles                 Exclude payloads containing angle brackets
  --gen-no-slash                  Exclude payloads containing slashes
  --gen-no-semi                   Exclude payloads containing semicolons
  --gen-count N                   Number of generated payloads to print (default: 10)

Scan Scope Options:
  --scan MODULES                  get, post, path, fragment, header, csp, waf, or all (default: get,post)
  --payload-file FILE             Custom payload file, one payload per line ('-' stdin)
  --payloads-xssnow               Use the embedded XSSNow community payload set
  -w, --wordlist FILE             Custom parameter wordlist file to probe
  -m, --mining                    Parameter mining and reflection analysis only
  -p, --param PARAMS              Parameters to test (e.g. 'p:js,q:html' or 'name')
  -e, --exclude PARAMS            Parameters to skip (comma-separated)
  -d, --data POSTFIELDS           Custom POST data fields
  -c, --cookie COOKIE             Cookie string or path to cookie file
  --cookie-file FILE              Load cookies from file (Netscape, JSON, or key=value)
  -H, --header HEADER             Custom HTTP header (repeatable)
  --context CONTEXT               Default context: js, html, attr, url, dom
  --include-header HEADERS        Extra headers to attack (comma-separated)
  --exclude-header HEADERS        Headers to skip during header scan

Crawler / Spider Options:
  --crawl                         Enable internal crawler
  --depth N                       Maximum crawl depth (1-5, default: 2)
  --max-urls N                    Maximum URLs collected (1-200, default: 50)

Information Options:
  --show-payloads                 Show all built-in XSS payloads and exit
  --show-params                   Show all built-in known parameters and exit
  --show-headers                  Show all built-in target HTTP headers and exit
  --show-csp                      Show the built-in CSP bypass technique knowledge base and exit
  --show-waf                      Show the built-in WAF bypass technique knowledge base and exit

Update Options:
  --update                        Update xsshunts to the latest GitHub release and exit

Output & Reporting Options:
  -o, --output FILE               Save JSON report (relative names go to output/)
  -s, --silent                    Silent mode (banner + live payload line; only verified findings remain)
  -v, --verbose                   Verbose debugging output
  -h, --help                      Show help and exit
  --version                       Show version and exit
  --install-browsers              Download Playwright browsers and exit
```

---

## Project Layout

```
.
├── main.go                 Playwright entry point
├── cli.go                  CLI parsing, target loading, worker pool
├── appmeta/                Banner and application metadata
├── browser/                Playwright manager + dialog/navigation session
├── config/                 Built-in parameter/header knowledge bases
├── csp/                    CSP parser, policy analysis, bypass knowledge base
│                           (345 JSONP gadgets: csp/jsonp_gadgets.json)
├── crawler/                BFS spider and dedup signatures
├── detection/              Reflection, context, matrix, confidence, WAF engines
│                           (19 WAF fingerprints + per-WAF bypass KB + evasion generator)
├── logger/                 Console rendering
├── models/                 Parameters, reflections, findings, scan config
├── modules/                7 pipeline modules (mining → headers)
├── parsers/                URL/action/postdata/path helpers
├── rawrequest/             Burp/raw HTTP request parser
├── payloads/               Multi-context payload knowledge base
├── reporter/               Console summaries + JSON export
├── scanner/                Audit orchestrator
├── utils/                  URL, HTML, PoC and match helpers
├── updater/                Self-update: GitHub releases, SHA-256 verification
├── wordlists/              Embedded parameter wordlist
├── generator/              Restriction-aware payload generator
├── payloads/xssnow_payloads.json
│                           XSSNow community payload database (1000+)
├── internal/ + cmd/xsshunts-chromedp/
│                           Alternate Chromium-only engine (experimental)
└── output/                 Default report directory
```

---

## CSP Bypass Techniques

`--show-csp` prints the full built-in knowledge base: **38 techniques across 10 categories**, grouped for review. The analysis engine selects applicable techniques based on the observed policy:

**Policy absence & monitoring**
- No CSP / Report-Only CSP

**Inline & eval**
- `'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'` (hashed inline handlers)

**Nonce / strict-dynamic**
- **Nonce reuse** — reuse a nonce visible in the DOM for an injected script (works with `'strict-dynamic'`)
- `'strict-dynamic'` trusted-loader / script gadgets

**Allowlist bypass**
- Wildcards (`*`, `https:`, `http:`), wildcard subdomains + subdomain takeover/JSONP
- **AngularJS gadgets** — in-page Angular, allowlisted CDN builds, and Prototype/MooTools window-returning gadgets
- JSONP endpoints on allowlisted hosts (JSONBee)
- Abusable third-party allowlists (CloudFront, S3, Azure, Heroku, Firebase, jsDelivr, …)
- Same-origin uploads with `script-src 'self'`
- Path restriction bypass via redirects / Relative Path Overwrite
- Allowed `frame-src` host under attacker control

**Source schemes**
- `data:` and `blob:` script sources

**Directive gaps**
- Missing `base-uri` (base-tag hijacking), `object-src` (legacy plugins), `form-action` (credential theft), `frame-ancestors` (clickjacking)
- Dangling markup injection

**Injection**
- CSP policy injection (`script-src-elem` / `script-src-attr`, legacy `;_`)
- CSP header injection / response splitting

**DOM & workers**
- DOM XSS sinks not covered by CSP
- Service worker `importScripts()`
- Trusted Types weaknesses, including Report-Only deployment

**Server & browser quirks**
- PHP header stripping (max_input_vars / output buffering)
- Error page rewrite / `window.open` gadget
- Bookmarklets, legacy CVE-2020-6519, iframe `csp` restriction, CSP reporting exfiltration

**Third-party gadgets**
- Google reCAPTCHA script gadget, analytics/tracking SDK gadgets

Payloads are tested only against GET/DOM parameters and are reported solely when a real dialog fires, so CSP bypass findings are verified, not speculative.

References: [HackTricks CSP Bypass](https://book.hacktricks.wiki/en/pentesting-web/content-security-policy-csp-bypass/index.html), [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), [JSONBee](https://github.com/zigoo0/JSONBee), [PortSwigger CSP policy injection](https://portswigger.net/research/bypassing-csp-with-policy-injection), [AngularJS CDN CSP bypass](https://blog.huli.tw/2022/09/01/en/angularjs-csp-bypass-cdnjs/), [Google CSP Evaluator](https://csp-evaluator.withgoogle.com/).

---

## Payload Sources

The XSS payload set (`--show-payloads`) includes publicly disclosed vectors from X/Twitter researchers and GitHub projects:

- **Brutelogic** (Rodolfo Assis) — SMIL `animate`/`set` vectors, universal polyglot ([brutelogic.com.ar](https://brutelogic.com.ar/))
- **0xsobky** — universal `jaVasCript` polyglot (public gist)
- **Gareth Heyes / PortSwigger** — [XSS cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet), mXSS research
- **PayloadsAllTheThings** — [XSS injection payloads](https://github.com/swisskyrepo/PayloadsAllTheThings)
- **HackTricks** — [XSS & CSP payloads](https://book.hacktricks.wiki/)
- **DOMPurify mXSS advisories** — `noscript`/`style` mutation vectors
- **JSONBee** — JSONP endpoints for CSP bypass
- **XSSNow** (dr34mhacks / Sid Joshi) — [1000+ community payload database](https://github.com/dr34mhacks/XSSNow)
- **XSSNow** (dr34mhacks / Sid Joshi) — [1000+ community payload database](https://github.com/dr34mhacks/XSSNow)

Use `xsshunts --show-payloads` to list every vector.

---

## WAF Bypass Techniques

When `--scan waf` (or `all`) is enabled, xsshunts detects the WAF fingerprint during scanning and applies the documented evasion set for that product, plus dynamically generated variants of the base alert(1) vectors (case mixing, whitespace junk, JS comments, entity-encoded parens, unicode escapes, tag splitting, double URL-encoding). Payloads are injected into GET/DOM parameters and only recorded when a dialog confirms execution behind the detected WAF.

Supported fingerprints: Cloudflare, AWS WAF/CloudFront, Akamai, Imperva/Incapsula, F5 BIG-IP, Azure WAF/Front Door, Fastly (SigSci), Radware AppWall, DataDome, Kasada, HUMAN (PerimeterX), Cloudbric, Barracuda, Citrix NetScaler, FortiWeb, ModSecurity, Wordfence, Sucuri, plus generic WAFs and rate limiters.

Highlight techniques:
- SMIL timing events (`animate`/`discard`/`set`) and SMIL `href` rewriting with click
- Slash-separated `href` with case-mixed scheme (Akamai-style)
- Tag splitting (`<<script>`), junk whitespace, JS comments, entity parens, unicode identifiers
- Double URL-encoding, HTTP Parameter Pollution, oversized body inspection bypass (AWS WAF), multipart boundary confusion
- Bot-mitigation (DataDome/Kasada/PerimeterX) passes with a real Chrome browser

References: [Awesome-WAF](https://github.com/0xInfection/Awesome-WAF), [wafw00f](https://github.com/EnableSecurity/wafw00f), [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), [HackTricks](https://book.hacktricks.wiki/), [PortSwigger XSS cheat sheet](https://portswigger.net/web-security/cross-site-scripting/cheat-sheet), [WAFNinja](https://github.com/khalilbijjou/WAFNinja).

---

## How Confirmation Works

For every payload, XSSHuntS registers a browser dialog watcher, navigates (or submits a form) with the payload, then checks whether the dialog's type and message match the payload's expected canary (e.g. `alert("9")`). Only a matching dialog marks a finding as **verified XSS**. When dialog execution is impossible (e.g. event handlers that do not fire in the harness), a DOM reflection match is recorded as **potential** with a lower confidence score.

---

## Troubleshooting

### Playwright downloads are blocked (HTTP 400 / 404)

Some networks block Playwright's browser CDN. xsshunts handles this automatically:

1. **Driver fallback** — if the official Playwright driver download fails, xsshunts bootstraps the same driver from the npm registry (`playwright-core`) using the system Node.js runtime.
2. **Browser fallback** — if a Playwright browser engine cannot be downloaded or launched, xsshunts automatically uses an installed Google Chrome, Microsoft Edge, Chromium or Brave browser.

Useful controls:

```bash
xsshunts --install-browsers          # set up the driver and report usable engines
xsshunts -u "https://target.com" -b chromium --channel chrome

# Point at a specific browser binary
XSSHUNTS_BROWSER_PATH="/path/to/chrome" xsshunts -u "https://target.com"

# Cap browser startup time (milliseconds) before falling back
XSSHUNTS_LAUNCH_TIMEOUT_MS=8000 xsshunts -u "https://target.com"
```

The npm driver fallback requires Node.js and access to `registry.npmjs.org`. When no Playwright engine and no system Chromium-based browser are available, install Google Chrome or use the Node-free `xsshunts-chromedp` binary.

## Credits

- Created and maintained by [zapstiko](https://github.com/zapstiko).
- Inspired by [XSSRush](https://github.com/N45HT/XSSRush) by [N45HT](https://github.com/N45HT).
- Browser automation: [playwright-community/playwright-go](https://github.com/playwright-community/playwright-go).
- Alternate engine: [chromedp](https://github.com/chromedp/chromedp).

## License

Released under the [MIT License](LICENSE).

---

## Legal Disclaimer

> **Responsible Security Research Only:** XSSHuntS is developed strictly for authorized penetration testing, security auditing, educational purposes, and responsible vulnerability research.

> Testing targets without prior mutual written consent is illegal in most jurisdictions. The developer accepts no liability and is not responsible for any misuse, damage, or legal consequences caused by this software. Use responsibly.
