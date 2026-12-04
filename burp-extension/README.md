# XSSHuntS — Burp Suite Extension

A Burp Suite extension (Montoya API) that brings the [xsshunts](https://github.com/zapstiko/xsshunts)
XSS scanner into Burp. It combines Burp-native scanning with the dialog-verified
xsshunts engine: findings are only reported as **confirmed** when a real headless
browser fires a dialog.

Developer - Abu Raihan Biswas (zapstiko) — https://github.com/zapstiko/xsshunts

## Features

- **Suite tab ("XSSHuntS")** — scan queue, live log, findings table, JSON/CSV export.
- **Right-click integration** — send requests from Proxy history, Site map and
  **Repeater**: right-click inside a Repeater message editor and the request
  currently shown (including your manual edits) becomes the scan target:
  *Send to XSSHuntS* / *Send to XSSHuntS & Scan Now*.
- **Native active scan check** — reflection probe payloads through Burp insertion
  points (reports tentative reflection issues during Burp's own active scan).
- **Native passive scan check** —
  * missing / report-only / weak CSP (`unsafe-inline`, `unsafe-eval`, wildcards),
  * CSP allowlisting hosts with known JSONP gadgets (345 embedded endpoints),
  * WAF fingerprinting (Cloudflare, AWS WAF, Azure, F5, DataDome, ModSecurity, ...).
- **Engine-backed verification** — each queued request is written as a raw
  request file and scanned by the xsshunts Go binary
  (`-r request.txt --scan all -o report.json`), which runs a real headless
  browser with dialog-confirmation, park-after-payload stability, a 20-dialog
  storm cap, XSSNow/community payloads, auto-generated payloads, WAF detection,
  CSP/JSONP analysis and the halt-on-verified behavior of the CLI tool.
- HTTP/2 requests are normalized to HTTP/1.1 raw form for the engine
  (pseudo-headers converted, `Host` rebuilt, content-length recomputed).

## Build

```bash
cd burp-extension
./build.sh          # needs JDK 17+; deps are downloaded from Maven Central
```

Produces `xsshunts-burp-extension-1.6.1.jar` (Gson is shaded in).

## Install in Burp Suite

1. Build (or download) the extension JAR.
2. Build the xsshunts CLI binary — the extension drives it as its engine:

   ```bash
   go install github.com/zapstiko/xsshunts@latest
   # or: git clone https://github.com/zapstiko/xsshunts && cd xsshunts && go build -o xsshunts .
   ```

   The engine needs a Playwright browser (`xsshunts --install-browsers`).
3. Burp Suite → *Extensions* → *Installed* → *Add* → *Extension type: Java* →
   select `xsshunts-burp-extension-1.6.1.jar`.
4. Open the **XSSHuntS** tab, point *Engine binary* at the `xsshunts` binary
   (kept in Burp preferences), optionally switch *Scheme* / *Timeout(s)* /
   *Mining/reflection-only (-m)*.

## Usage

1. Right-click a request anywhere in Burp → *Send to XSSHuntS* (or
   *Send to XSSHuntS & Scan Now*).
2. Press **Scan Queue**. Each request is scanned by the engine with a real
   browser; progress lands in the log.
3. Findings appear in the bottom table — `DIALOG` rows are browser-confirmed
   XSS, `reflection` rows are candidates/mining output.
4. **Export JSON** / **Export CSV** write the full findings list.

## Notes

- The engine inherits your environment (`PATH`, `XSSHUNTS_CHANNEL`,
  `XSSHUNTS_BROWSER_PATH`, `XSSHUNTS_LAUNCH_TIMEOUT_MS`), so the CLI browser
  fallback rules apply.
- Full browser-verified scans are slow by design (request delays, dialog caps);
  use *Mining/reflection-only (-m)* for fast recon of reflected parameters.
- The passive/active Burp scan check is independent of the engine and is safe
  to run through Burp's normal scan workflow.

## Troubleshooting

**"The xsshunts engine binary was not found" / `Cannot run program ""`**

Burp's GUI process inherits a minimal PATH (macOS: `/usr/bin:/bin`), so a bare
`xsshunts` name often cannot be executed from inside Burp. The extension
auto-detects the binary in `~/go/bin`, `/usr/local/bin`, `/opt/homebrew/bin`,
`~/.local/bin` and every `PATH` directory at startup and before each scan, and
fills the *Engine binary* field with the absolute path. If it lives somewhere
else, set the full path manually, e.g. `/Users/you/go/bin/xsshunts`.

Install steps:

```bash
go install github.com/zapstiko/xsshunts@latest
xsshunts --install-browsers    # one-time Playwright browser setup
```

**Engine errors during scan** appear in the log with the engine's stderr tail —
missing browser drivers are the usual cause (`xsshunts --install-browsers`).
