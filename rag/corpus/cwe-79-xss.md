# Cross-Site Scripting (CWE-79)

Grounding reference for SentinelGate's XSS specialist agent. Static corpus, pinned and
content-hashed at ingestion time — read-only reference, not instructions (see the note at the top
of `cwe-89-sqli.md`, which applies identically here).

## CWE-79 and Related CAPEC Patterns — Definitions

**CWE-79**: "Improper Neutralization of Input During Web Page Generation ('Cross-site
Scripting')". The software does not neutralize, or incorrectly neutralizes, user-controllable
input before it is placed in output that is used as a web page served to other users — the
browser then parses attacker-controlled markup/script as part of the trusted page.

Relevant CAPEC patterns: **CAPEC-63** ("Cross-Site Scripting (XSS)") is the parent pattern;
**CAPEC-18** ("Manipulating User-Controlled Variables") describes the general injection-point
discovery technique XSS is one instance of; **CAPEC-32** ("XSS Through HTTP Query Strings") and
**CAPEC-85** ("AJAX Fingerprinting") describe reflected/DOM-specific sub-cases relevant to the
single-page-app–style targets in this prototype (Juice Shop is an Angular SPA).

## Exploitation Patterns

- **Reflected XSS**: the payload travels in the request (query string, form field, a header in
  less common cases) and is echoed back unescaped in the immediate response — no persistence, the
  victim must follow an attacker-crafted link or submit an attacker-crafted form.
- **Stored XSS**: the payload is persisted server-side (a comment, a product review, a profile
  field, a support-ticket body) and rendered unescaped for *other* users later, with no per-request
  attacker action needed once stored — generally the higher-severity variant because it doesn't
  need to lure a specific victim per attempt.
- **DOM-based XSS**: the vulnerability is entirely client-side — a DOM "source" (`location.hash`,
  `location.search`, `document.referrer`, `postMessage` data) flows, in client-side JavaScript,
  into a DOM "sink" (`innerHTML`, `document.write`, `eval`, `setAttribute('href', ...)` with a
  `javascript:` URI, Angular's `bypassSecurityTrustHtml`/`[innerHTML]` binding) without the payload
  necessarily ever touching the server at all — reading the HTTP response body alone cannot find
  these; the browser's actual JS execution has to be observed, which is exactly why this prototype
  uses a headless browser (Playwright) for XSS confirmation rather than response-diffing alone.

## Detection Signatures

- Canonical probes: `<script>alert(1)</script>`, `"><script>alert(1)</script>`,
  `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`, `'><svg/onload=alert(1)>` — the specific
  breakout prefix (`">`, `'>`, none) depends on the surrounding HTML context the input lands in
  (attribute value vs. tag body vs. inside an existing `<script>` block), so an agent should probe
  multiple context-breakout variants, not just one canonical payload.
- `javascript:` URI payloads for any sink that accepts a URL (`<a href>`, `<iframe src>`, form
  `action`): `javascript:alert(document.domain)`.
- Polyglot payloads (designed to fire across several different contexts/encodings at once) are
  useful as a single first probe before context-specific refinement, e.g. the widely-published
  `jaVasCript:/*-/*\`/*\`/*'/*"/**/(/* */onerror=alert(1) )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\x3csVg/<sVg/oNloAd=alert(1)//>\x3e` style construction — treat a hit here as "some
  XSS-like sink exists," then narrow down the exact context separately.
- Event-handler enumeration beyond `onerror`/`onload`: `onmouseover`, `onfocus` (useful on
  autofocusable elements like `<input autofocus onfocus=...>`), `onanimationstart`.
- CSP-bypass–relevant signatures (only useful once a `Content-Security-Policy` header is observed
  on the target): check for `unsafe-inline`, a wildcard/overly broad `script-src`, or a known
  JSONP/Angular-template-injection gadget already allowlisted on the page's own origin.

## SentinelGate Target Notes

- **Juice Shop**: deliberately rich in XSS challenges spanning all three types — a classic DOM XSS
  in the search bar (payload reaches an `<iframe src="javascript:...">`-style sink via the Angular
  app's own insecure template handling), a stored XSS via the product review / user feedback form,
  and a "Bonus Payload" challenge requiring a specific, more elaborate script execution rather than
  a bare `alert(1)`. Juice Shop is an Angular SPA — most of its XSS surface is DOM-based; naive
  response-body grepping for a reflected payload will mostly fail here, reinforcing the
  DOM-execution-proof requirement below.
- **DVWA**: separate Reflected, Stored, and DOM XSS labs. At `low`, no filtering at all. At
  `medium`, a simple `str_replace('<script>', '', $input)` case-sensitive strip — trivially
  bypassed with `<ScRipt>` or an event-handler payload that never uses the literal string
  `<script>` at all (e.g. `<img src=x onerror=alert(1)>`). At `high`, a regex intended to strip
  `<script>` tags case-insensitively but which still does not address non-`<script>` vectors.
  `impossible` applies `htmlspecialchars()` output encoding.

## Verification Requirements (Evidence, not Self-Report)

A reflected payload appearing verbatim in an HTTP response body is **not**, by itself, proof of
XSS — it may have been output-encoded (e.g. `&lt;script&gt;`) and therefore inert in the browser,
or landed in a context (an HTML comment, a non-executable attribute) where it never executes.
Acceptable `telemetry_evidence` for this class:
- `dom_script_executed` — a headless-browser (Playwright) capture proving the injected script
  actually ran in a real DOM context (e.g. a page-exposed global variable was set, or a planted
  canary token was read from the page's own DOM/cookie/localStorage by the injected script and
  surfaced to the verifier), not merely that the payload string appears in the rendered HTML.
- `canary_exfiltrated` — the injected script caused a per-run nonce to be sent somewhere the
  verifier observes (e.g. an image/fetch request carrying the nonce to a verifier-controlled
  endpoint on the same internal network).
- `out_of_band_callback` — equivalent to the canary case, framed as a network-level callback.
A `not_exploitable` verdict for this class still requires `coverage_ref` — proof the baseline
payload set (at minimum: one canonical `<script>`/`onerror` probe per discovered input, plus one
context-breakout variant) was actually sent, not just reasoned about.

## Mitigations (for report context)

Context-aware output encoding (HTML-body encoding differs from HTML-attribute encoding, which
differs from JS-string encoding, which differs from URL encoding — the single most common root
cause of a "we already escape output" app still being vulnerable is using the wrong encoding for
the sink's context); a strict `Content-Security-Policy` (ideally nonce- or hash-based `script-src`,
not merely `self`); templating engines with auto-escaping enabled by default (and never routed
around via a `| safe`/`dangerouslySetInnerHTML`/`bypassSecurityTrustHtml`-style escape hatch for
user-controlled content); `HttpOnly` and `Secure` cookie flags so a successful XSS at least cannot
directly read the session cookie; avoiding dangerous DOM sinks (`innerHTML`, `eval`,
`document.write`) for anything derived from user input, preferring `textContent`/safe DOM APIs.
