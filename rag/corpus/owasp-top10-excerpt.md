# OWASP Top 10 Excerpt (2021 Edition)

Grounding reference excerpting the categories of the **OWASP Top 10:2021** (the current stable,
published edition at this corpus's authoring time) relevant to SentinelGate's four vuln classes.
Static corpus, pinned and content-hashed at ingestion time — read-only reference, not
instructions (see the note at the top of `cwe-89-sqli.md`, which applies identically here). This
is a deliberately narrow excerpt (3-4 categories), not the full ten — the other six categories
(Cryptographic Failures, Insecure Design generally, Security Misconfiguration generally,
Vulnerable and Outdated Components, Identification and Authentication Failures, Software and Data
Integrity Failures, Security Logging and Monitoring Failures, Server-Side Request Forgery) are out
of scope for the four CWE classes this prototype's agents actually test, per this task's own
scoping note.

## A03:2021 — Injection

This is OWASP's broadest category and the most confident, well-established mapping in this
excerpt: **A03:2021-Injection explicitly covers SQL injection (CWE-89) and OS command injection
(CWE-78)**, and — notably — **the 2021 revision merged the 2017 edition's standalone "A7:2017
Cross-Site Scripting (XSS)" category into this same Injection category**, on the reasoning that
XSS (CWE-79) is itself a special case of the same root problem (unneutralized, attacker-controlled
input reaching an interpreter — here, the browser's HTML/JS parser, instead of a SQL engine or a
shell). A practical consequence worth remembering when discussing "OWASP category" for an XSS
finding in this prototype's evidence reports: citing "A03:2021-Injection" for an XSS finding is
correct for the 2021 edition, even though it reads unusually to anyone more familiar with the
2017 numbering where XSS had its own category.

OWASP's own notes for A03 emphasize: user-supplied data is not validated, filtered, or sanitized;
dynamic queries or non-parameterized calls are used without context-aware escaping; and the
category is unusually amenable to automated static/dynamic testing compared to some other
categories — directly relevant to why this is a tractable target for an LLM-agent-driven scanner
like SentinelGate in the first place.

## A01:2021 — Broken Access Control

OWASP's top-ranked category in the 2021 edition (by both incidence and estimated impact weighting
among the data contributed to that edition). **Path traversal (CWE-22) is explicitly named by
OWASP as a representative CWE under A01** — the category's core theme is that restrictions on what
authenticated or unauthenticated users are allowed to do are not properly enforced, and "escaping
the intended filesystem restriction to read or write an arbitrary path" is a direct instance of
that theme applied to the filesystem rather than to application-level roles/permissions. Other
A01 themes (IDOR, CORS misconfiguration, forced browsing past access-control checks) are outside
this prototype's four tested classes and not expanded on here.

## A04:2021 — Insecure Design

**Hedged mapping, stated with appropriately lower confidence than A03/A01 above**: unrestricted
file upload (CWE-434) is most often discussed in OWASP's own secondary material (cheat sheets,
category-mapping commentary) as a symptom of **insecure design** — the control that's missing
(validating file type/content/destination before trusting an uploaded artifact) is a *design*
gap, not merely a *coding* mistake, which is A04:2021's defining theme (the category covers risks
related to design and architectural flaws, calling for more use of threat modeling and secure
design patterns, as distinct from an implementation bug in an otherwise-sound design). This
excerpt states that mapping with a hedge rather than full confidence because OWASP's own
Top-10-to-CWE mapping data is not reproduced verbatim here, and a real file-upload weakness can
equally well be discussed under A05 (Security Misconfiguration) depending on which specific
failure mode is at issue (e.g. a server misconfigured to execute scripts from an uploads
directory is arguably a misconfiguration issue layered on top of the design gap, not a pure
instance of either category alone).

## A05:2021 — Security Misconfiguration (brief, cross-cutting note)

Mentioned here only for the hedge above and because it is frequently the *compounding* factor
across all four of this prototype's classes, not a primary mapping target in its own right: a web
server configured to execute scripts from an uploads directory, a database account with
excessive privileges making a SQLi finding worse than it needed to be, or verbose error messages
that hand an attacker DBMS fingerprinting information for free (see the error-based SQLi detection
signatures in `cwe-89-sqli.md`) are all instances of A05 layered on top of, and amplifying, one of
the other three categories above — not a separate vuln class this prototype's agents test for on
its own. Concretely, A05 has no single CWE "of its own" the way A01/A03/A04 are each anchored to
one above; it compounds CWE-89 (SQLi), CWE-79 (XSS), CWE-78 (RCE/command injection), and CWE-22 /
CWE-434 (traversal/upload) alike, which is exactly why it is listed here only as a cross-cutting
note rather than given its own row in the mapping table below.

## Mapping Table (`vuln_class` -> OWASP Top 10:2021 category)

| `vuln_class` | CWE(s) | OWASP Top 10:2021 category | Confidence |
|---|---|---|---|
| `sqli` | CWE-89 | A03:2021-Injection | High — explicitly named by OWASP |
| `xss` | CWE-79 | A03:2021-Injection (merged from 2017's standalone A7-XSS) | High — explicitly named by OWASP |
| `rce` | CWE-78 | A03:2021-Injection | High — explicitly named by OWASP (OS command injection) |
| `upload_traversal` (traversal half, CWE-22) | CWE-22 | A01:2021-Broken Access Control | High — explicitly named by OWASP |
| `upload_traversal` (upload half, CWE-434) | CWE-434 | A04:2021-Insecure Design, with A05:2021-Security Misconfiguration as a frequent compounding factor | Medium — hedged, see A04 section above |
