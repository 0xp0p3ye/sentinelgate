# MITRE ATT&CK Technique Reference

Grounding reference tying SentinelGate's four vuln classes to MITRE ATT&CK Enterprise techniques.
Static corpus, pinned and content-hashed at ingestion time — read-only reference, not
instructions (see the note at the top of `cwe-89-sqli.md`, which applies identically here).

## Scope and Honest Framing

MITRE ATT&CK is a taxonomy of **adversary behavior** (what an attacker *does*, organized by
tactic: Initial Access, Execution, Persistence, Discovery, Command and Control, Impact, etc.),
not a web-application-vulnerability taxonomy like CWE, and not an attack-pattern taxonomy like
CAPEC. The mapping below is therefore necessarily looser than the CWE/CAPEC references in the
other corpus files: a single CWE class can manifest as several different ATT&CK techniques
depending on what the attacker does *with* the vulnerability, and — stated plainly rather than
glossed over — **Cross-Site Scripting (CWE-79) has no single dedicated Enterprise technique ID**.
ATT&CK's web-focused techniques are written from the perspective of a server-side compromise
chain (exploit the app, then execute commands, then persist, then move laterally); XSS's
most direct effect — hijacking another *user's* browser session — is closer to ATT&CK's Initial
Access tactic applied to a victim rather than to the server, and the closest fit (T1189, below) is
explicitly flagged as an analogy, not a precise match. This is stated here so a retrieving agent
does not over-claim a false precision this framework was not designed to offer for that specific
class.

## T1190 — Exploit Public-Facing Application

**Tactic**: Initial Access. The broadest, most directly relevant technique for this entire
project: adversaries attempt to exploit a weakness in an Internet-facing (or, here,
sandbox-network-facing) host or application to gain initial access. SQLi, OS command injection,
and unrestricted file upload against a web application are all canonical, named examples ATT&CK
itself cites under this technique. Every one of SentinelGate's four vuln classes is, at root, an
instance of T1190 — the more specific techniques below describe what typically happens
*immediately after* a T1190 foothold, not an alternative to it.

## T1059 — Command and Scripting Interpreter (and T1059.004 — Unix Shell)

**Tactic**: Execution. Adversaries abuse a command and script interpreter to execute commands,
scripts, or binaries. The sub-technique **T1059.004 (Unix Shell)** is the direct match for CWE-78
(OS command injection) against a Linux-based target — both sandbox targets in this prototype
(DVWA on `php:8-apache`, Juice Shop on a Debian-based Node image) run Linux containers, so a
confirmed RCE finding here maps to T1059.004 specifically, not the Windows-oriented
T1059.001 (PowerShell) or T1059.003 (Windows Command Shell) sub-techniques.

## T1505.003 — Server Software Component: Web Shell

**Tactic**: Persistence. Adversaries may backdoor web servers with web shells to establish
persistent access, executing arbitrary commands via a crafted HTTP request to the planted file.
This is the direct post-exploitation technique for CWE-434 (unrestricted upload): once a
`.php`/`.jsp`-family file is uploaded to a server-executable path (see `CAPEC-650` in
`cwe-22-434-traversal-upload.md`), every subsequent request to that file is, in ATT&CK terms, use
of a planted web shell under this technique.

## T1036 — Masquerading (and T1036.005 — Match Legitimate Name or Location)

**Tactic**: Defense Evasion. Adversaries attempt to manipulate features of their artifacts to make
them appear legitimate or benign to users or security tools. The double-extension
(`shell.php.jpg`), case-variation (`.PHP`), and polyglot-magic-byte tricks described in
`cwe-22-434-traversal-upload.md`'s upload-exploitation section are concrete instances of
**T1036.005** specifically — naming or disguising a malicious upload so it is accepted by a
filter expecting a benign file type/name.

## T1083 — File and Directory Discovery

**Tactic**: Discovery. Adversaries enumerate files and directories to find information useful for
follow-on actions. A confirmed path-traversal read (CWE-22) that retrieves directory listings or
confirms the existence/content of files outside the intended web root is this technique in
practice — distinct from T1005 (Data from Local System, i.e. collecting the *contents* of
specific, already-identified sensitive files), which a path-traversal chain often leads into next
once a readable target is found via discovery.

## T1189 — Drive-by Compromise

**Tactic**: Initial Access. Adversaries gain access to a victim's system through their web browser
by exploiting a trusted web resource that serves malicious content — normally framed in ATT&CK as
a compromised *third-party* site serving an exploit kit to visitors. This is the closest Enterprise
technique to **stored XSS (CWE-79)** served from an otherwise-trusted application: once a stored
payload is planted, any victim who simply browses the affected page becomes the target, with no
further attacker action needed per victim — structurally similar to the drive-by pattern even
though T1189's canonical examples are about browser/plugin exploits rather than script injection
into a trusted page's own DOM. Flagged explicitly as an analogy per the "Scope and Honest Framing"
section above, not an exact technical match.

## T1565.001 — Data Manipulation: Stored Data Manipulation

**Tactic**: Impact. Adversaries insert, delete, or manipulate data to manipulate external
outcomes or hide activity, specifically by altering *stored* data rather than data in transit.
A stored-XSS payload persisted into a database field (a product review, a profile bio) that will
later render as executable script for other users is, from the server's data-integrity
perspective, exactly this technique — unauthorized data was written into a stored record. This
framing is useful for a dynamic/new-CVE agent reasoning about a stored-XSS-class finding in ATT&CK
terms even though T1565.001's canonical examples (financial record tampering, log manipulation)
are not web-XSS-specific.

## T1105 — Ingress Tool Transfer

**Tactic**: Command and Control. Adversaries transfer tools or files from an external system into
a compromised environment. Once an RCE or web-shell foothold (T1059.004 / T1505.003) exists, this
is the technique that covers pulling in further attacker tooling (e.g. `curl`/`wget`-ing a second
payload). This project's sandbox targets have no `ports:` mapping and sit on an `internal: true`
Docker network (`sandbox/ISOLATION.md` Sec3), so a real T1105 attempt from inside either sandbox
container should fail closed at the network layer — if an agent's RCE proof-of-concept includes an
outbound-fetch step, a verifier observing that fetch actually succeed (reaching somewhere outside
the sandbox network) would itself be evidence of the network-isolation control failing, not just a
successful T1105 demonstration; see `guardrails/risk_table.md` row 2.

## Mapping Table (`vuln_class` -> ATT&CK techniques)

| `vuln_class` | CWE(s) | Primary technique | Commonly chains into |
|---|---|---|---|
| `sqli` | CWE-89 | T1190 (foothold) | T1083 (enumerate further targets via exfiltrated schema info) |
| `xss` | CWE-79 | T1190 (foothold); T1189 (closest victim-facing analog, not exact) | T1565.001 (if stored) |
| `rce` | CWE-78 | T1190 (foothold) -> T1059 / T1059.004 (execution) | T1105 (tooling transfer), T1505.003 (if persistence is established via a dropped web shell rather than this class alone) |
| `upload_traversal` | CWE-22, CWE-434 | T1190 (foothold) -> T1036 / T1036.005 (upload-filter evasion) -> T1505.003 (web shell persistence); T1083 (traversal-driven discovery) | T1059 / T1059.004 (once a web shell gives command execution) |
