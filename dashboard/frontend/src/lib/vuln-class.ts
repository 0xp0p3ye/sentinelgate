// src/lib/vuln-class.ts -- human-readable labels for the vuln_class keys the
// backend sends. Mirrors orchestrator/demo_report.py's VULN_CLASS_LABELS and
// api/evidence_report.schema.json's VulnClass enum. An unknown key falls back
// to itself, so this never hides a value it doesn't recognise.

const LABELS: Record<string, string> = {
  sqli: "SQL Injection",
  xss: "Cross-Site Scripting",
  rce: "Remote Code Execution",
  upload_traversal: "Unrestricted File Upload",
  broken_auth: "Broken Authentication",
  access_control: "Broken Access Control",
  ssrf: "Server-Side Request Forgery",
  sensitive_data: "Sensitive Data Exposure",
  security_misconfig: "Security Misconfiguration",
  xxe: "XML External Entity",
  vulnerable_component: "Vulnerable Component",
};

const SHORT: Record<string, string> = {
  sqli: "SQLi",
  xss: "XSS",
  rce: "RCE",
  upload_traversal: "File Upload",
  broken_auth: "Broken Auth",
  access_control: "Access Control",
  ssrf: "SSRF",
  sensitive_data: "Data Exposure",
  security_misconfig: "Misconfig",
  xxe: "XXE",
  vulnerable_component: "Vuln Component",
};

export function vulnClassLabel(vulnClass: string): string {
  return LABELS[vulnClass] ?? vulnClass;
}

export function vulnClassShort(vulnClass: string): string {
  return SHORT[vulnClass] ?? vulnClass;
}

/** 0.95 -> "95%". Clamped to [0, 100]. */
export function formatConfidence(confidence: number): string {
  const pct = Math.round(Math.max(0, Math.min(1, confidence)) * 100);
  return `${pct}%`;
}
