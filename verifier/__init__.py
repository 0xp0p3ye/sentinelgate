"""verifier -- turns "an agent tried something" into a real, telemetry-backed Finding.

This package is the implementation of guardrails/POLICY.md Sec0's one non-negotiable
invariant: "A verdict is never derived from an agent's own self-report." It reads
independently-collected telemetry (the mitmproxy flow log, filesystem canary reads, and
optionally a real headless-browser DOM check) and runs each vuln class's own curated
``agents.payloads`` ``SuccessCriteria.evaluate()`` against it -- never against anything an
``agents.base.ExploitAgent`` self-reported.

Modules:
  - ``flow_log``        -- parse/filter the mitmproxy JSONL flow log; prove (or disprove)
                            coverage (guardrails/POLICY.md Sec0/Sec2.5).
  - ``canary``          -- build the ``observation`` dict shape
                            ``agents.payloads._shared.SuccessCriteria.evaluate()`` expects,
                            from whichever telemetry sources are actually available.
  - ``playwright_check`` -- a thin, optional, never-raising headless-browser DOM check.
  - ``verify``           -- orchestrates the above into one schema-valid
                            ``api/evidence_report.schema.json`` ``Finding`` per vuln class.

See each module's own docstring for what was verified, how, and what could not be verified
without the live stack (no Docker containers, no Postgres, no Qdrant, no Ollama models, and
no Playwright browser binaries were available in the environment this was built in -- see
``verifier/tests/`` and this task's final response for specifics).
"""
from __future__ import annotations

__all__ = ["flow_log", "canary", "playwright_check", "verify"]
