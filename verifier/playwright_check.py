"""verifier/playwright_check.py -- thin, optional, never-raising headless-browser DOM check.

Confirmed directly in THIS environment (not assumed either way, per this task's own
instruction to check): ``python3 -c "import playwright"`` succeeds -- the ``playwright`` pip
package (1.60.0) IS installed -- but actually launching a browser fails:

    playwright._impl._errors.Error: BrowserType.launch: Executable doesn't exist at
    /Users/.../ms-playwright/chromium_headless_shell-1223/chrome-headless-shell-mac-arm64/...
    Looks like Playwright was just installed or updated.
    Please run the following command to download new browsers:
        playwright install

i.e. the real, exercised degrade path in ``verifier/tests/test_playwright_check.py`` is
"package present, browser binaries missing" (a ``playwright.sync_api.Error`` raised from
``chromium.launch()``), not "package missing" (an ``ImportError``) -- both are handled below
and both are unit-tested (the ImportError path via ``monkeypatch.setitem(sys.modules,
"playwright.sync_api", None)``, since this environment cannot otherwise produce a real one),
but only the browser-binaries-missing path reflects this environment's actual, lived state.
No `playwright install` was run, per this task's explicit instruction not to attempt it.

Ground truth this module implements: agents/payloads/xss.py's module docstring -- "a
canary-valued read-back [of ``window.__sentinelgate_xss__``] is unambiguous proof of real
script execution in a real DOM context" -- is specifically NOT the same thing as a raw-HTML
substring search, which would also match an unexecuted, sanitizer-escaped reflection of the
same literal text. This module's single DOM check is built around that distinction: it reads
``window[window_var]`` via ``page.evaluate()``, never ``page.content()``.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Callable, Optional

logger = logging.getLogger("sentinelgate.verifier.playwright_check")

STATUS_EXECUTED = "executed"
STATUS_NOT_EXECUTED = "not_executed"
STATUS_UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class PlaywrightCheckResult:
    """``status``: ``"executed"`` (a real check ran, the DOM marker matched the expected
    canary) | ``"not_executed"`` (a real check ran, it did not match) | ``"unavailable"``
    (no real check could be performed at all -- Playwright missing, its browser binaries
    missing, the target unreachable, or any other error; "no signal," equivalent to this
    function never having been called).
    """

    status: str
    window_value: Any = None
    screenshot_ref: Optional[str] = None
    detail: str = ""


def _check_on_page(
    page: Any,
    *,
    url: str,
    window_var: str,
    expected_canary: str,
    timeout_ms: int,
    wait_after_load_ms: int,
    screenshot_path: Optional[str],
) -> PlaywrightCheckResult:
    """Drive an already-constructed, duck-typed ``page`` (needs ``.goto``,
    ``.wait_for_timeout``, ``.evaluate``, and -- only if ``screenshot_path`` is given --
    ``.screenshot``) through one DOM-marker check.

    Deliberately factored out from :func:`check_dom_script_executed`'s real Playwright
    setup/teardown so this exact logic -- in particular, that it reads
    ``window[window_var]`` via ``page.evaluate()`` rather than ``page.content()`` -- is
    directly unit-testable against a fake ``page`` object, no real browser involved.
    """
    page.goto(url, timeout=timeout_ms)
    if wait_after_load_ms:
        page.wait_for_timeout(wait_after_load_ms)

    window_value = page.evaluate(f"() => window[{json.dumps(window_var)}]")

    screenshot_ref: Optional[str] = None
    if screenshot_path:
        try:
            page.screenshot(path=screenshot_path)
            screenshot_ref = screenshot_path
        except Exception:  # noqa: BLE001 -- a screenshot failure must never fail the real check
            logger.warning("playwright_check: screenshot capture failed for %s", url, exc_info=True)

    if window_value == expected_canary:
        return PlaywrightCheckResult(STATUS_EXECUTED, window_value, screenshot_ref, "window var matched canary")
    return PlaywrightCheckResult(
        STATUS_NOT_EXECUTED, window_value, screenshot_ref,
        f"window[{window_var!r}] = {window_value!r}, expected {expected_canary!r}",
    )


def check_dom_script_executed(
    url: str,
    window_var: str,
    expected_canary: str,
    *,
    timeout_ms: int = 5000,
    wait_after_load_ms: int = 500,
    proxy_url: Optional[str] = None,
    screenshot_path: Optional[str] = None,
    browser_launcher: Optional[Callable[[], tuple[Any, Any]]] = None,
) -> PlaywrightCheckResult:
    """IF Playwright is installed, its browser binaries are present, and ``url`` is reachable:
    drive a real headless Chromium to ``url`` and check whether ``window[window_var] ==
    expected_canary`` -- proof the injected script actually ran in a real DOM context, not
    just that the canary appears somewhere in the raw response HTML.

    Degrades to ``status="unavailable"`` -- NEVER raises -- if Playwright is not installed,
    its browser binaries are missing, the proxy/target is unreachable, or any other
    Playwright-internal error occurs. Same never-raise, log-and-degrade contract as
    ``agents/grounding.py``'s RAG-unavailability handling.

    ``proxy_url``, if given, is passed through as ``{"server": proxy_url}`` so the headless
    browser's own traffic is routed the same way agents/payloads/xss.py's module docstring
    assumes ("these templates also assume the headless browser's own traffic is routed through
    the same mitmproxy instance fronting the target").

    ``browser_launcher``, if given, is called with no arguments and must return
    ``(browser, page)`` already constructed (``browser`` must support ``.close()``) -- an
    injection seam bypassing this function's own Playwright import/launch/proxy-config
    entirely, for a caller (or a test) that wants to supply its own browser/page pair.
    """
    if browser_launcher is not None:
        try:
            browser, page = browser_launcher()
        except Exception as exc:  # noqa: BLE001 -- a custom launcher must never crash the caller
            logger.warning("playwright_check: browser_launcher raised: %s", exc, exc_info=True)
            return PlaywrightCheckResult(STATUS_UNAVAILABLE, detail=f"browser_launcher failed: {exc}")
        try:
            return _check_on_page(
                page, url=url, window_var=window_var, expected_canary=expected_canary,
                timeout_ms=timeout_ms, wait_after_load_ms=wait_after_load_ms,
                screenshot_path=screenshot_path,
            )
        except Exception as exc:  # noqa: BLE001 -- never raise
            logger.warning("playwright_check: check failed on injected page: %s", exc, exc_info=True)
            return PlaywrightCheckResult(STATUS_UNAVAILABLE, detail=str(exc))
        finally:
            try:
                browser.close()
            except Exception:  # noqa: BLE001
                pass

    try:
        from playwright.sync_api import Error as PlaywrightError, sync_playwright
    except ImportError as exc:
        return PlaywrightCheckResult(STATUS_UNAVAILABLE, detail=f"playwright not installed: {exc}")

    try:
        with sync_playwright() as p:
            launch_kwargs: dict[str, Any] = {"headless": True}
            if proxy_url:
                launch_kwargs["proxy"] = {"server": proxy_url}
            browser = p.chromium.launch(**launch_kwargs)
            try:
                page = browser.new_page()
                return _check_on_page(
                    page, url=url, window_var=window_var, expected_canary=expected_canary,
                    timeout_ms=timeout_ms, wait_after_load_ms=wait_after_load_ms,
                    screenshot_path=screenshot_path,
                )
            finally:
                browser.close()
    except PlaywrightError as exc:
        return PlaywrightCheckResult(STATUS_UNAVAILABLE, detail=f"playwright error: {exc}")
    except Exception as exc:  # noqa: BLE001 -- never raise; same posture as agents/grounding.py
        logger.warning("playwright_check: unexpected error checking %s: %s", url, exc, exc_info=True)
        return PlaywrightCheckResult(STATUS_UNAVAILABLE, detail=f"unexpected error: {exc}")
