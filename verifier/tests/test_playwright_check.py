"""Tests for verifier/playwright_check.py.

Two genuinely distinct degrade paths are covered, and this file says which one reflects
reality in the environment this was built in:

  - **Browser binaries missing (REAL, exercised against the actual installed `playwright`
    package, no mocking of the import):** confirmed empirically before writing this module --
    `python3 -c "import playwright"` succeeds (`playwright` 1.60.0 IS pip-installed), but
    `chromium.launch()` raises `playwright.sync_api.Error`:
    "Executable doesn't exist at .../ms-playwright/chromium_headless_shell-1223/... Please run
    the following command to download new browsers: playwright install" -- this task did NOT
    run `playwright install` (not instructed to, no need to actually drive a browser here).
    ``test_check_dom_script_executed_degrades_when_browser_binaries_missing`` below calls the
    real, unmocked function and asserts on this exact, real condition.
  - **Package not installed at all (SIMULATED):** this environment does not actually lack the
    package, so this path is exercised via `monkeypatch.setitem(sys.modules,
    "playwright.sync_api", None)`, the standard way to force a deferred `import` statement to
    raise `ImportError` without physically uninstalling anything.

Run: python3 -m pytest verifier/tests/test_playwright_check.py -v
"""
from __future__ import annotations

import sys

from verifier import playwright_check as pc


class FakePage:
    """Duck-typed stand-in for a real Playwright ``Page`` -- records every call it receives
    and returns scripted values, with NO real browser involved. Deliberately has no
    ``.content()`` method at all: if ``_check_on_page`` ever called that instead of
    ``.evaluate()``, this fake would raise ``AttributeError``, which these tests would see as
    a hard failure -- proving the real implementation reads the DOM via ``evaluate()``.
    """

    def __init__(self, window_value, *, raise_on_goto: Exception | None = None):
        self._window_value = window_value
        self._raise_on_goto = raise_on_goto
        self.goto_calls: list[tuple[str, int]] = []
        self.evaluate_calls: list[str] = []
        self.wait_calls: list[int] = []
        self.screenshot_calls: list[str] = []

    def goto(self, url, timeout=None):
        if self._raise_on_goto:
            raise self._raise_on_goto
        self.goto_calls.append((url, timeout))

    def wait_for_timeout(self, ms):
        self.wait_calls.append(ms)

    def evaluate(self, script):
        self.evaluate_calls.append(script)
        return self._window_value

    def screenshot(self, path):
        self.screenshot_calls.append(path)


class FakeBrowser:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


# ---------------------------------------------------------------------------
# _check_on_page -- the pure, injectable core logic
# ---------------------------------------------------------------------------


def test_check_on_page_executed_reads_window_var_via_evaluate_not_content():
    page = FakePage(window_value="sgcanary-7777777777777777")

    result = pc._check_on_page(
        page, url="http://dvwa:80/vulnerabilities/xss_r/", window_var="__sentinelgate_xss__",
        expected_canary="sgcanary-7777777777777777", timeout_ms=5000, wait_after_load_ms=250,
        screenshot_path=None,
    )

    assert result.status == "executed"
    assert result.window_value == "sgcanary-7777777777777777"
    assert page.goto_calls == [("http://dvwa:80/vulnerabilities/xss_r/", 5000)]
    assert page.wait_calls == [250]
    assert len(page.evaluate_calls) == 1
    assert "__sentinelgate_xss__" in page.evaluate_calls[0]
    assert "window[" in page.evaluate_calls[0]


def test_check_on_page_not_executed_when_window_var_does_not_match():
    page = FakePage(window_value=None)

    result = pc._check_on_page(
        page, url="http://dvwa:80/x", window_var="__sentinelgate_xss__", expected_canary="sgcanary-8",
        timeout_ms=1000, wait_after_load_ms=0, screenshot_path=None,
    )

    assert result.status == "not_executed"
    assert result.window_value is None


def test_check_on_page_captures_screenshot_when_requested(tmp_path):
    page = FakePage(window_value="sgcanary-9")
    screenshot_path = str(tmp_path / "shot.png")

    result = pc._check_on_page(
        page, url="http://dvwa:80/x", window_var="m", expected_canary="sgcanary-9",
        timeout_ms=1000, wait_after_load_ms=0, screenshot_path=screenshot_path,
    )

    assert result.screenshot_ref == screenshot_path
    assert page.screenshot_calls == [screenshot_path]


def test_check_on_page_wait_for_timeout_skipped_when_zero():
    page = FakePage(window_value="x")

    pc._check_on_page(
        page, url="u", window_var="m", expected_canary="x",
        timeout_ms=1000, wait_after_load_ms=0, screenshot_path=None,
    )

    assert page.wait_calls == []


# ---------------------------------------------------------------------------
# check_dom_script_executed via browser_launcher injection (no real Playwright involved)
# ---------------------------------------------------------------------------


def test_check_dom_script_executed_with_injected_browser_launcher_executed():
    page = FakePage(window_value="sgcanary-aaaa")
    browser = FakeBrowser()

    result = pc.check_dom_script_executed(
        "http://dvwa:80/x", "__sentinelgate_xss__", "sgcanary-aaaa",
        browser_launcher=lambda: (browser, page),
    )

    assert result.status == "executed"
    assert browser.closed is True  # always closed, even on success


def test_check_dom_script_executed_browser_launcher_raising_degrades_to_unavailable():
    def failing_launcher():
        raise RuntimeError("no display available")

    result = pc.check_dom_script_executed(
        "http://dvwa:80/x", "m", "c", browser_launcher=failing_launcher,
    )

    assert result.status == "unavailable"
    assert "no display available" in result.detail


def test_check_dom_script_executed_page_error_degrades_to_unavailable_and_still_closes_browser():
    page = FakePage(window_value="irrelevant", raise_on_goto=RuntimeError("navigation timed out"))
    browser = FakeBrowser()

    result = pc.check_dom_script_executed(
        "http://unreachable/x", "m", "c", browser_launcher=lambda: (browser, page),
    )

    assert result.status == "unavailable"
    assert browser.closed is True


# ---------------------------------------------------------------------------
# The real degrade paths (see module docstring for which one is this environment's reality)
# ---------------------------------------------------------------------------


def test_check_dom_script_executed_degrades_when_browser_binaries_missing():
    """REAL, unmocked call -- confirmed to hit this environment's actual, lived condition:
    `playwright` is pip-installed but its browser executables were never downloaded."""
    result = pc.check_dom_script_executed(
        "http://example.invalid/", "__sentinelgate_xss__", "sgcanary-whatever",
    )

    assert result.status == "unavailable"
    assert result.detail  # non-empty -- some diagnostic was captured, not silently swallowed


def test_check_dom_script_executed_degrades_on_import_error(monkeypatch):
    """SIMULATED -- this environment does have the `playwright` package installed, so this
    path is forced via sys.modules, the standard trick for testing a deferred import's
    ImportError branch without physically uninstalling anything."""
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)

    result = pc.check_dom_script_executed(
        "http://example.invalid/", "m", "c",
    )

    assert result.status == "unavailable"
    assert "not installed" in result.detail
