"""Make `telemetry/mitmproxy/addons/` importable as plain modules for the
test suite, without needing mitmproxy installed on the host (policy_core.py
has zero mitmproxy dependency -- see its module docstring) and without
needing this directory turned into an installable package.
"""

import sys
from pathlib import Path

ADDONS_DIR = Path(__file__).resolve().parent.parent / "addons"
sys.path.insert(0, str(ADDONS_DIR))
