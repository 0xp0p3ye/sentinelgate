"""verifier/tests -- not itself a test module; makes verifier/tests a package so pytest's
rootdir-climb import mode (every ancestor package here has its own __init__.py) resolves
``verifier`` and its siblings (``agents``, ``guardrails``, ...) the same way the rest of this
repo's test suites already do.
"""
