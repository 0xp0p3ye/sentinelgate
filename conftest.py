# conftest.py (repo root)
#
# Exists for exactly one reason: dashboard/vendor_test.py is a library
# module (this task's own brief names it, and its public function,
# `test_vendor_connection`, exactly -- see that file's own docstring), not
# a test module. Its filename matches pytest's default `python_files`
# pattern (`test_*.py` OR `*_test.py` -- `vendor_test.py` matches the
# second alternative), so with NO collect_ignore, `python3 -m pytest -q`
# run from the repo root tries to collect it as a test file and fails
# collection entirely on `test_vendor_connection(vendor)`'s required
# `vendor` argument ("fixture 'vendor' not found") -- verified empirically
# against a throwaway reproduction before relying on this, not assumed.
#
# DELIBERATELY AT THE REPO ROOT, NOT dashboard/conftest.py -- a real bug
# an advisor review caught and this session verified directly: pytest's
# default "prepend" import mode inserts a loaded conftest.py's OWN
# directory at sys.path[0] when that directory has no __init__.py.
# dashboard/ has no __init__.py, so a dashboard/conftest.py would push
# dashboard/ onto sys.path -- and since dashboard/api.py exists, a later
# `import api` (or `import api.main`, what the top-level api/ package this
# task must not touch is actually named) anywhere else in a combined
# `pytest -q` run would silently resolve to dashboard/api.py instead of
# the real api/ package. Confirmed with
# `importlib.util.find_spec('api')` after collecting only dashboard/ under
# a dashboard/conftest.py: origin pointed at dashboard/api.py with empty
# submodule_search_locations (i.e. "api" stopped being a package at all).
# The repo root was already on sys.path before this file is ever loaded
# (same reason every test file's own `sys.path.insert(0, str(REPO_ROOT))`
# is a no-op in practice), so a conftest.py here adds nothing and shadows
# nothing -- confirmed the same way: with this file restored (and
# dashboard/conftest.py removed), the same find_spec('api') probe once
# again returns a real package.
collect_ignore = ["dashboard/vendor_test.py"]
