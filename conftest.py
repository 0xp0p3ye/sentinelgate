# conftest.py (repo root)
#
# dashboard/vendor_test.py is a library module, not a test module, but its
# filename matches pytest's default `*_test.py` pattern. Without this
# collect_ignore, pytest collects `test_vendor_connection(vendor)` as a test
# and errors with "fixture 'vendor' not found".
#
# This must stay at the repo root, not in dashboard/. pytest's default
# "prepend" import mode puts a conftest.py's own directory at sys.path[0]
# when that directory has no __init__.py, so a dashboard/conftest.py would
# make `import api` resolve to dashboard/api.py instead of the top-level
# api/ package. The repo root is already on sys.path.
collect_ignore = ["dashboard/vendor_test.py"]
