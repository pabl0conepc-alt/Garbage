"""Compatibility name for the W10-GAP-20B regression suite.

The branch shipped its tests as ``tests/test_w3_20b.py``; this shim lets the
uniform ``tests.test_w10_gap_20b`` name load exactly the same tests.
"""

from tests.test_w3_20b import *  # noqa: F401,F403
