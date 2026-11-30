"""Compatibility name for the W10-GAP-21C regression suite.

The branch shipped its tests as ``tests/test_w3_21c_gaps.py``; this shim lets
the uniform ``tests.test_w10_gap_21c`` name load exactly the same tests.
"""

from tests.test_w3_21c_gaps import *  # noqa: F401,F403
