"""Read-only inspectors for document and container formats (area 08).

This package groups the ideas G-0376 to G-0400 of the 1,200-idea catalogue.
Every parser works on bytes or paths supplied by the caller, uses only the
Python standard library, performs no network access, never executes input and
never writes to the source.  Results are plain JSON-ready dictionaries with a
stable ``format``, ``ideas``, ``notes`` and ``limits`` shape.

See ``docs/W3_08B.md`` for the public contracts, examples and limitations.
"""

from __future__ import annotations

from .support import SUPPORT_MATRIX, detect_format, support_matrix

__all__ = [
    "SUPPORT_MATRIX",
    "detect_format",
    "support_matrix",
]
