"""Entry point for ``python -m garbage_intel``.

Importing this module is inert; the CLI runs only when it is executed as a
module, with the same exit codes as ``garbage``.
"""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
