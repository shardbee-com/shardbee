"""Module entry point for `python -m shardbee.catalog` (libtorrent-free, D1/D8)."""

from __future__ import annotations

import sys

from shardbee.catalog.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
