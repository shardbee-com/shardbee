"""Pytest wrapper executing Node built-in unit tests for catalog/static/donate.js (M15 step 7)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


def test_donate_js_node_unit_suite() -> None:
    node = shutil.which("node") or shutil.which("node", path="/usr/local/bin:/usr/bin:/bin")
    if node is None:
        pytest.skip("node not found in PATH")
    test_file = Path(__file__).resolve().parent / "test_donate_js.mjs"
    assert test_file.is_file()
    proc = subprocess.run(
        [node, "--test", str(test_file)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
