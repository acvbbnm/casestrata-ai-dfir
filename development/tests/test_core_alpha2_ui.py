"""The second alpha test (2026-12-02), the screens of the viewer in a browser at 1440x900: the candidates
that froze the tab, raw JSON and the server's own names where a person reads, a map 259 pixels high, a
table of files that does not say whose file it is. ``tests/js/alpha2_ui.test.mjs`` runs the screens under
node with a small document of its own (``tests/js/dom_stub.mjs``) and makes each fault happen.

Skipped where there is no node. What a browser alone shows (how it looks) is looked at in one.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).parent
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_screens_do_what_the_second_alpha_test_found_they_did_not():
    done = subprocess.run([NODE, str(HERE / "js" / "alpha2_ui.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout
