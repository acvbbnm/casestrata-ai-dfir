"""Sprint 2B, what a person sees of it: the way a collection request can be answered, the tool run the AI proposes
on the approval dialog, and the TI bridge on 실행 이력. ``tests/js/sprint2b_ui.test.mjs`` runs them under node with
the small document of ``tests/js/dom_stub.mjs``.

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
def test_the_screens_of_sprint_2b_do_what_they_say():
    done = subprocess.run([NODE, str(HERE / "js" / "sprint2b_ui.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout
