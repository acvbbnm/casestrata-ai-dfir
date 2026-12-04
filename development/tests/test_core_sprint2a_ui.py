"""Sprint 2A, the screens a person uses without a terminal: the home page of a workspace, the first screen of
a case made there, the external tools on 실행 이력 and the AI 수사 drawer. ``tests/js/sprint2a_ui.test.mjs``
runs them under node with the small document of ``tests/js/dom_stub.mjs``.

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
def test_the_screens_of_sprint_2a_do_what_they_say():
    done = subprocess.run([NODE, str(HERE / "js" / "sprint2a_ui.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout
