"""Patch 3-1, the timeline's presets "the last 24 hours" and "the last 7 days": counted back from the last
hour of the case that has an event, not from the end of the dense stretch (a case of two waves has none, and
the presets showed everything; a case whose attacker came back later had the return left out).
``tests/js/p31_ui.test.mjs`` runs them under node.

Skipped where there is no node.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).parent
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_last_day_and_the_last_week_are_those_of_the_case():
    done = subprocess.run([NODE, str(HERE / "js" / "p31_ui.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout
