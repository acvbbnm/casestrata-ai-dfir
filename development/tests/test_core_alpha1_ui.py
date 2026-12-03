"""The first alpha test with a real case (2026-12-01), the screens of the viewer: the saved JSON that
crashed, the word "null" in dialogs, the raw names of notes, the graph too small to read, the timeline
twelve years wide. The screens are plain modules; ``tests/js/alpha1_ui.test.mjs`` runs them under node
with a small document of its own (``tests/js/dom_stub.mjs``) and makes each fault happen.

Skipped where there is no node. What a browser alone shows (how it looks) is looked at in one.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from casestrata.core import viewer

HERE = Path(__file__).parent
NODE = shutil.which("node")
STATIC = Path(viewer.STATIC)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_screens_do_what_the_alpha_test_found_they_did_not():
    done = subprocess.run([NODE, str(HERE / "js" / "alpha1_ui.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_every_script_of_the_viewer_is_one_node_reads():
    scripts = sorted(STATIC.rglob("*.js"))
    assert len(scripts) >= 18
    bad = [path.name for path in scripts
           if subprocess.run([NODE, "--check", str(path)], capture_output=True, timeout=60).returncode != 0]
    assert bad == []
