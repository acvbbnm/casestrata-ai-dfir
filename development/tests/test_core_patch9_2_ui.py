"""Patch 9-2, the screens of the hold-out run on APT29 Day2: the AI MAP spreads along time to the screen it is
drawn in and is drawn larger when it is small; the timeline draws bars as wide as the stretch shown asks,
offers only the stretches shorter than the case, goes back a page and leaps to a time, takes a time to the
second, shows one to the millisecond, keeps the end of a summary, joins rows that say the same thing in the
same second, and says how sure a time zone is in words. A brief says why a move of the domain stands below
the others. ``tests/js/patch9_2_ui.test.mjs`` runs the screens under node.

Skipped where there is no node.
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
def test_the_screens_of_patch_9_2():
    done = subprocess.run([NODE, str(HERE / "js" / "patch9_2_ui.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=180)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout


def test_the_brief_says_why_a_move_of_the_domain_stands_below():
    page = (STATIC / "js" / "screens" / "brief.js").read_text(encoding="utf-8")
    assert "computer_account" in page and "shared_service" in page
    assert "정상 통신일 수 있음" in page


def test_no_screen_shows_a_time_zone_as_the_server_writes_it():
    page = (STATIC / "js" / "screens" / "timeline.js").read_text(encoding="utf-8")
    assert "TZ_CONF[row.tz_conf]" in page and "(${row.tz_conf})" not in page
