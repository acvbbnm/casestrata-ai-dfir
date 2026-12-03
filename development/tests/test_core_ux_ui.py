"""The third alpha test (2026-12-03), the screens: the map says what a point is in the case before how the AI
came to it, a control stays where it is when something is picked or the clock ticks, a screen is as wide as
the window, no screen explains itself under its title, and what was run is one screen of two tabs.
``tests/js/ux_overhaul.test.mjs`` runs them under node; what the page itself must hold is checked here too.

Skipped where there is no node.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from casestrata.core import viewer

HERE = Path(__file__).parent
NODE = shutil.which("node")
STATIC = Path(viewer.STATIC)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_screens_of_the_third_alpha_test():
    done = subprocess.run([NODE, str(HERE / "js" / "ux_overhaul.test.mjs")], capture_output=True, text=True,
                          encoding="utf-8", timeout=180)
    assert done.returncode == 0, done.stdout[-6000:] + done.stderr[-3000:]
    assert "all passed" in done.stdout


def test_the_bar_has_no_badge_of_completeness_and_no_question_under_the_title():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert 'id="completeness"' not in page and "screen-question" not in page
    bar = page[page.index('<header class="topbar">'):page.index("</header>")]
    assert re.findall(r'id="([a-z-]+)"', bar) == ["screen-title", "waiting", "unlock-button"]


def test_the_page_names_an_icon_the_viewer_serves():
    """A page with no icon has the browser ask for ``/favicon.ico``, and every screen opened with a 404 in
    the console. The icon is a file of the viewer's own, served with a type an image may have."""
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    name = re.search(r'<link rel="icon"[^>]*href="([^"]+)"', page).group(1)
    assert viewer.static_file("/" + name) == STATIC / name
    assert viewer.mimetypes.guess_type(name)[0] == "image/svg+xml"
    packaged = (Path(viewer.__file__).parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    assert '"core/static/*.svg"' in packaged              # an installed copy has the file too


def test_the_menu_is_four_groups_named_as_a_person_chose():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    menu = page[page.index('<nav id="nav">'):page.index("</nav>")]
    groups = re.findall(r'<p class="nav-group">([^<]+)</p>', menu)
    assert groups == ["수사", "검토", "원본 조회", "관리"]
    names = re.findall(r'data-screen="[a-z]+">([^<]+)</a>', menu)
    assert names == ["AI MAP", "공격 흐름", "보고서", "추론 검증", "남은 후보", "수사 보드", "타임라인", "원본 검색 · 탐지",
                     "파일시스템 ($MFT · $J)", "브리프 · 커버리지", "실행 이력"]


def test_no_screen_draws_the_two_views_of_a_case_a_second_time():
    for path in STATIC.rglob("*.js"):
        assert "caseTabs" not in path.read_text(encoding="utf-8"), path.name
    assert ".case-tab" not in (STATIC / "app.css").read_text(encoding="utf-8")


def test_the_page_keeps_the_room_of_its_scroll_bar_and_a_screen_is_as_wide_as_the_window():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    assert re.search(r"html\s*\{[^}]*scrollbar-gutter:\s*stable", css)
    screen = re.search(r"#screen\s*\{([^}]*)\}", css).group(1)
    assert "max-width: none" in screen and "width: 100%" in screen
    assert "#screen:has(" not in css                      # no screen is an exception: all of them are wide
    panel = re.search(r"\.map-panel\s*\{([^}]*)\}", css).group(1)
    assert "max-height" in panel and "overflow-y: auto" in panel
