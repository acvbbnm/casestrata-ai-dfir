"""The viewer's static UI (core/static): evidence strings stay text (design spec 10.8), the CSP holds
(no inline script or style), and every API path a screen calls is one the viewer serves."""
from __future__ import annotations

import re
from pathlib import Path

from casestrata.core import viewer

STATIC = Path(viewer.STATIC)
SCREENS = ("map", "flow", "report", "reasoning", "candidates", "timeline", "files", "search", "brief", "tools")
# a module that is a tab of another screen with no entry of its own in the menu: mission of tools.js, board of
# flow.js (patch 5-2)
TABS = ("mission", "board")


def scripts() -> dict[str, str]:
    return {p.relative_to(STATIC).as_posix(): p.read_text(encoding="utf-8") for p in STATIC.rglob("*.js")}


def test_every_screen_has_a_module_and_a_menu_entry():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    for name in SCREENS:
        assert (STATIC / "js" / "screens" / f"{name}.js").is_file()
        assert f'data-screen="{name}"' in page
    assert page.count("data-screen=") == len(SCREENS)
    for name in TABS:
        assert (STATIC / "js" / "screens" / f"{name}.js").is_file() and f'data-screen="{name}"' not in page
    # every module of a screen is one of those: none is left that nothing opens
    assert {p.stem for p in (STATIC / "js" / "screens").glob("*.js")} == set(SCREENS) | set(TABS)


def test_no_html_is_built_from_strings_and_nothing_is_evaluated():
    banned = re.compile(r"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|\beval\(|new Function\(")
    found = {name: banned.findall(text) for name, text in scripts().items() if banned.search(text)}
    assert found == {}


def test_the_page_has_no_inline_script_or_style():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", page) == []
    assert " style=" not in page and "<style" not in page and re.search(r"\son[a-z]+=", page) is None
    for text in scripts().values():
        outside = text.replace("http://www.w3.org/2000/svg", "")   # the SVG namespace is a name, not a fetch
        assert "setAttribute(\"style\"" not in text and "cdn" not in text.lower() and "http://" not in outside \
            and "https://" not in outside


def test_every_api_path_a_screen_calls_is_served():
    app = viewer.App.__new__(viewer.App)
    fixed = {"/api/unlock", "/api/setup", "/api/lock", "/api/rekey", "/api/seal/verify", "/api/report/seal",
             "/api/roots", "/api/approvals/grant", "/api/focus", "/api/actors/label", "/api/host_tz"}
    called = set()
    home = set()
    for name, text in scripts().items():
        found = set(re.findall(r"[\"`](/api/[a-z_/.]+)", text))     # a file to save has a dot: ledger.csv
        if Path(name).name == "home.js":
            home |= found       # the home page of a workspace is served by casestrata app (workspace.py)
        else:
            called |= found
    source = Path(viewer.__file__).read_text(encoding="utf-8")
    served = set(re.findall(r"\(\"(?:GET|POST|PUT)\", \"(/api/[a-z_/.]+)\"\)", source)) | fixed
    from casestrata.core import workspace
    by_home = set(re.findall(r"\(\"(?:GET|POST|PUT)\", \"(/api/[a-z_/.]+)\"\)",
                             Path(workspace.__file__).read_text(encoding="utf-8")))
    assert home and home <= by_home
    missing = {path for path in called if path not in served and not any(
        path.startswith(prefix) for prefix in ("/api/event/", "/api/file/", "/api/raw/", "/api/corroborate/",
                                               "/api/review/", "/api/report/snapshot/", "/api/jobs/"))}
    assert missing == set() and app is not None
