"""The second alpha test (2026-12-02), what the screens ask the server for.

A case of cloud logs alone has no $MFT and no $J: the menu showed the file-system screen all the same,
and the screen an empty table. The overview says how many file-system sources the case has, so the menu
can mark the screen and the screen can say that there is nothing of the kind.
"""
from __future__ import annotations

import pytest

from casestrata.core import viewer
import mft_build as mb
from query_case import Case, rec
from test_core_analysis import mft
from test_core_viewer import request


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def overview(case):
    server = viewer.serve(case.dir)
    try:
        status, body = request(server.server_address[1], "GET", "/api/overview")
    finally:
        server.shutdown()
        server.server_close()
    assert status == 200
    return body


def test_the_overview_says_whether_the_case_has_file_system_evidence(case):
    case.stream([rec("a", artifact="cloudtrail", channel="", host=None)], artifact="cloudtrail")
    assert overview(case)["file_sources"] == 0
    mft(case, mb.volume({64: mb.entry(64, "a.txt", 5)}))
    assert overview(case)["file_sources"] == 1
