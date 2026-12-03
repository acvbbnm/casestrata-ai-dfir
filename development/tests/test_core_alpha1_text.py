"""The first alpha test with a real case (2026-12-01), the generic text parser: in fifteen minutes
565 ``.inf`` files of a Windows component store became 171,470 events, more than twice what the event
logs of the two machines gave.

The text parser takes what nothing else reads, line by line. Setup information, catalogs, manifests,
schemas and style sheets are not logs, and the component store and the store of packaged apps hold
copies of the system, not what happened on it: those are not taken as text any more.
"""
from __future__ import annotations

import pytest

from casestrata.core.parsers import registry
from casestrata.core.parsers.text import TextParser

INF = b"[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=Net\r\n[Manufacturer]\r\n%Msft%=Msft,NTamd64\r\n"
LOG = b"2020-09-19 03:21:46 connection from 194.61.24.102\r\n2020-09-19 03:21:48 logon failed\r\n"


def chosen(head: bytes, lineage: str):
    return registry.choose(head, registry.stream_name(lineage), lineage=lineage).parser


@pytest.mark.parametrize("name", ["netrtl64.inf", "catalog.cat", "x.man", "wmi.mof", "schema.xsd", "sheet.xsl", "site.css",
                                  "logo.svg", "NETRTL64.INF"])
def test_setup_files_catalogs_manifests_schemas_and_style_sheets_are_not_logs(name):
    # setup information, MOF and XSL files are no logs where the system keeps its own (patch 3-1: one that
    # someone put elsewhere is read, tests/test_core_p31_triage_text.py); the others nowhere
    if not name.lower().endswith(TextParser.SYSTEM_SETUP):
        assert TextParser().sniff(INF, name) == 0.0
    assert chosen(INF, f"root:kape/E01!p2/Windows/INF/{name}") is None


@pytest.mark.parametrize("lineage", [
    "root:kape/E01!p2/Windows/WinSxS/amd64_netfx_31bf3856ad364e35/readme.txt",
    "root:kape/C/Windows/winsxs/Manifests/x.manifest",
    "root:kape/E01!p2/Program Files/WindowsApps/Microsoft.Microsoft3DViewer_7.2105/AppxManifest.xml",
    "root:kape/C/Windows/WinSxS/x.log",
])
def test_the_component_store_and_the_packaged_apps_are_not_read_as_text(lineage):
    assert TextParser().not_for(registry.path_of(lineage)) is True
    assert chosen(LOG, lineage) is None


@pytest.mark.parametrize("lineage", [
    "root:kape/logs/app.txt", "root:kape/E01!p2/Users/beth/Desktop/notes.txt",
    "root:kape/E01!p2/Users/beth/WinSxS-notes/todo.txt",          # a folder whose name only begins like the store's
    "root:kape/E01!p2/inetpub/logs/custom.log", "root:kape/scripts/run.ps1", "root:kape/C/odd-name-without-extension",
])
def test_what_is_text_elsewhere_is_still_read_line_by_line(lineage):
    parser = chosen(LOG, lineage)
    assert parser is not None and parser.name == "text"


def test_a_parser_that_knows_a_file_of_those_folders_still_reads_it():
    """Only the generic reading is refused there: a hive or an event log copied into such a folder is
    still a hive and an event log."""
    head = b"regf" + bytes(600)
    assert chosen(head, "root:kape/C/Windows/WinSxS/Backup/SYSTEM").name == "registry"
