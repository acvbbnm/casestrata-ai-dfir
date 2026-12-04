"""Patch 8-2: what a run with the real programs in Docker found (Case 001's 197 MB capture, a real PE, 7z and vol3),
each held by a test written before it was mended.

    1  a file a program wrote whose path went past 260 characters (tshark --export-objects names an OCSP or HTTP
       object by its long request) was refused as outside the run, or passed over unseen: Windows reads such a path
       only with the \\\\?\\ prefix, and ``os.path.realpath`` keeps that prefix, so the path never compared as one under
       the run's folder. Links, junctions, second names and paths out of the run are still refused
    2  the version a program said was the first line of the end of what it printed, standard error in it: ``vol -h``
       gave the name of its last plugin, a warning of tshark's took the place of its version
    3  the Dockerfile the run used is the repository's (docker/tools/Dockerfile)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from casestrata.core.ingest import tools

ROOT = Path(__file__).parent.parent
PREFIX = "\\\\?\\"
windows = pytest.mark.skipif(os.name != "nt", reason="the 260-character limit and the \\\\?\\ prefix are Windows'")
LONG = "MFQwUjBQME4wTDAJBgUrDgMCGgUABBQ" + "A" * 150 + "%3D%3D"     # an OCSP request as tshark names its object


def _long(path: Path) -> str:
    return PREFIX + os.path.abspath(str(path))


def _folders(tmp_path: Path, *names: str) -> tuple[Path, list[Path]]:
    work = tmp_path / ("w" * 60) / "work"
    tops = [work / "objects" / name for name in names]
    for top in tops:
        top.mkdir(parents=True)
    return work, tops


def _write(path: Path, data: bytes) -> None:
    with open(_long(path), "wb") as handle:              # the file is made as tshark makes it, past 260 characters
        handle.write(data)


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


# --- 1: past 260 characters -----------------------------------------------------------------------------------

@windows
def test_an_object_whose_path_is_past_260_characters_is_described_and_hashed(tmp_path):
    work, (http, smb, imf) = _folders(tmp_path, "http", "smb", "imf")
    data = b"0\x82\x01\x0a\x0a\x01\x00" + bytes(range(200))
    _write(http / LONG, data)
    _write(http / "short.txt", b"short\n")
    assert len(str(http / LONG)) > 260
    output = work / "tshark_objects.jsonl"
    more = dict(tools._objects([http, smb, imf], output, work, budget=2**30, code=0, said="", stopped=None))
    lines = _lines(output)
    kinds = {line["name"]: line for line in lines}
    assert kinds[LONG]["kind"] == "object" and kinds[LONG]["sha256"] == hashlib.sha256(data).hexdigest()
    assert kinds[LONG]["size"] == len(data) and kinds["short.txt"]["kind"] == "object"
    assert more["objects"]["kept"] == 2 and more["objects"]["refused"] == 0
    assert not os.path.exists(_long(http / LONG))                 # described, then removed


@windows
def test_what_a_program_left_past_260_characters_opens_as_inside_the_run(tmp_path):
    work, (http,) = _folders(tmp_path, "http")
    _write(http / LONG, b"x")
    for given in (http / LONG, Path(_long(http / LONG))):
        with tools.open_output(given, work) as handle:
            assert handle.read() == b"x"


@windows
def test_a_second_name_past_260_characters_is_still_refused(tmp_path):
    work, (http, smb, imf) = _folders(tmp_path, "http", "smb", "imf")
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"a file of the PC\n")
    os.link(str(outside), _long(http / LONG))
    output = work / "tshark_objects.jsonl"
    tools._objects([http, smb, imf], output, work, budget=2**30, code=0, said="", stopped=None)
    line, = _lines(output)
    assert (line["kind"], line["reason"]) == ("refused", tools.HARD_LINK)
    assert outside.read_bytes() == b"a file of the PC\n"


@windows
def test_a_junction_past_260_characters_is_still_refused_and_not_followed(tmp_path):
    work, (http, smb, imf) = _folders(tmp_path, "http", "smb", "imf")
    target = tmp_path / "outside"
    target.mkdir()
    (target / "secret.txt").write_bytes(b"what is on the PC\n")
    long_folder = http / ("d" * 120)
    os.mkdir(_long(long_folder))
    subprocess.run(["cmd", "/c", "mklink", "/J", _long(long_folder / ("j" * 100)), str(target)], check=True,
                   capture_output=True)
    output = work / "tshark_objects.jsonl"
    tools._objects([http, smb, imf], output, work, budget=2**30, code=0, said="", stopped=None)
    lines = _lines(output)
    assert [(line["kind"], line["reason"]) for line in lines] == [("refused", tools.LINK)]
    assert (target / "secret.txt").exists()


@windows
def test_a_file_out_of_the_run_is_still_outside_with_the_prefix(tmp_path):
    work, _ = _folders(tmp_path, "http")
    elsewhere = tmp_path / "elsewhere" / LONG
    elsewhere.parent.mkdir()
    _write(elsewhere, b"x")
    with pytest.raises(tools.Refused) as caught:
        tools.open_output(Path(_long(elsewhere)), work)
    assert caught.value.reason == tools.OUTSIDE


@windows
def test_a_member_past_260_characters_is_described(tmp_path):
    work, (extracted,) = _folders(tmp_path, "extracted")
    folder = extracted / ("f" * 120)
    os.mkdir(_long(folder))
    _write(folder / LONG, b"MZ\x90\x00")
    output = work / "7z_manifest.jsonl"
    tools._members([extracted], output, work, budget=2**30, code=0, said="", stopped=None)
    line, = _lines(output)
    assert line["kind"] == "object" and line["name"] == f"{'f' * 120}/{LONG}"
    assert line["magic"] == "application/x-dosexec"


# --- 2: the version a program says ------------------------------------------------------------------------------

def _program(tmp_path: Path, body: str) -> list[str]:
    script = tmp_path / "prog.py"
    script.write_text(body, encoding="utf-8")
    return [sys.executable, "-I", str(script)]


def _version_of(tmp_path: Path, body: str) -> str | None:
    work = tmp_path / "run"
    work.mkdir()
    found = tools._version(_program(tmp_path, body), work, tools.environment(work), tools.MEMORY)
    assert sorted(p.name for p in work.iterdir()) == []         # nothing of the version run is left behind
    return found


def test_the_version_is_the_first_line_of_standard_output_not_the_end_of_a_long_help(tmp_path):
    body = ("import sys\n"
            "sys.stderr.write('Warning: something about the locale\\n')\n"
            "print()\n"
            "print('Volatility 3 Framework 2.26.2')\n"
            "for n in range(4000):\n"
            "    print(f'    windows.plugin{n}   what plugin {n} does')\n"
            "print('    windows.malware.skeleton_key_check.Skeleton_Key_Check')\n")
    assert _version_of(tmp_path, body) == "Volatility 3 Framework 2.26.2"


def test_a_warning_on_standard_error_never_takes_the_place_of_the_version(tmp_path):
    body = ("import sys\n"
            "sys.stderr.write(' ** (tshark:1): WARNING **: could not open the config\\n')\n"
            "sys.stderr.flush()\n"
            "print('TShark (Wireshark) 4.0.17 (Git v4.0.17 packaged as 4.0.17-0+deb12u1).')\n")
    assert _version_of(tmp_path, body) == "TShark (Wireshark) 4.0.17 (Git v4.0.17 packaged as 4.0.17-0+deb12u1)."


def test_a_program_that_says_its_version_on_standard_error_alone_is_read_there(tmp_path):
    body = "import sys\nsys.stderr.write('\\n\\n  readpst / LibPST v0.6.76\\nmore\\n')\n"
    assert _version_of(tmp_path, body) == "readpst / LibPST v0.6.76"


def test_a_version_on_standard_error_alone_is_its_first_line_not_the_end_of_a_long_help(tmp_path):
    body = ("import sys\n"
            "sys.stderr.write('\\nprog v1.2.3\\n')\n"
            "for n in range(600):\n"
            "    sys.stderr.write(f'  --option{n:04}  what it does\\n')\n")
    assert _version_of(tmp_path, body) == "prog v1.2.3"


def test_the_version_run_writes_nothing_in_the_run_folder(tmp_path):
    body = "import os\nprint('in the folder: ' + ','.join(sorted(os.listdir('.'))))\n"
    assert _version_of(tmp_path, body) == "in the folder:"        # what it prints is read from a pipe, not a file


def test_a_program_that_says_nothing_has_no_version(tmp_path):
    assert _version_of(tmp_path, "pass\n") is None


# --- 3: the Dockerfile ---------------------------------------------------------------------------------------------

def test_the_tools_image_is_built_from_the_repository_and_holds_every_program_the_adapters_run_inside():
    text = (ROOT / "docker" / "tools" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM python:3\.12-slim-bookworm$", text, re.M)
    for package in ("tshark", "yara", "p7zip-full", "pst-utils"):
        assert re.search(rf"^\s+{re.escape(package)}\b", text, re.M), package
    assert "volatility3" in text and "flare-capa" in text
    checked = re.search(r"RUN tshark --version(.*)$", text, re.S).group(0)
    for name in ("tshark", "vol3", "yara", "capa", "7z", "readpst"):
        adapter = tools.adapter(name)
        program = adapter.inside or adapter.steps[0][0]
        assert re.search(rf"(?:RUN\s+|&&\s*){re.escape(program)} ", checked), program
    assert re.search(r"^USER dfir$", text, re.M)                  # the programs run as no root
    instructions = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "--network" not in instructions                       # how a run is kept apart is the engine's
