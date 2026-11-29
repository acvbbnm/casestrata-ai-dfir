"""Overlap check between an evidence root and the case folder (docs/spec/05_DESIGN_SPEC.md 5.1)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from casestrata.core.accessor import overlap
from casestrata.core.errors import CaseStrataError

windows_only = pytest.mark.skipif(os.name != "nt", reason="a Windows path form")
VERBATIM = "\\\\?\\"
DEVICE = "\\\\.\\"


def refused(root, case_dir) -> CaseStrataError:
    with pytest.raises(CaseStrataError) as caught:
        overlap.check_overlap(root, case_dir)
    return caught.value


def link_folder(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("cannot create a symlink here")
        # A junction needs no privilege, and it is what this kind of redirect usually is on Windows.
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def short_name(path: Path) -> str:
    import ctypes

    buffer = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, len(buffer))
    return buffer.value


@pytest.fixture
def evidence(tmp_path) -> Path:
    folder = tmp_path / "evidence"
    (folder / "host1").mkdir(parents=True)
    (folder / "host1" / "Security.evtx").write_bytes(b"x")
    return folder


def test_separate_places_pass(tmp_path, evidence):
    for case_dir in (tmp_path / "case", tmp_path / "work" / "not" / "created" / "yet"):
        overlap.check_overlap(evidence, case_dir)
        overlap.check_overlap(evidence / "host1" / "Security.evtx", case_dir)


def test_a_shared_name_prefix_is_not_an_overlap(tmp_path, evidence):
    # str.startswith would call these nested.
    (tmp_path / "evidence2").mkdir()
    overlap.check_overlap(evidence, tmp_path / "evidence2")
    overlap.check_overlap(tmp_path / "evidence2", evidence)
    overlap.check_overlap(evidence / "host1", evidence / "host10")


@pytest.mark.parametrize("root, case_dir, relation", [
    ("evidence", "evidence", "same"),
    ("evidence", "evidence/case", "case_inside_root"),
    ("evidence", "evidence/host1/deep/case", "case_inside_root"),
    ("evidence/host1", "evidence", "root_inside_case"),
    ("evidence/host1/Security.evtx", "evidence", "root_inside_case"),  # a single file as the root
    ("evidence/host1/Security.evtx", "evidence/host1", "root_inside_case"),
])
def test_nested_places_are_refused_in_both_directions(tmp_path, evidence, root, case_dir, relation):
    error = refused(tmp_path / root, tmp_path / case_dir)
    assert error.code == "E_OUTPUT_UNDER_INPUT"
    assert error.detail == {"root": str(tmp_path / root), "case_dir": str(tmp_path / case_dir), "relation": relation}
    assert not (evidence / "case").exists()  # the check creates nothing


def test_a_link_to_the_evidence_folder_is_followed(tmp_path, evidence):
    link = tmp_path / "elsewhere"
    link_folder(link, evidence)
    error = refused(evidence, link / "case")
    assert error.code == "E_OUTPUT_UNDER_INPUT" and error.detail["relation"] == "case_inside_root"
    assert error.detail["case_dir"] == str(evidence / "case")  # reported as the place it really is
    assert refused(link, evidence / "case").detail["relation"] == "case_inside_root"
    assert refused(link, evidence).detail["relation"] == "same"
    overlap.check_overlap(link, tmp_path / "case")


def test_a_link_into_the_case_folder_is_followed(tmp_path):
    case_dir, link = tmp_path / "case", tmp_path / "collected"
    (case_dir / "exports" / "handed_in").mkdir(parents=True)
    link_folder(link, case_dir / "exports")
    error = refused(link / "handed_in", case_dir)
    assert error.code == "E_OUTPUT_UNDER_INPUT" and error.detail["relation"] == "root_inside_case"
    assert error.detail["root"] == str(case_dir / "exports" / "handed_in")


def test_relative_paths_are_taken_from_the_working_folder(tmp_path, evidence, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert refused("evidence", os.path.join("evidence", "host1", "..", "case")).detail["relation"] == "case_inside_root"
    overlap.check_overlap("evidence", "case")
    overlap.check_overlap("evidence", os.path.join("evidence", "..", "case"))


@windows_only
@pytest.mark.parametrize("spell", [
    lambda path: str(path).upper(),
    lambda path: str(path).replace("\\", "/"),
    lambda path: VERBATIM + str(path),
    lambda path: VERBATIM.replace("\\", "/") + str(path).replace("\\", "/"),
    lambda path: DEVICE + str(path),
    lambda path: VERBATIM + str(path.parent / "nowhere" / ".." / path.name),
    lambda path: f"{path.parent}.\\{path.name}",
    lambda path: f"{path.parent} \\{path.name}",
    lambda path: f"{VERBATIM}{path.parent} \\{path.name}",
], ids=["upper", "slashes", "verbatim", "verbatim_slashes", "device", "verbatim_dotdot", "trailing_dot",
        "trailing_space", "verbatim_trailing_space"])
def test_windows_spellings_of_the_same_folder(evidence, spell):
    error = refused(evidence, spell(evidence / "case"))
    assert error.code == "E_OUTPUT_UNDER_INPUT" and error.detail["relation"] == "case_inside_root"
    assert error.detail["root"] == str(evidence) and error.detail["case_dir"].lower() == str(evidence / "case").lower()
    error = refused(spell(evidence / "host1"), evidence)
    assert error.detail == {"root": str(evidence / "host1"), "case_dir": str(evidence), "relation": "root_inside_case"}


@windows_only
def test_letter_case_is_ignored_in_parts_that_do_not_exist_yet(tmp_path):
    # Nothing on disk can correct the spelling of these, so the comparison itself has to fold the case.
    assert refused(tmp_path / "new" / "root" / "x", tmp_path / "New" / "Root").detail["relation"] == "root_inside_case"
    assert refused(tmp_path / "NEW" / "root", tmp_path / "new" / "ROOT" / "case").detail["relation"] == "case_inside_root"
    assert refused(tmp_path / "new" / "root", tmp_path / "NEW" / "ROOT").detail["relation"] == "same"


@windows_only
@pytest.mark.parametrize("text, plain", [
    (VERBATIM + "C:\\x", "C:\\x"),
    (DEVICE + "c:\\x", "c:\\x"),
    (VERBATIM + "C:/x", "C:/x"),
    (VERBATIM + "UNC\\server\\share\\x", "\\\\server\\share\\x"),
    (VERBATIM + "unc\\server\\share\\x", "\\\\server\\share\\x"),
    # Not a folder on a drive or a share: left as it is, and refused by resolve().
    (VERBATIM + "C:", VERBATIM + "C:"),
    (DEVICE + "C:", DEVICE + "C:"),
    (VERBATIM + "C:rel", VERBATIM + "C:rel"),
    (DEVICE + "PhysicalDrive0", DEVICE + "PhysicalDrive0"),
    (DEVICE + "UNC\\server\\share\\x", DEVICE + "UNC\\server\\share\\x"),
    ("C:\\x", "C:\\x"),
    ("\\\\server\\share\\x", "\\\\server\\share\\x"),
])
def test_the_prefix_is_dropped_only_from_drive_and_share_paths(text, plain):
    assert overlap._plain(text) == plain


@windows_only
@pytest.mark.parametrize("root, case_dir, relation", [
    # Share paths are compared as text here: resolving one would send a name lookup onto the network.
    ("\\\\server\\share\\evidence", "\\\\server\\share\\evidence\\case", "case_inside_root"),
    ("\\\\server\\share\\evidence\\in", "\\\\SERVER\\Share\\evidence", "root_inside_case"),
    ("\\\\server\\share\\evidence", "\\\\server\\share2\\evidence\\case", None),
    ("\\\\server\\share\\evidence", "\\\\other\\share\\evidence\\case", None),
    ("\\\\server\\share\\evidence", "C:\\evidence\\case", None),
    ("C:\\evidence", "D:\\evidence\\case", None),
    ("C:\\", "C:\\case", "case_inside_root"),
    ("C:\\evidence", "C:\\", "root_inside_case"),
    ("C:\\", "c:\\", "same"),
])
def test_relation_of_two_resolved_paths(root, case_dir, relation):
    assert overlap._relation(root, case_dir) == relation


@windows_only
def test_a_short_name_is_the_same_folder(tmp_path):
    long = tmp_path / "Evidence Folder With A Long Name"
    long.mkdir()
    short = short_name(long)
    if not short or short.lower() == str(long).lower():
        pytest.skip("8.3 names are switched off on this volume")
    error = refused(long, os.path.join(short, "case"))
    assert error.detail["relation"] == "case_inside_root" and error.detail["case_dir"] == str(long / "case")


@windows_only
def test_another_drive_is_not_an_overlap(evidence):
    drive = os.path.splitdrive(str(evidence))[0].upper()
    other = next(letter for letter in "QRSTUVWXYZ" if f"{letter}:" != drive)
    overlap.check_overlap(evidence, f"{other}:\\evidence\\case")
    overlap.check_overlap(f"{other}:\\evidence", evidence)


@windows_only
@pytest.mark.parametrize("path", [
    VERBATIM + "GLOBALROOT\\Device\\Null",
    VERBATIM + "GLOBALROOT\\Device\\HarddiskVolume9999\\evidence",
    DEVICE + "pipe\\casestrata",
    VERBATIM + "Volume{00000000-0000-0000-0000-000000000000}\\evidence",
    DEVICE + "PhysicalDrive9999",
    VERBATIM + "<drive>rel",  # without the prefix these three would read as "the working folder on that drive"
    VERBATIM + "<drive>",
    DEVICE + "<drive>",
])
def test_a_path_that_cannot_be_compared_is_refused(evidence, path, monkeypatch):
    # From inside the evidence folder, a path taken for the working folder would be reported as an overlap.
    monkeypatch.chdir(evidence)
    path = path.replace("<drive>", os.path.splitdrive(str(evidence))[0])
    for root, case_dir in ((path, evidence), (evidence, path)):
        error = refused(root, case_dir)
        assert error.code == "E_INVALID_PARAMS" and error.detail["path"] == path


def test_an_embedded_null_is_refused(evidence):
    for root, case_dir in ((evidence, "ca\0se"), (str(evidence) + "\0", evidence.parent / "case")):
        error = refused(root, case_dir)
        assert error.code == "E_INVALID_PARAMS" and "null" in error.detail["reason"]
        error.body()  # the path goes out in the JSON body as it was given
