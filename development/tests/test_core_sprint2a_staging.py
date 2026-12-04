"""A split E01 inside a ZIP (Sprint 2A): its later segments are unpacked into spool/staged and the image is read
with them; the original stays as it was; a volume without room says so instead of reading a part of a disk."""
from __future__ import annotations

import hashlib
import os
import zipfile

import disk_build as d
import test_core_f18_images as f18
from casestrata.core.accessor import spool as spool_mod
from test_core_engine import case, ingest, query  # noqa: F401  (case is a fixture)

IMAGE = "root:kape/collection.zip!host/disk.E01"


def _zip(folder, segments) -> None:
    with zipfile.ZipFile(folder / "collection.zip", "w", zipfile.ZIP_DEFLATED) as out:
        for i, segment in enumerate(segments, 1):
            out.writestr(f"host/disk.E0{i}", segment)


def _evidence(tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    _zip(folder, d.e01(f18.DISK, 2))
    return folder


def test_a_split_e01_in_a_zip_is_read_with_its_segments_staged_and_the_original_is_left_as_it_was(
        case, tmp_path, monkeypatch):
    folder = _evidence(tmp_path)
    before = f18._fingerprint(folder)
    staged = []
    real = spool_mod.Spool.staged
    monkeypatch.setattr(spool_mod.Spool, "staged", lambda self, key, name: staged.append((key, name)) or
                        real(self, key, name))
    assert ingest(case, folder).state == "finished"
    assert f18._fingerprint(folder) == before
    assert [name for _, name in staged] == ["segment-002"]
    rows = dict((lineage, rest) for lineage, *rest in query(
        case, "SELECT lineage, state, parser, parent_stream_id FROM streams WHERE lineage LIKE ?", IMAGE + "!%"))
    assert rows[f"{IMAGE}!p1/$MFT"][:2] == ["completed", "mft"]
    (image_id,) = query(case, "SELECT stream_id FROM streams WHERE lineage = ?", IMAGE)[0]
    assert rows[f"{IMAGE}!p1/$MFT"][2] == image_id                       # its files hang below the image
    notes = query(case, "SELECT reason FROM ingest_warnings WHERE stream_id = ?", image_id)
    assert ("needs_segments",) not in notes and ("image_hash_verified",) in notes
    assert not os.path.exists(case / "spool" / "staged" / staged[0][0])  # the staged copies are gone again


def test_a_volume_without_room_for_the_segments_blocks_the_image_and_says_why(case, tmp_path, monkeypatch):
    folder = _evidence(tmp_path)
    monkeypatch.setattr(spool_mod.Spool, "free_bytes", lambda self: 10)
    # the budget of the import is set apart from the free space, so that only the staging looks at the volume
    assert ingest(case, folder, archive_limits={"total_bytes": 2**30}).state == "finished"
    assert query(case, "SELECT state, state_reason FROM streams WHERE lineage = ?", IMAGE) == [
        ("blocked", "insufficient_disk_space")]
    assert query(case, "SELECT count(*) FROM streams WHERE lineage LIKE ?", IMAGE + "!%") == [(0,)]
    assert not os.path.exists(case / "spool" / "staged") or not os.listdir(case / "spool" / "staged")


def test_staging_takes_only_names_this_code_makes(case):
    spool = spool_mod.Spool(case)
    for key, name in (("../x", "segment-002"), ("a" * 12, "../disk.E02"), ("A" * 12, "segment-002")):
        try:
            spool.staged(key, name)
        except ValueError:
            continue
        raise AssertionError((key, name))
    place = spool.staged(hashlib.sha256(b"x").hexdigest()[:12], "segment-002")
    assert os.path.dirname(os.path.dirname(place)).endswith(os.path.join("spool", "staged"))
