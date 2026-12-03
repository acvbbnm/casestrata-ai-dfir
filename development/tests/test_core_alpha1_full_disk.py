"""The image of a system disk that was read as a triage collection, read whole afterwards.

``casestrata ingest --full-disk`` was a setting of the first read only: an image that had been read to
its end was not looked at again, so the job ended at once with nothing read, while the note on the
image, the brief and the server's instructions all said to run it (reviewer finding, 2026-12-02).

An ingest with ``full_disk`` now lists such an image again and reads the files the ledger does not
have. What was read stays as it is: the image keeps its row, its hash and its seal, and no stream that
ended is read twice. The note that says what was left goes once nothing is left.
"""
from __future__ import annotations

import io
import zipfile
from contextlib import closing

import disk_build as d
from casestrata.core import connect, control
from casestrata.core.store import query as store_query
from test_core_alpha1_triage import system_disk
from test_core_engine import ask_ingest, ask_root, case, job, query, run  # noqa: F401

__all__ = ["case"]

LEFT = "select count(*) from streams where lineage like '%WinSxS%' or lineage like '%kernel32.dll'"
IMAGE = "select state, sealed, attempts, hex(sha256), finished_at from streams where lineage = 'root:kape/c-drive.dd'"


def whole(case) -> str:
    with closing(connect.open_control(case)) as conn:
        return control.request(conn, "ingest", {"root_id": 1, "full_disk": True}, requested_by="human").job_uid


def scope(case) -> list:
    with closing(connect.open_evidence(case, "viewer")) as ev:
        return list(store_query.triage_scope(ev)["images"])


def said(case, job_uid) -> list[str]:
    with closing(connect.open_control(case)) as conn:
        return [event.message for event in control.events(conn, job_uid)]


def read_as_triage(case, tmp_path, name="c-drive.dd", content: bytes | None = None):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / name).write_bytes(d.mbr(system_disk()) if content is None else content)
    ask_root(case, folder)
    assert run(case)
    ask_ingest(case)
    assert run(case)
    return folder


def test_an_image_read_as_a_triage_collection_is_read_whole_when_that_is_asked_later(case, tmp_path):
    read_as_triage(case, tmp_path)
    assert query(case, LEFT) == [(0,)] and scope(case)[0]["skipped"] == 16
    image = query(case, IMAGE)
    before = query(case, "select stream_id, state, sealed, events_emitted, attempts from streams order by stream_id")
    events = query(case, "select count(*) from events")

    job_uid = whole(case)
    assert run(case)
    assert job(case, job_uid).state == "finished"
    assert query(case, LEFT) == [(16,)]                          # the files the triage read left have rows now
    read = query(case, f"select state, sha256 is not null, parent_stream_id is not null from streams where "
                       f"stream_id > {before[-1][0]}")
    assert len(read) == 16 and {row[1:] for row in read} == {(1, 1)}       # hashed, members of the image
    assert {row[0] for row in read} <= {"completed", "partial", "unsupported"}
    assert query(case, IMAGE) == image                           # the image itself: the same row, sealed as it was
    kept = query(case, f"select stream_id, state, sealed, events_emitted, attempts from streams where "
                       f"stream_id <= {before[-1][0]} order by stream_id")
    assert kept == before                                        # and nothing that had ended was read again
    assert query(case, "select count(*) from events")[0][0] >= events[0][0]
    assert scope(case) == []                                     # nothing is left: the note is gone
    assert any("listed again" in line for line in said(case, job_uid))


def test_asked_twice_the_second_reads_nothing(case, tmp_path):
    read_as_triage(case, tmp_path)
    whole(case)
    assert run(case)
    rows = query(case, "select stream_id, state, attempts from streams order by stream_id")
    again = whole(case)
    assert run(case) and job(case, again).state == "finished"
    assert query(case, "select stream_id, state, attempts from streams order by stream_id") == rows
    assert not any("listed again" in line for line in said(case, again))


def test_an_ingest_that_does_not_ask_for_the_whole_disk_leaves_the_image_as_it_is(case, tmp_path):
    read_as_triage(case, tmp_path)
    rows = query(case, "select count(*) from streams")
    ask_ingest(case)
    assert run(case)
    assert query(case, "select count(*) from streams") == rows and scope(case)[0]["skipped"] == 16


def test_an_image_that_is_not_what_was_read_is_not_listed_again(case, tmp_path):
    folder = read_as_triage(case, tmp_path)
    image, rows = query(case, IMAGE), query(case, "select count(*) from streams")
    changed = bytearray((folder / "c-drive.dd").read_bytes())
    changed[-1] ^= 0xFF
    (folder / "c-drive.dd").write_bytes(bytes(changed))

    job_uid = whole(case)
    assert run(case) and job(case, job_uid).state == "finished"
    assert query(case, IMAGE) == image and query(case, "select count(*) from streams") == rows
    assert scope(case)[0]["skipped"] == 16                       # still said: it was not read whole
    assert any("not the content that was read" in line for line in said(case, job_uid))


def test_an_image_inside_an_archive_is_read_whole_too(case, tmp_path):
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("disks/c-drive.dd", d.mbr(system_disk()))
    read_as_triage(case, tmp_path, "collected.zip", packed.getvalue())
    assert query(case, LEFT) == [(0,)]
    assert [(one["image"], one["skipped"]) for one in scope(case)] == [("root:kape/collected.zip!disks/c-drive.dd", 16)]
    sealed = query(case, "select stream_id, state, sealed, attempts from streams where parser in ('zip', 'image')")

    job_uid = whole(case)
    assert run(case) and job(case, job_uid).state == "finished"
    assert query(case, LEFT) == [(16,)] and scope(case) == []
    assert query(case, "select stream_id, state, sealed, attempts from streams where parser in ('zip', 'image')") == sealed


def test_a_whole_read_that_was_stopped_goes_on_with_the_next_one(case, tmp_path, monkeypatch):
    from casestrata.core.ingest import engine as engine_module

    read_as_triage(case, tmp_path)
    job_uid = whole(case)
    real, calls = engine_module._Import._closed, []

    def closed(self, item, outcome="processed"):
        real(self, item, outcome)
        calls.append(item.lineage)
        if len(calls) == 5:
            with closing(connect.open_control(case)) as conn:
                control.cancel(conn, job_uid)
    with monkeypatch.context() as patch:
        patch.setattr(engine_module._Import, "_closed", closed)
        patch.setattr(engine_module, "LOOK", 0.0)
        assert run(case, workers=1)
    assert job(case, job_uid).state == "cancelled"
    assert query(case, "select state, sealed from streams where lineage = 'root:kape/c-drive.dd'") == [("completed", 1)]
    assert scope(case)[0]["skipped"] == 16                       # not all of it was read: the note stays

    again = whole(case)
    assert run(case) and job(case, again).state == "finished"
    assert query(case, LEFT) == [(16,)] and scope(case) == []
    assert query(case, "select count(*) from streams where state in ('pending', 'running', 'cancelled')") == [(0,)]


def test_an_ingest_between_a_stopped_whole_read_and_the_next_loses_no_file(case, tmp_path, monkeypatch):
    """The members a stopped whole read left waiting are closed by an ingest that does not list the image
    (it does not find them); the next whole read finds them again and reads them."""
    from casestrata.core.ingest import engine as engine_module

    read_as_triage(case, tmp_path)
    job_uid = whole(case)
    real, calls = engine_module._Import._closed, []

    def closed(self, item, outcome="processed"):
        real(self, item, outcome)
        calls.append(item.lineage)
        if len(calls) == 5:
            with closing(connect.open_control(case)) as conn:
                control.cancel(conn, job_uid)
    with monkeypatch.context() as patch:
        patch.setattr(engine_module._Import, "_closed", closed)
        patch.setattr(engine_module, "LOOK", 0.0)
        assert run(case, workers=1)
    ask_ingest(case)
    assert run(case)
    assert scope(case)[0]["skipped"] == 16
    again = whole(case)
    assert run(case) and job(case, again).state == "finished"
    read = ("select count(distinct lineage) from streams where sha256 is not null and (lineage like '%WinSxS%' "
            "or lineage like '%kernel32.dll')")
    assert query(case, read) == [(16,)] and scope(case) == []
    assert query(case, "select count(*) from streams where state in ('pending', 'running', 'cancelled')") == [(0,)]


def test_a_whole_read_cut_at_the_limit_of_an_import_says_so_and_is_ended_by_one_with_room(case, tmp_path):
    """An import lists so many members and no more (``Limits.members``), counted from its start: the files
    the ledger has are listed again and counted again. A whole read that is cut there keeps the note of
    what is left and says so; asked again within the same limit it stops at the same place (found by the
    second review: the patch record said it would go on). One with room reads the rest."""
    read_as_triage(case, tmp_path)
    limit = "select count(*) from ingest_warnings where reason = 'member_limit'"
    job_uid = whole(case)
    assert run(case, archive_limits={"members": 12}) and job(case, job_uid).state == "finished"
    some = query(case, LEFT)[0][0]
    assert 0 < some < 16 and scope(case)                         # not all of it: the note still holds
    assert query(case, limit) == [(1,)]
    assert any("stopped at a limit" in line for line in said(case, job_uid))
    rows = query(case, "select stream_id, state, attempts from streams order by stream_id")
    whole(case)
    assert run(case, archive_limits={"members": 12})
    assert query(case, "select stream_id, state, attempts from streams order by stream_id") == rows

    whole(case)
    assert run(case)
    assert query(case, LEFT) == [(16,)] and scope(case) == []
    assert query(case, limit) == [(0,)]                          # listed to its end: nothing was left out
