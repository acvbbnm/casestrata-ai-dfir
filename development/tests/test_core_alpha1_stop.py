"""The first alpha test with a real case (2026-12-01), an engine stopped by hand: after Ctrl+C the
ingest job stayed ``running`` and so did the stream it was reading. No engine was there, and the
viewer and ``job_status`` went on saying that the job ran, until someone started an engine again.

An engine that is stopped puts in order what it was doing before it goes: the job is back in the
queue for the next engine (or ended as cancelled when that had been asked), the streams it was
reading are ended as ``cancelled`` (``engine_stopped``) with none of their rows left, and its import
is closed. An engine that died does none of this, and the next one does it for it as before.

``cancelled`` and not ``pending``: a stream that was begun has its identity (its lineage and its
content), and ``pending`` is the state of one that was never read. Put back as pending, a file that
had changed by the next engine start ended that engine with an exception, every time; one that was
not there for a while got a second row of the same identity, which the ledger refuses.
"""
from __future__ import annotations

from contextlib import closing

import pytest

from casestrata.core import connect, control
from casestrata.core.ingest import detections, writer
from casestrata.core.store import query as store_query
from test_core_engine import ask_ingest, ask_root, case, job, ledger, query, run, visible_events  # noqa: F401

__all__ = ["case"]


def folder_of(tmp_path, files: int = 4):
    folder = tmp_path / "evidence"
    folder.mkdir()
    for n in range(files):
        (folder / f"{n}.log").write_bytes(b"".join(b"line %d of %d\n" % (i, n) for i in range(30)))
    return folder


def stopped_in_the_second_stream(case, monkeypatch, before=lambda: None):
    """Run the engine and stop it by hand while a worker is on the second stream."""
    with monkeypatch.context() as patch:
        patch.setattr(writer, "BATCH", 10)
        real, calls = writer.StreamWriter.add, []

        def add(self, frame):
            calls.append(1)
            if len(calls) == 46:
                before()
                raise KeyboardInterrupt
            real(self, frame)
        patch.setattr(writer.StreamWriter, "add", add)
        with pytest.raises(KeyboardInterrupt):
            run(case, workers=1)


def said(case, job_uid) -> list[str]:
    with closing(connect.open_control(case)) as conn:
        return [event.message for event in control.events(conn, job_uid)]


def test_a_stopped_engine_leaves_no_job_and_no_stream_running(case, tmp_path, monkeypatch):
    ask_root(case, folder_of(tmp_path))
    assert run(case)
    job_uid = ask_ingest(case)
    stopped_in_the_second_stream(case, monkeypatch)

    left = job(case, job_uid)
    assert (left.state, left.stage, left.started_at) == ("queued", None, None)
    assert any("queued again" in line for line in said(case, job_uid))
    with closing(connect.open_control(case)) as conn:
        assert control.list_jobs(conn, states=("running",)) == [] and control.list_inflight(conn) == []
    states = {lineage: row[0] for lineage, row in ledger(case).items()}
    assert states == {"root:kape/0.log": "completed", "root:kape/1.log": "cancelled", "root:kape/2.log": "pending",
                      "root:kape/3.log": "pending"}
    assert ledger(case)["root:kape/1.log"][1] == "engine_stopped"       # why, and that an import takes it up
    with closing(connect.open_evidence(case, "viewer")) as ev:           # it is not counted as read to an end
        found = store_query.progress(ev)
    assert (found["total"], found["done"], found["waiting"], found["percent"]) == (4, 1, 3, 25.0)
    assert query(case, "select count(*) from streams where state = 'running'") == [(0,)]
    assert visible_events(case) == 30 == query(case, "select count(*) from events")[0][0]    # nothing of the second is left
    assert query(case, "select state, finished_at is not null from imports order by import_id") == [("cancelled", 1)]

    assert run(case)                                    # the next engine goes on with it
    assert job(case, job_uid).state == "finished"
    assert visible_events(case) == 120 == query(case, "select count(*) from events")[0][0]
    assert {row[0] for row in ledger(case).values()} == {"completed"}
    assert query(case, "select state from imports order by import_id") == [("finished",)]   # the job's import, gone on with


def test_a_job_that_was_asked_to_stop_ends_as_cancelled(case, tmp_path, monkeypatch):
    ask_root(case, folder_of(tmp_path))
    assert run(case)
    job_uid = ask_ingest(case)

    def ask_to_stop():
        with closing(connect.open_control(case)) as conn:
            control.cancel(conn, job_uid)
    stopped_in_the_second_stream(case, monkeypatch, before=ask_to_stop)

    assert job(case, job_uid).state == "cancelled"
    states = {lineage: row[0] for lineage, row in ledger(case).items()}
    assert states["root:kape/1.log"] == "cancelled" and "running" not in states.values()
    assert visible_events(case) == 30 == query(case, "select count(*) from events")[0][0]
    assert query(case, "select state from imports") == [("cancelled",)]
    assert run(case) and job(case, job_uid).state == "cancelled"          # and nothing takes it up again


def test_a_job_that_reads_no_stream_goes_back_into_the_queue_too(case, tmp_path, monkeypatch):
    ask_root(case, folder_of(tmp_path, 1))
    assert run(case)
    ask_ingest(case)
    assert run(case)
    with closing(connect.open_control(case)) as conn:
        asked = control.request(conn, "rescan_rules", {}, requested_by="human")

    def stop(*args, **options):
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(detections, "rescan", stop)
        with pytest.raises(KeyboardInterrupt):
            run(case)
    assert job(case, asked.job_uid).state == "queued"
    assert run(case) and job(case, asked.job_uid).state == "finished"


def test_a_file_that_changed_while_the_engine_was_stopped_does_not_end_the_next_engine(case, tmp_path, monkeypatch):
    folder = folder_of(tmp_path)
    ask_root(case, folder)
    assert run(case)
    job_uid = ask_ingest(case)
    stopped_in_the_second_stream(case, monkeypatch)
    (folder / "1.log").write_bytes(b"another content now\n" * 5)

    assert run(case)                                    # it raised writer.Rejected, at every start
    assert job(case, job_uid).state == "finished"
    rows = ledger(case)
    assert rows["root:kape/1.log"][:2] == ("blocked", "source_changed")   # not the content it was begun as
    assert {rows[f"root:kape/{n}.log"][0] for n in (0, 2, 3)} == {"completed"}
    assert visible_events(case) == 90
    assert query(case, "select count(*) from streams") == [(4,)]
    assert run(case)                                    # and the engine after that has nothing to trip over


def test_a_file_that_was_away_while_the_engine_was_stopped_is_read_when_it_is_back(case, tmp_path, monkeypatch):
    folder = folder_of(tmp_path)
    ask_root(case, folder)
    assert run(case)
    first = ask_ingest(case)
    stopped_in_the_second_stream(case, monkeypatch)
    kept = (folder / "1.log").read_bytes()
    (folder / "1.log").unlink()                         # a drive that is not mounted whole

    assert run(case) and job(case, first).state == "finished"
    # begun before: it keeps its row. Why it waits is said anew: no engine goes on with it as things are
    # (the ledger said "the engine was stopped, start it and it reads on", and the bar stood at 75%)
    assert ledger(case)["root:kape/1.log"][:2] == ("cancelled", "not_found")
    with closing(connect.open_evidence(case, "viewer")) as ev:
        left = store_query.progress(ev)
    assert (left["waiting"], left["done"], left["percent"]) == (0, 4, 100.0)
    (folder / "1.log").write_bytes(kept)
    second = ask_ingest(case)
    assert run(case)                                    # it failed as E_STORAGE: a second row of one identity
    assert (job(case, second).state, job(case, second).error_code) == ("finished", None)
    assert {row[0] for row in ledger(case).values()} == {"completed"}
    assert query(case, "select count(*) from streams") == [(4,)]
    assert visible_events(case) == 120


def test_no_stream_that_was_begun_is_made_pending_again():
    assert not hasattr(writer, "put_back")              # pending is the state of a stream that was never read
