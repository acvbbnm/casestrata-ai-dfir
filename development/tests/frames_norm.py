"""Normalized records for the tests of what the engine stores (writer, engine)."""
from casestrata.core import frames

EVTX_TIME = frames.EventTime("Event.System.TimeCreated.SystemTime", "event", 1_795_251_601_000_000, None, 0,
                             "2026-11-21T09:00:01Z", "utc_by_format", "exact")


def nrec(at: int, *, host="ws01", channel="Security", artifact="evtx", lane="auth", columns=None, attrs=None,
         summary="로그온", times=(EVTX_TIME,), issues=()) -> frames.Record:
    columns = {"event_code": "4624", "outcome": "success"} if columns is None else columns
    attrs = {"record_id": 7} if attrs is None else attrs
    norm = frames.Norm(artifact, host, channel, lane, columns, attrs, summary, tuple(times), tuple(issues))
    return frames.Record(f"off:{at}", {"n": at}, f"r{at}".encode(), norm)
