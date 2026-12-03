"""The second alpha test (2026-12-02), CloudTrail (``flaws-cloudtrail``, 1.94 million events).

A ``StopLogging`` that AWS refused (``errorCode: AccessDenied``) drew the rule "CloudTrail logging stopped"
and made a gap of the log ("logging stopped, 18 seconds"), and each of them twice: the file holds the call
two times, with one ``eventID`` (CloudTrail delivers at least once).

    the rule and the gap are of a call that was done: one with an ``errorCode`` stopped nothing
    a record that is in a file a second time, byte for byte and under the same ``eventID``, is one event;
      how many were passed over is a warning of the stream
"""
from __future__ import annotations

import json

from casestrata.core import rules
from test_core_engine import case, ingest, query  # noqa: F401
from test_core_rules import NORM, served

__all__ = ["case"]

IDENTITY = {"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/level5", "userName": "level5"}
STOPPED = "cs-0008-cloudtrail-stopped"


def trail(*events: dict) -> bytes:
    base = {"eventVersion": "1.05", "awsRegion": "us-east-1", "recipientAccountId": "123456789012",
            "userIdentity": IDENTITY, "sourceIPAddress": "203.0.113.7", "userAgent": "aws-cli/1.16",
            "eventSource": "cloudtrail.amazonaws.com"}
    return json.dumps({"Records": [{**base, **e} for e in events]}).encode()


def call(name: str, at: str, event_id: str, refused: bool = False, **more) -> dict:
    event = {"eventTime": f"2019-06-07T11:{at}Z", "eventName": name, "eventID": event_id,
             "requestParameters": {"name": "summitroute-logs"}, **more}
    if refused:
        event.update(errorCode="AccessDenied", errorMessage="User: level5 is not authorized to perform: cloudtrail:" + name)
    return event


LIST_BEFORE = {"eventTime": "2019-06-07T11:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "eventID": "a-0"}
LIST_AFTER = {"eventTime": "2019-06-07T11:30:00Z", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "eventID": "a-9"}


def read(case, tmp_path, *events: dict):
    folder = tmp_path / "evidence"
    folder.mkdir()
    (folder / "trail.json").write_bytes(trail(*events))
    assert ingest(case, folder).state == "finished"


def detections(case) -> int:
    return query(case, "SELECT count(*) FROM detections d JOIN rules r ON r.rule_id = d.rule_id WHERE r.rule_uid = ?",
                 STOPPED)[0][0]


def gaps(case) -> list[tuple]:
    return query(case, "SELECT kind, start_us, end_us FROM unit_gaps ORDER BY gap_id")


def test_the_rule_is_of_a_call_that_was_done():
    digest = rules.builtin(NORM).sha256.hex()
    for name in ("StopLogging", "DeleteTrail"):
        done = served(trail(call(name, "04:25", "e-1")), "ct.json", digest)
        refused = served(trail(call(name, "04:25", "e-1", refused=True)), "ct.json", digest)
        assert done[0].norm.rules == (STOPPED,), name
        assert refused[0].norm.rules == (), name


def test_a_refused_stop_is_no_detection_and_no_gap_of_the_log(case, tmp_path):
    """What the report found: StopLogging and StartLogging, both refused, each in the file twice."""
    read(case, tmp_path, LIST_BEFORE,
         call("StopLogging", "04:25", "e-1", refused=True), call("StopLogging", "04:25", "e-1", refused=True),
         call("StartLogging", "04:43", "e-2", refused=True), call("StartLogging", "04:43", "e-2", refused=True), LIST_AFTER)
    assert detections(case) == 0
    assert gaps(case) == []


def test_a_stop_that_was_done_is_one_detection_and_one_gap_however_often_it_was_delivered(case, tmp_path):
    read(case, tmp_path, LIST_BEFORE, call("StopLogging", "04:25", "e-1"), call("StopLogging", "04:25", "e-1"), LIST_AFTER)
    assert query(case, "SELECT count(*) FROM events WHERE event_code = 'StopLogging'") == [(1,)]
    assert detections(case) == 1
    (gap,) = gaps(case)
    assert gap[0] == "logging_stopped" and gap[2] - gap[1] == (25 * 60 + 35) * 1_000_000      # to the next event
    # the record passed over is said: how many, and where the first was
    assert query(case, "SELECT severity, count, first_ref FROM ingest_warnings WHERE reason = 'duplicate_event'") == [
        ("info", 1, "rec:2")]
    assert query(case, "SELECT state, records_ok FROM streams WHERE parser = 'cloudtrail'") == [("completed", 3)]


def test_two_calls_are_two_events_even_in_one_second(case, tmp_path):
    """Another ``eventID`` is another call. Two stops in a second are two detections; the log stopped once."""
    read(case, tmp_path, LIST_BEFORE, call("StopLogging", "04:25", "e-1"), call("StopLogging", "04:25", "e-2"), LIST_AFTER)
    assert query(case, "SELECT count(*) FROM events WHERE event_code = 'StopLogging'") == [(2,)]
    assert detections(case) == 2
    assert len(gaps(case)) == 1


def test_a_record_under_the_same_id_that_differs_is_kept(case, tmp_path):
    """Only a copy is passed over. The same ``eventID`` on other content is not what AWS delivers twice:
    both are kept, as they are in the file."""
    read(case, tmp_path, LIST_BEFORE, call("StopLogging", "04:25", "e-1"),
         call("StopLogging", "04:25", "e-1", requestParameters={"name": "another-trail"}), LIST_AFTER)
    assert query(case, "SELECT count(*) FROM events WHERE event_code = 'StopLogging'") == [(2,)]
    assert query(case, "SELECT count(*) FROM ingest_warnings WHERE reason = 'duplicate_event'") == [(0,)]


def test_lines_of_events_are_read_the_same_way(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    events = json.loads(trail(LIST_BEFORE, call("DeleteTrail", "04:25", "e-1"), call("DeleteTrail", "04:25", "e-1"),
                              LIST_AFTER))["Records"]
    (folder / "trail.ndjson").write_bytes(b"".join(json.dumps(e).encode() + b"\n" for e in events))
    assert ingest(case, folder).state == "finished"
    assert query(case, "SELECT count(*) FROM events WHERE event_code = 'DeleteTrail'") == [(1,)]
    assert detections(case) == 1 and len(gaps(case)) == 1
