"""Timeliner (design spec 6.4): the basis order, zones, daylight saving, years, derived sources."""
import sqlite3
from datetime import date, datetime, timezone

import pytest

from casestrata.core import timeliner
from casestrata.core.store import schema
from casestrata.core.timeliner import TimeContext, TimeError, resolve

SEOUL = TimeContext(tz_name="Asia/Seoul", tz_basis="host_config")


def us(*args, tz=timezone.utc):
    return int(datetime(*args, tzinfo=tz).timestamp() * 1_000_000)


# ---------------------------------------------------------------- the order of bases

def test_an_offset_written_in_the_record_is_exact():
    got = resolve("2026-11-21T18:00:01.5+09:00", SEOUL)
    assert (got.ts_us, got.ts_naive_us, got.tz_basis, got.tz_conf) == (us(2026, 11, 21, 9, 0, 1, 500000), None,
                                                                       "explicit_offset", "exact")
    assert got.ts_raw == "2026-11-21T18:00:01.5+09:00"
    assert resolve("2026-11-21T09:00:01Z").tz_basis == "explicit_offset"
    assert resolve("2026-11-21 09:00:01 -0130").ts_us == us(2026, 11, 21, 10, 30, 1)


def test_a_format_that_is_utc_by_definition():
    got = resolve("2026-11-21T09:00:01.1234567Z", fmt="utc")
    assert (got.ts_us, got.tz_basis, got.tz_conf) == (us(2026, 11, 21, 9, 0, 1, 123456), "utc_by_format", "exact")
    assert resolve("2026-11-21 09:00:01", fmt="utc").ts_us == us(2026, 11, 21, 9, 0, 1)
    with pytest.raises(TimeError):
        resolve("2026-11-21T09:00:01+09:00", fmt="utc")


def test_an_exports_wall_clock_with_the_offset_found_for_it_is_read_and_kept_as_written():
    """Patch 9-2: the NXLog profile gives EventTime as written with the offset the record's readings of the
    collector's clock give. Read in a derived stream (external_tool, assumed); an original stream refuses it."""
    got = resolve("2026-11-21 05:00:01-04:00", TimeContext(origin="tool_output"), fmt="utc")
    assert (got.ts_us, got.tz_basis, got.tz_conf, got.ts_raw) == (us(2026, 11, 21, 9, 0, 1), "external_tool",
                                                                  "assumed", "2026-11-21 05:00:01-04:00")
    with pytest.raises(TimeError):
        resolve("2026-11-21 05:00:01-04:00", TimeContext(origin="original"), fmt="utc")


@pytest.mark.parametrize(("raw", "fmt", "expect"), [
    (133_000_000_000_000_000, "filetime", datetime(2022, 6, 18, 4, 26, 40)),  # 13.3e9 s - 11644473600 s
    ("0x01D8_0000".replace("_", "") + "00000000", "filetime", None),
    ("1700000000", "epoch", datetime(2023, 11, 14, 22, 13, 20)),
    (1700000000.25, "epoch", datetime(2023, 11, 14, 22, 13, 20, 250000)),
    ("1700000000123", "epoch_ms", datetime(2023, 11, 14, 22, 13, 20, 123000)),
    (1700000000123456, "epoch_us", datetime(2023, 11, 14, 22, 13, 20, 123456)),
    (1700000000123456789, "epoch_ns", datetime(2023, 11, 14, 22, 13, 20, 123456)),
    (-1, "epoch", datetime(1969, 12, 31, 23, 59, 59)),
])
def test_counts_since_an_epoch_are_utc_by_format(raw, fmt, expect):
    got = resolve(raw, SEOUL, fmt)
    assert (got.tz_basis, got.tz_conf) == ("utc_by_format", "exact")
    if expect is not None:
        assert got.ts_us == int(expect.replace(tzinfo=timezone.utc).timestamp() * 1_000_000)


@pytest.mark.parametrize(("raw", "fmt"), [
    (0, "filetime"), (-5, "filetime"), (1.5, "filetime"), ("x", "filetime"), (True, "epoch"), (None, "epoch"),
    (10 ** 30, "epoch"), ("2026-13-01T00:00:00", "iso"), ("2026-02-30 00:00:00", "auto"), ("yesterday", "auto"),
    ("2026-11-21T09:00:00+25:00", "auto"), (datetime(2026, 1, 1), "auto"), (20261121, "iso"), ("x", "julian"),
    ("Nov 21 09:00:01", "iso"), ("Foo 21 09:00:01", "syslog"),
])
def test_values_that_are_not_times_of_their_format(raw, fmt):
    with pytest.raises(TimeError):
        resolve(raw, TimeContext(year_hint=date(2026, 12, 1)), fmt)


def test_a_wall_clock_takes_the_zone_a_human_or_the_host_gave():
    host = resolve("2026-11-21 18:00:01", SEOUL)
    assert (host.ts_us, host.tz_basis, host.tz_conf) == (us(2026, 11, 21, 9, 0, 1), "host_config", "derived")
    human = resolve("2026-11-21 18:00:01", TimeContext(tz_name="Korea Standard Time", tz_basis="user_override"))
    assert (human.ts_us, human.tz_basis, human.tz_conf) == (us(2026, 11, 21, 9, 0, 1), "user_override", "derived")


def test_a_wall_clock_without_a_zone_is_kept_naive_never_guessed():
    for ctx in (TimeContext(), TimeContext(tz_name="Asia/Seoul"), TimeContext(tz_name="Nowhere/City", tz_basis="host_config"),
                TimeContext(tz_name="Asia/Seoul", tz_basis="guess")):
        got = resolve("2026-11-21 18:00:01", ctx)
        assert (got.ts_us, got.ts_naive_us, got.tz_basis, got.tz_conf) == (
            None, us(2026, 11, 21, 18, 0, 1), "unknown", "ambiguous")


def test_other_text_forms():
    assert resolve("2026/11/21 18:00:01", SEOUL).ts_us == us(2026, 11, 21, 9, 0, 1)
    assert resolve("21/Nov/2026:18:00:01 +0900").ts_us == us(2026, 11, 21, 9, 0, 1)
    assert resolve("2026-11-21", SEOUL).ts_us == us(2026, 11, 20, 15, 0, 0)


# ---------------------------------------------------------------- daylight saving

@pytest.mark.parametrize("wall", ["2026-11-01 01:30:00", "2026-03-08 02:30:00"])
def test_a_wall_clock_in_a_dst_change_is_lowered_with_an_hour_of_doubt(wall):
    got = resolve(wall, TimeContext(tz_name="America/New_York", tz_basis="host_config"))
    assert (got.tz_basis, got.tz_conf, got.ts_unc_us) == ("host_config", "assumed", timeliner.DST_UNCERTAINTY_US)
    assert got.ts_us is not None


def test_a_wall_clock_outside_the_change_is_not_doubted():
    got = resolve("2026-11-01 03:30:00", TimeContext(tz_name="America/New_York", tz_basis="host_config"))
    assert (got.ts_us, got.tz_conf, got.ts_unc_us) == (us(2026, 11, 1, 8, 30), "derived", 0)


# ---------------------------------------------------------------- years

def test_a_time_without_a_year_takes_the_year_of_the_hint_or_the_one_before():
    ctx = TimeContext(tz_name="Asia/Seoul", tz_basis="host_config", year_hint=date(2026, 1, 2))
    january = resolve("Jan  2 09:00:00", ctx, "syslog")
    december = resolve("Dec 31 23:59:59.25", ctx, "syslog")
    assert (january.ts_us, january.tz_basis, january.tz_conf) == (us(2026, 1, 2, 0, 0), "year_assumed", "assumed")
    assert december.ts_us == us(2025, 12, 31, 14, 59, 59, 250000)
    assert resolve("Nov 21 09:00:01", ctx).tz_basis == "year_assumed"  # auto knows the form


def test_a_time_without_a_year_or_zone_stays_unknown():
    no_year = resolve("Nov 21 09:00:01", SEOUL, "syslog")
    assert (no_year.ts_us, no_year.ts_naive_us, no_year.tz_basis) == (None, None, "unknown")
    no_zone = resolve("Nov 21 09:00:01", TimeContext(year_hint=date(2026, 12, 1)), "syslog")
    assert (no_zone.ts_us, no_zone.ts_naive_us, no_zone.tz_basis) == (None, us(2026, 11, 21, 9, 0, 1), "unknown")


def test_29_february_of_a_year_without_one_is_not_a_time():
    with pytest.raises(TimeError):
        resolve("Feb 29 10:00:00", TimeContext(tz_name="UTC", tz_basis="host_config", year_hint=date(2026, 3, 1)),
                "syslog")
    assert resolve("Feb 29 10:00:00", TimeContext(tz_name="UTC", tz_basis="host_config",
                                                  year_hint=date(2028, 3, 1)), "syslog").ts_us == us(2028, 2, 29, 10)


@pytest.mark.parametrize(("month", "day", "year"), [(1, 2, 2026), (1, 3, 2025), (12, 31, 2025), (1, 1, 2026)])
def test_year_for(month, day, year):
    assert timeliner.year_for(month, day, date(2026, 1, 2)) == year


# ---------------------------------------------------------------- derived sources (5.10)

@pytest.mark.parametrize("origin", ["tool_output", "query_export"])
def test_a_derived_source_never_gets_above_assumed(origin):
    for raw, fmt in (("2026-11-21T09:00:01Z", "auto"), ("2026-11-21T18:00:01+09:00", "auto"),
                     ("2026-11-21T09:00:01Z", "utc"), (1700000000, "epoch")):
        got = resolve(raw, TimeContext(origin=origin, tz_name="Asia/Seoul", tz_basis="host_config"), fmt)
        assert (got.tz_basis, got.tz_conf) == ("external_tool", "assumed")
    naive = resolve("2026-11-21 09:00:01", TimeContext(origin=origin, tz_name="Asia/Seoul", tz_basis="host_config"))
    assert (naive.ts_us, naive.tz_basis) == (None, "unknown")
    yearless = resolve("Nov 21 09:00:01", TimeContext(origin=origin, tz_name="UTC", tz_basis="host_config",
                                                      year_hint=date(2026, 12, 1)))
    assert yearless.tz_basis == "unknown"


def test_a_human_zone_for_a_derived_source_makes_it_derived():
    ctx = TimeContext(origin="query_export", tz_name="Asia/Seoul", tz_basis="user_override")
    naive = resolve("2026-11-21 18:00:01", ctx)
    assert (naive.ts_us, naive.tz_basis, naive.tz_conf) == (us(2026, 11, 21, 9, 0, 1), "user_override", "derived")
    written = resolve("2026-11-21T09:00:01Z", ctx)
    assert (written.ts_us, written.tz_basis, written.tz_conf) == (us(2026, 11, 21, 9, 0, 1), "user_override", "derived")
    dst = resolve("2026-11-01 01:30:00", TimeContext(origin="tool_output", tz_name="America/New_York",
                                                     tz_basis="user_override"))
    assert (dst.tz_conf, dst.ts_unc_us) == ("assumed", timeliner.DST_UNCERTAINTY_US)


# ---------------------------------------------------------------- zones

def test_windows_zone_names():
    assert timeliner.windows_zone("Korea Standard Time") == "Asia/Seoul"
    assert timeliner.windows_zone(" Pacific Standard Time ") == "America/Los_Angeles"
    assert timeliner.windows_zone("No Such Time") is None
    assert timeliner.windows_zone(None) is None
    for name in timeliner.WINDOWS_ZONES.values():
        assert timeliner.zone(name) is not None, name
    assert timeliner.zone("") is None
    assert timeliner.zone("../etc/passwd") is None


# ---------------------------------------------------------------- what the database accepts

def _evidence():
    conn = sqlite3.connect(":memory:")
    conn.executescript(schema.ddl("evidence"))
    conn.execute("INSERT INTO meta VALUES ('generation', '0')")
    conn.execute("INSERT INTO evidence_roots (root_id, label, kind, registered_path, approval_uid, registered_at) "
                 "VALUES (1, 'r', 'dir', 'x', 'a', 't')")
    conn.execute("INSERT INTO hosts (host_id, name) VALUES (1, 'ws01')")
    for stream_id, origin in ((1, "original"), (2, "tool_output")):
        conn.execute("INSERT INTO streams (stream_id, root_id, lineage, origin, state, discovered_at) "
                     "VALUES (?, 1, ?, ?, 'running', 't')", (stream_id, f"root:r/{stream_id}", origin))
    conn.execute("INSERT INTO log_units (unit_id, artifact) VALUES (1, 'text')")
    conn.execute("INSERT INTO log_units (unit_id, artifact, scope, coverage_basis) VALUES (2, 'text', 'tool', 'none')")
    conn.execute("INSERT INTO records_raw (raw_id, codec, payload) VALUES (1, 0, x'00')")
    return conn


def _insert(conn, value, stream_id=1, ref="r"):
    conn.execute(
        "INSERT INTO events (event_uid, stream_id, unit_id, raw_id, record_ref, ts_field, ts_us, ts_naive_us, "
        "ts_unc_us, ts_raw, time_kind, tz_basis, tz_conf, host_id, artifact, lane) "
        "VALUES (randomblob(16), ?, ?, 1, ?, 't', ?, ?, ?, ?, 'event', ?, ?, 1, 'text', 'other')",
        (stream_id, stream_id, ref, value.ts_us, value.ts_naive_us, value.ts_unc_us, value.ts_raw, value.tz_basis,
         value.tz_conf))


def test_every_value_the_timeliner_gives_passes_the_events_checks():
    conn = _evidence()
    contexts = [TimeContext(), SEOUL, TimeContext(origin="tool_output"),
                TimeContext(tz_name="America/New_York", tz_basis="user_override", year_hint=date(2026, 12, 1))]
    values = [("2026-11-21T09:00:01Z", "auto"), ("2026-11-21 09:00:01", "auto"), ("2026-11-01 01:30:00", "iso"),
              ("Nov 21 09:00:01", "syslog"), (133_000_000_000_000_000, "filetime"), (1700000000, "epoch")]
    n = 0
    for ctx in contexts:
        for raw, fmt in values:
            _insert(conn, resolve(raw, ctx, fmt), ref=str(n))
            n += 1
    assert conn.execute("SELECT count(*) FROM events WHERE ts_us IS NOT NULL AND ts_naive_us IS NOT NULL").fetchone()[0] == 0


def test_resolve_time_gives_a_zone_to_the_naive_events_of_original_streams_only():
    conn = _evidence()
    no_zone = TimeContext(year_hint=date(2026, 12, 1))
    _insert(conn, resolve("2026-11-21 18:00:01", no_zone), ref="a")
    _insert(conn, resolve("Nov 21 18:00:01", no_zone, "syslog"), ref="b")
    _insert(conn, resolve("2026-11-21T09:00:01Z", no_zone), ref="c")
    _insert(conn, resolve("2026-11-21 18:00:01", TimeContext(origin="tool_output")), stream_id=2, ref="d")
    changed = timeliner.resolve_time(conn, 1, "Korea Standard Time", "host_config", rev=7)
    assert changed == 2
    rows = dict((ref, row) for ref, *row in conn.execute(
        "SELECT record_ref, ts_us, ts_naive_us, tz_basis, tz_conf, interp_rev FROM events"))
    assert rows["a"] == [us(2026, 11, 21, 9, 0, 1), None, "host_config", "derived", 7]
    assert rows["b"] == [us(2026, 11, 21, 9, 0, 1), None, "year_assumed", "assumed", 7]
    assert rows["c"][2:] == ["explicit_offset", "exact", 0]
    assert rows["d"][1:] == [us(2026, 11, 21, 9, 0, 1) + 9 * 3600 * 1_000_000, "unknown", "ambiguous", 0]


def test_resolve_time_takes_only_a_known_zone_and_a_zone_basis():
    conn = _evidence()
    with pytest.raises(ValueError):
        timeliner.resolve_time(conn, 1, "Mars/Olympus", "host_config", rev=1)
    with pytest.raises(ValueError):
        timeliner.resolve_time(conn, 1, "Asia/Seoul", "explicit_offset", rev=1)
