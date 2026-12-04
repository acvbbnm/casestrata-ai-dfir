"""Timeliner: the only module that turns a time as a record wrote it into the time columns of an event
(docs/spec/05_DESIGN_SPEC.md 6.4).

    resolve(raw, ctx, fmt)  ->  TimeValue(ts_us, ts_naive_us, ts_unc_us, tz_basis, tz_conf, ts_raw)

The basis of a time is fixed by order, never by a guess about the data:

    1 explicit_offset  exact      the record wrote an offset or Z
    2 utc_by_format    exact      the format is UTC by definition (FILETIME, EVTX SystemTime, epoch)
    3 user_override    derived    a human set the stream's or host's time zone
    4 host_config      derived    the host's own evidence gave its time zone (SYSTEM hive, /etc/timezone)
    5 external_tool    assumed    a derived source (tool output, export) wrote UTC or an offset
    6 year_assumed     assumed    a time without a year was given one from the file's date (zone from 3
                                  or 4); a person's year makes it 3 (``user_zone``)
    7 unknown          ambiguous  no basis: ts_us stays NULL, the wall clock goes to ts_naive_us

A derived stream (origin other than 'original') never gets above 5: the offset in it was written by the
tool or the SIEM pipeline, not by the log. A human's zone for it makes it 3.

Times inside a daylight-saving change are lowered to ``assumed`` with an hour of uncertainty. Zones
are IANA names read with ``zoneinfo`` (the ``tzdata`` package on Windows); Windows zone names are
turned into IANA names by ``WINDOWS_ZONES``.

This module imports no database: ``resolve_time`` works on a connection it is handed, inside the
caller's transaction.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

EPOCH = datetime(1970, 1, 1)                 # naive: every wall clock here is naive until a zone is known
FILETIME_EPOCH = datetime(1601, 1, 1)
US = timedelta(microseconds=1)
DST_UNCERTAINTY_US = 3_600_000_000           # the hour that is told twice, or not at all
UNCERTAINTY_MAX_US = DST_UNCERTAINTY_US       # the most uncertain a time given here is (``_local`` alone gives any)
RESOLVE_CHUNK = 5000                          # events ``resolve_time`` reads and writes at a time
YEAR_MIN, YEAR_MAX = 1970, 9999             # the years a person may give to times written without one
BASES = ("explicit_offset", "utc_by_format", "user_override", "host_config", "external_tool",
         "year_assumed", "unknown")
CONFIDENCES = ("exact", "derived", "assumed", "ambiguous")
ZONE_BASES = ("user_override", "host_config")
# What a mapping can say a time field is (normalize: time[].format).
FORMATS = ("auto", "iso", "utc", "filetime", "webkit", "epoch", "epoch_ms", "epoch_us", "epoch_ns", "syslog")
# webkit: microseconds since 1601-01-01 UTC (Chromium's history and download times)
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                      "nov", "dec"), 1)}
_ISO = re.compile(
    r"(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})(?:[T ](?P<h>\d{2}):(?P<mi>\d{2})(?::(?P<s>\d{2})(?:[.,](?P<f>\d{1,9}))?)?)?"
    r"\s*(?P<z>Z|z|UTC|GMT|[+-]\d{2}(?::?\d{2})?)?")
_SLASH = re.compile(r"(?P<y>\d{4})/(?P<mo>\d{2})/(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
                    r"(?:[.,](?P<f>\d{1,9}))?\s*(?P<z>Z|[+-]\d{2}:?\d{2})?")
_APACHE = re.compile(r"(?P<d>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<y>\d{4}):(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
                     r"\s*(?P<z>[+-]\d{4})?")
_SYSLOG = re.compile(r"(?P<mon>[A-Za-z]{3})\s+(?P<d>\d{1,2})\s+(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
                     r"(?:\.(?P<f>\d{1,6}))?")

# Windows time zone names (the SYSTEM hive's TimeZoneKeyName) to IANA, after the CLDR windowsZones
# table, territory 001.
WINDOWS_ZONES = {
    "Dateline Standard Time": "Etc/GMT+12", "UTC-11": "Etc/GMT+11", "Aleutian Standard Time": "America/Adak",
    "Hawaiian Standard Time": "Pacific/Honolulu", "Marquesas Standard Time": "Pacific/Marquesas",
    "Alaskan Standard Time": "America/Anchorage", "UTC-09": "Etc/GMT+9", "UTC-08": "Etc/GMT+8",
    "Pacific Standard Time (Mexico)": "America/Tijuana", "Pacific Standard Time": "America/Los_Angeles",
    "US Mountain Standard Time": "America/Phoenix", "Mountain Standard Time (Mexico)": "America/Mazatlan",
    "Mountain Standard Time": "America/Denver", "Yukon Standard Time": "America/Whitehorse",
    "Central America Standard Time": "America/Guatemala", "Central Standard Time": "America/Chicago",
    "Easter Island Standard Time": "Pacific/Easter", "Central Standard Time (Mexico)": "America/Mexico_City",
    "Canada Central Standard Time": "America/Regina", "SA Pacific Standard Time": "America/Bogota",
    "Eastern Standard Time (Mexico)": "America/Cancun", "Eastern Standard Time": "America/New_York",
    "Haiti Standard Time": "America/Port-au-Prince", "Cuba Standard Time": "America/Havana",
    "US Eastern Standard Time": "America/Indiana/Indianapolis", "Turks And Caicos Standard Time": "America/Grand_Turk",
    "Paraguay Standard Time": "America/Asuncion", "Atlantic Standard Time": "America/Halifax",
    "Venezuela Standard Time": "America/Caracas", "Central Brazilian Standard Time": "America/Cuiaba",
    "SA Western Standard Time": "America/La_Paz", "Pacific SA Standard Time": "America/Santiago",
    "Newfoundland Standard Time": "America/St_Johns", "Tocantins Standard Time": "America/Araguaina",
    "E. South America Standard Time": "America/Sao_Paulo", "SA Eastern Standard Time": "America/Cayenne",
    "Argentina Standard Time": "America/Buenos_Aires", "Greenland Standard Time": "America/Godthab",
    "Montevideo Standard Time": "America/Montevideo", "Magallanes Standard Time": "America/Punta_Arenas",
    "Saint Pierre Standard Time": "America/Miquelon", "Bahia Standard Time": "America/Bahia",
    "UTC-02": "Etc/GMT+2", "Azores Standard Time": "Atlantic/Azores", "Cape Verde Standard Time": "Atlantic/Cape_Verde",
    "UTC": "Etc/UTC", "GMT Standard Time": "Europe/London", "Greenwich Standard Time": "Atlantic/Reykjavik",
    "Sao Tome Standard Time": "Africa/Sao_Tome", "Morocco Standard Time": "Africa/Casablanca",
    "W. Europe Standard Time": "Europe/Berlin", "Central Europe Standard Time": "Europe/Budapest",
    "Romance Standard Time": "Europe/Paris", "Central European Standard Time": "Europe/Warsaw",
    "W. Central Africa Standard Time": "Africa/Lagos", "Jordan Standard Time": "Asia/Amman",
    "GTB Standard Time": "Europe/Bucharest", "Middle East Standard Time": "Asia/Beirut",
    "Egypt Standard Time": "Africa/Cairo", "E. Europe Standard Time": "Europe/Chisinau",
    "Syria Standard Time": "Asia/Damascus", "West Bank Standard Time": "Asia/Hebron",
    "South Africa Standard Time": "Africa/Johannesburg", "FLE Standard Time": "Europe/Kiev",
    "Israel Standard Time": "Asia/Jerusalem", "South Sudan Standard Time": "Africa/Juba",
    "Kaliningrad Standard Time": "Europe/Kaliningrad", "Sudan Standard Time": "Africa/Khartoum",
    "Libya Standard Time": "Africa/Tripoli", "Namibia Standard Time": "Africa/Windhoek",
    "Arabic Standard Time": "Asia/Baghdad", "Turkey Standard Time": "Europe/Istanbul",
    "Arab Standard Time": "Asia/Riyadh", "Belarus Standard Time": "Europe/Minsk",
    "Russian Standard Time": "Europe/Moscow", "E. Africa Standard Time": "Africa/Nairobi",
    "Volgograd Standard Time": "Europe/Volgograd", "Iran Standard Time": "Asia/Tehran",
    "Arabian Standard Time": "Asia/Dubai", "Astrakhan Standard Time": "Europe/Astrakhan",
    "Azerbaijan Standard Time": "Asia/Baku", "Russia Time Zone 3": "Europe/Samara",
    "Mauritius Standard Time": "Indian/Mauritius", "Saratov Standard Time": "Europe/Saratov",
    "Georgian Standard Time": "Asia/Tbilisi", "Caucasus Standard Time": "Asia/Yerevan",
    "Afghanistan Standard Time": "Asia/Kabul", "West Asia Standard Time": "Asia/Tashkent",
    "Qyzylorda Standard Time": "Asia/Qyzylorda", "Ekaterinburg Standard Time": "Asia/Yekaterinburg",
    "Pakistan Standard Time": "Asia/Karachi", "India Standard Time": "Asia/Calcutta",
    "Sri Lanka Standard Time": "Asia/Colombo", "Nepal Standard Time": "Asia/Katmandu",
    "Central Asia Standard Time": "Asia/Bishkek", "Bangladesh Standard Time": "Asia/Dhaka",
    "Omsk Standard Time": "Asia/Omsk", "Myanmar Standard Time": "Asia/Rangoon",
    "SE Asia Standard Time": "Asia/Bangkok", "Altai Standard Time": "Asia/Barnaul",
    "W. Mongolia Standard Time": "Asia/Hovd", "North Asia Standard Time": "Asia/Krasnoyarsk",
    "N. Central Asia Standard Time": "Asia/Novosibirsk", "Tomsk Standard Time": "Asia/Tomsk",
    "China Standard Time": "Asia/Shanghai", "North Asia East Standard Time": "Asia/Irkutsk",
    "Singapore Standard Time": "Asia/Singapore", "W. Australia Standard Time": "Australia/Perth",
    "Taipei Standard Time": "Asia/Taipei", "Ulaanbaatar Standard Time": "Asia/Ulaanbaatar",
    "Aus Central W. Standard Time": "Australia/Eucla", "Transbaikal Standard Time": "Asia/Chita",
    "Tokyo Standard Time": "Asia/Tokyo", "North Korea Standard Time": "Asia/Pyongyang",
    "Korea Standard Time": "Asia/Seoul", "Yakutsk Standard Time": "Asia/Yakutsk",
    "Cen. Australia Standard Time": "Australia/Adelaide", "AUS Central Standard Time": "Australia/Darwin",
    "E. Australia Standard Time": "Australia/Brisbane", "AUS Eastern Standard Time": "Australia/Sydney",
    "West Pacific Standard Time": "Pacific/Port_Moresby", "Tasmania Standard Time": "Australia/Hobart",
    "Vladivostok Standard Time": "Asia/Vladivostok", "Lord Howe Standard Time": "Australia/Lord_Howe",
    "Bougainville Standard Time": "Pacific/Bougainville", "Russia Time Zone 10": "Asia/Srednekolymsk",
    "Magadan Standard Time": "Asia/Magadan", "Norfolk Standard Time": "Pacific/Norfolk",
    "Sakhalin Standard Time": "Asia/Sakhalin", "Central Pacific Standard Time": "Pacific/Guadalcanal",
    "Russia Time Zone 11": "Asia/Kamchatka", "New Zealand Standard Time": "Pacific/Auckland",
    "UTC+12": "Etc/GMT-12", "Fiji Standard Time": "Pacific/Fiji", "Chatham Islands Standard Time": "Pacific/Chatham",
    "UTC+13": "Etc/GMT-13", "Tonga Standard Time": "Pacific/Tongatapu", "Samoa Standard Time": "Pacific/Apia",
    "Line Islands Standard Time": "Pacific/Kiritimati",
}


@dataclass(frozen=True)
class TimeContext:
    """What the stream tells the Timeliner besides the value."""
    origin: str = "original"              # streams.origin
    tz_name: str | None = None            # an IANA zone, when a human or the host's evidence gave one
    tz_basis: str | None = None           # 'user_override' | 'host_config', with tz_name
    year_hint: date | None = None         # the latest date the stream can hold (file mtime, collection)


@dataclass(frozen=True)
class TimeValue:
    ts_us: int | None
    ts_naive_us: int | None
    ts_unc_us: int
    tz_basis: str
    tz_conf: str
    ts_raw: str | None


@dataclass(frozen=True)
class _Parsed:
    wall: datetime | None            # naive; the instant itself when ``utc`` or ``offset``
    offset: timedelta | None         # written in the record
    utc: bool                        # the format defines UTC
    yearless: tuple[int, int, int, int, int, int] | None = None  # month, day, h, m, s, us without a year
    utc_claimed: bool = False        # a UTC format, and the text says another offset


class TimeError(ValueError):
    """A value that is not a time of the format it is said to be."""


def windows_zone(name: str) -> str | None:
    """The IANA name for a Windows zone name, or None."""
    return WINDOWS_ZONES.get(name.strip()) if isinstance(name, str) else None


def zone(name: str) -> ZoneInfo | None:
    """The zone of an IANA name (or a Windows name), or None when neither is known."""
    if not isinstance(name, str) or not name.strip():
        return None
    name = windows_zone(name) or name.strip()
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return None


def _micros(fraction: str | None) -> int:
    return int((fraction or "0")[:6].ljust(6, "0"))


def _offset(text: str | None) -> timedelta | None:
    if not text:
        return None
    if text.upper() in ("Z", "UTC", "GMT"):
        return timedelta(0)
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    hours, minutes = int(digits[:2]), int(digits[2:4] or 0)
    if hours > 23 or minutes > 59:
        raise TimeError("offset out of range")
    return sign * timedelta(hours=hours, minutes=minutes)


def _wall(y: str, mo: str, d: str, h: str | None, mi: str | None, s: str | None, f: str | None) -> datetime:
    try:
        return datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(s or 0), _micros(f))
    except ValueError as exc:
        raise TimeError(str(exc)) from None


def _number(raw: Any) -> int | float:
    if isinstance(raw, bool):
        raise TimeError("not a number")
    if isinstance(raw, (int, float)):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        try:
            return int(text, 16) if text[:2].lower() == "0x" else (float(text) if "." in text else int(text))
        except ValueError:
            raise TimeError("not a number") from None
    raise TimeError("not a number")


def _since(start: datetime, count: int | float, unit: timedelta) -> datetime:
    try:
        return start + count * unit if isinstance(count, int) else start + timedelta(microseconds=round(count * (unit / US)))
    except OverflowError:
        raise TimeError("out of range") from None


def _parse_text(text: str, fmt: str) -> _Parsed:
    if fmt == "syslog" or (fmt == "auto" and _SYSLOG.fullmatch(text)):
        hit = _SYSLOG.fullmatch(text)
        if not hit or hit["mon"].lower() not in MONTHS:
            raise TimeError("not a syslog time")
        parts = (MONTHS[hit["mon"].lower()], int(hit["d"]), int(hit["h"]), int(hit["mi"]), int(hit["s"]),
                 _micros(hit["f"]))
        return _Parsed(None, None, False, parts)
    for pattern in (_ISO, _SLASH) if fmt in ("auto", "iso", "utc") else (_ISO,):
        hit = pattern.fullmatch(text)
        if hit:
            wall = _wall(hit["y"], hit["mo"], hit["d"], hit["h"], hit["mi"], hit["s"], hit["f"])
            offset = _offset(hit["z"])
            if fmt == "utc":
                if offset not in (None, timedelta(0)):
                    # refused in an original stream (resolve); an export's profile writes the wall clock of the
                    # host with the offset it found for it (patch 9-2, NXLog's EventTime)
                    return _Parsed(wall, offset, False, utc_claimed=True)
                return _Parsed(wall, None, True)
            return _Parsed(wall, offset, False)
    if fmt == "auto":
        hit = _APACHE.fullmatch(text)
        if hit and hit["mon"].lower() in MONTHS:
            wall = _wall(hit["y"], str(MONTHS[hit["mon"].lower()]), hit["d"], hit["h"], hit["mi"], hit["s"], None)
            return _Parsed(wall, _offset(hit["z"]), False)
    raise TimeError("not a time this format knows")


def _parse(raw: Any, fmt: str) -> _Parsed:
    if fmt not in FORMATS:
        raise TimeError(f"unknown format {fmt}")
    if fmt == "filetime":
        count = _number(raw)
        if not isinstance(count, int) or count <= 0:
            raise TimeError("not a FILETIME")
        return _Parsed(_since(FILETIME_EPOCH, count // 10, US), None, True)
    if fmt == "webkit":
        count = _number(raw)
        if not isinstance(count, int) or count <= 0:
            raise TimeError("not a WebKit time")
        return _Parsed(_since(FILETIME_EPOCH, count, US), None, True)
    if fmt.startswith("epoch"):
        unit = {"epoch": timedelta(seconds=1), "epoch_ms": timedelta(milliseconds=1), "epoch_us": US,
                "epoch_ns": None}[fmt]
        count = _number(raw)
        wall = _since(EPOCH, count // 1000 if isinstance(count, int) else count / 1000, US) if unit is None \
            else _since(EPOCH, count, unit)
        return _Parsed(wall, None, True)
    if isinstance(raw, datetime):  # never from a parser (6.1); refused so that no code path guesses
        raise TimeError("a date object is not a recorded time")
    if not isinstance(raw, str):
        raise TimeError("a time of this format is text")
    return _parse_text(raw.strip(), fmt)


def _us(wall: datetime) -> int:
    return (wall - EPOCH) // US


def _local(wall: datetime, tz: ZoneInfo) -> tuple[int, int]:
    """(UTC microseconds, uncertainty) of a wall clock in ``tz``: an hour when the wall clock is told
    twice (fall back) or never (spring forward)."""
    early, late = wall.replace(tzinfo=tz, fold=0), wall.replace(tzinfo=tz, fold=1)
    unc = 0 if early.utcoffset() == late.utcoffset() else DST_UNCERTAINTY_US
    return _us(early.astimezone(timezone.utc).replace(tzinfo=None)), unc


def year_for(month: int, day: int, hint: date) -> int:
    """The year of a month and day that cannot be later than ``hint``: the hint's year, or the one
    before when the day would fall after the hint (a log that ran over New Year)."""
    return hint.year if (month, day) <= (hint.month, hint.day) else hint.year - 1


def _unknown(raw_text: str | None, naive: int | None) -> TimeValue:
    return TimeValue(None, naive, 0, "unknown", "ambiguous", raw_text)


def resolve(raw: Any, ctx: TimeContext = TimeContext(), fmt: str = "auto") -> TimeValue:
    """The time columns of one recorded time. Raises ``TimeError`` when ``raw`` is not a time of
    ``fmt``; the caller keeps the event without a time and counts a timelining warning."""
    raw_text = None if raw is None else str(raw)
    parsed = _parse(raw, fmt)
    derived = ctx.origin != "original"
    if parsed.utc_claimed and not derived:
        raise TimeError("a UTC format with another offset")
    tz = zone(ctx.tz_name) if ctx.tz_name and ctx.tz_basis in ZONE_BASES else None
    try:
        if parsed.yearless is not None:
            if ctx.year_hint is None:
                return _unknown(raw_text, None)
            month, day, h, m, s, us = parsed.yearless
            try:
                wall = datetime(year_for(month, day, ctx.year_hint), month, day, h, m, s, us)
            except ValueError:  # 29 February of a year that has none
                raise TimeError("no such day in the year it was given") from None
            if tz is None or derived:
                return _unknown(raw_text, _us(wall))
            ts, unc = _local(wall, tz)
            return TimeValue(ts, None, unc, "year_assumed", "assumed", raw_text)
        wall = parsed.wall
        instant = None
        if parsed.offset is not None:
            instant = _us(wall - parsed.offset)
        elif parsed.utc:
            instant = _us(wall)
        if derived:
            if ctx.tz_basis == "user_override" and tz is not None:
                if instant is not None:
                    return TimeValue(instant, None, 0, "user_override", "derived", raw_text)
                ts, unc = _local(wall, tz)
                return TimeValue(ts, None, unc, "user_override", "derived" if not unc else "assumed", raw_text)
            if instant is not None:
                return TimeValue(instant, None, 0, "external_tool", "assumed", raw_text)
            return _unknown(raw_text, _us(wall))
        if parsed.offset is not None:
            return TimeValue(instant, None, 0, "explicit_offset", "exact", raw_text)
        if parsed.utc:
            return TimeValue(instant, None, 0, "utc_by_format", "exact", raw_text)
        if tz is None:
            return _unknown(raw_text, _us(wall))
        ts, unc = _local(wall, tz)
        return TimeValue(ts, None, unc, ctx.tz_basis, "derived" if not unc else "assumed", raw_text)
    except OverflowError:
        raise TimeError("out of range") from None


def resolve_time(conn: Any, host_id: int, tz_name: str, tz_basis: str, rev: int) -> int:
    """Give a zone to the naive events of a host whose zone is now known (6.4, "순서 의존 해소").

    Only events of original streams that have no basis yet (``tz_basis='unknown'`` with a wall clock)
    change; derived streams keep theirs (5.10). Runs inside the caller's transaction on ``conn``;
    ``rev`` is the interp_revisions row the caller made. Returns how many events changed.
    """
    if tz_basis not in ZONE_BASES:
        raise ValueError("a host's zone comes from a human or from the host's own evidence")
    tz = zone(tz_name)
    if tz is None:
        raise ValueError(f"unknown time zone {tz_name!r}")
    # RESOLVE_CHUNK events at a time, by event_id (patch 9-1): a host of millions of events is never held whole
    done, after = 0, -1
    while True:
        rows = list(conn.execute(
            "SELECT e.event_id, e.ts_naive_us, e.ts_raw FROM events e JOIN streams s ON s.stream_id = e.stream_id "
            "WHERE e.host_id = ? AND e.tz_basis = 'unknown' AND e.ts_naive_us IS NOT NULL AND s.origin = 'original' "
            "AND e.event_id > ? ORDER BY e.event_id LIMIT ?", (host_id, after, RESOLVE_CHUNK)))
        if not rows:
            return done
        changed = []
        for event_id, naive, raw in rows:
            ts, unc = _local(EPOCH + naive * US, tz)
            if isinstance(raw, str) and _SYSLOG.fullmatch(raw.strip()):  # its year was given, not written
                changed.append((ts, unc, "year_assumed", "assumed", rev, event_id))
            else:
                changed.append((ts, unc, tz_basis, "derived" if not unc else "assumed", rev, event_id))
        conn.executemany("UPDATE events SET ts_us = ?, ts_naive_us = NULL, ts_unc_us = ?, tz_basis = ?, tz_conf = ?, "
                         "interp_rev = ? WHERE event_id = ?", changed)
        done += len(changed)
        after = rows[-1][0]


def yearless(raw: Any) -> tuple[int, int, int, int, int, int] | None:
    """(month, day, h, m, s, us) of a time written without a year (a BSD syslog time), or None."""
    if not isinstance(raw, str):
        return None
    hit = _SYSLOG.fullmatch(raw.strip())
    if hit is None or hit["mon"].lower() not in MONTHS:
        return None
    return (MONTHS[hit["mon"].lower()], int(hit["d"]), int(hit["h"]), int(hit["mi"]), int(hit["s"]),
            _micros(hit["f"]))


def user_zone(conn: Any, host_id: int, tz_name: str, rev: int, year: int | None = None,
              previous: str | None = None) -> tuple[int, int]:
    """A person's zone for a host (Phase E, E9), and with it, when given, the year of the host's times
    written without one. Runs inside the caller's transaction on ``conn``; ``rev`` is the
    interp_revisions row the caller made. Returns how many events changed and how many could not be
    placed (a year or zone that takes a time out of range): those have no time again, their wall clock
    kept, so no time of the host stays placed in a zone that is no longer the host's.

    The events it places are those with no zone yet and those a zone of the host placed before
    (``user_override``, ``host_config``, ``year_assumed``): their wall clock is read back with ``previous``, the host's
    zone until now, so a host never ends up with its times in two zones. A time a record wrote with an
    offset or as UTC is not touched.

    Only the events of original streams, as in ``resolve_time`` and in the worker: a host's zone is
    the zone of the host's own logs. What a tool or a SIEM wrote without an offset is in the zone that
    tool was set to, and stays without a time until a person says that zone for the stream (6.4).

    Without ``year``: ``user_override``, ``derived`` (``assumed`` with an hour of uncertainty inside a
    daylight-saving change). A time written without a year keeps the year it had (from the file's date,
    as Plaso estimates it: ``year_assumed``, ``assumed``, and the screen says so; or a person's).

    With ``year``, the times written without a year are dated again (``_dated``)."""
    tz = zone(tz_name)
    if tz is None:
        raise ValueError(f"unknown time zone {tz_name!r}")
    before = zone(previous) if previous else None
    changed: list[tuple] = []
    left = 0
    unplaced: list[tuple[int, datetime]] = []   # (event, its wall clock) that no longer has a place
    yearless_rows: list[tuple] = []
    bare: list[tuple] = []   # (event, stream, month and time) written without a year and never dated
    for event_id, stream_id, ts_us, naive, raw, basis, conf in conn.execute(
            "SELECT event_id, stream_id, ts_us, ts_naive_us, ts_raw, tz_basis, tz_conf FROM events WHERE host_id = ? "
            "AND stream_id IN (SELECT stream_id FROM streams WHERE origin = 'original') "
            "AND ((ts_us IS NULL AND ts_naive_us IS NOT NULL) OR tz_basis IN ('user_override', 'host_config', 'year_assumed') "
            "OR (ts_us IS NULL AND ts_naive_us IS NULL AND ts_raw IS NOT NULL AND tz_basis = 'unknown')) "
            "ORDER BY event_id", (host_id,)).fetchall():
        if ts_us is None and naive is None:
            # A time written without a year, read where no file date gave it one (``resolve``): it has
            # no wall clock to place. A person's year is the one thing that can date it.
            parts = yearless(raw)
            if parts is None:
                continue   # not a time of that kind (one that could not be read at all): as it was
            if year is None:
                left += 1
            else:
                bare.append((event_id, stream_id, parts))
            continue
        wall = _wall_now(ts_us, naive, before or tz, raw)
        if wall is None:
            left += 1
            continue
        if yearless(raw) is not None:
            if year is not None:
                yearless_rows.append((event_id, stream_id, wall))
                continue
            placed = _placed(wall, tz)
            if placed is None:
                left += 1
                unplaced.append((event_id, wall))
                continue
            ts, unc = placed
            if basis == "user_override":   # a person's year, kept
                changed.append((ts, unc, "user_override", "assumed" if unc else conf, rev, event_id))
            else:
                changed.append((ts, unc, "year_assumed", "assumed", rev, event_id))
            continue
        placed = _placed(wall, tz)
        if placed is None:
            left += 1
            unplaced.append((event_id, wall))
            continue
        ts, unc = placed
        changed.append((ts, unc, "user_override", "derived" if not unc else "assumed", rev, event_id))
    if year is not None:
        # The never-dated lines join the others in the year the earliest of those has now, so that
        # ``_dated`` moves them all by the same number of years; alone, they start in the person's year.
        walls, lost, guessed = _bare_walls(bare, min((wall.year for _, _, wall in yearless_rows), default=year))
        yearless_rows += walls
        left += lost
        dated, not_dated = _dated(yearless_rows, tz, rev, year)
        # A year told from the order of the lines (a log that ran over New Year) is a guess, and is said so.
        changed += [(ts, unc, basis, "assumed" if event_id in guessed else conf, rev_, event_id)
                    for ts, unc, basis, conf, rev_, event_id in dated]
        left += len(not_dated)
        # A never-dated line that could not be dated now either stays as it was: the wall clock made
        # for it here is not one the record wrote.
        never = {event_id for event_id, _, _ in bare}
        unplaced += [(event_id, wall) for event_id, wall in not_dated if event_id not in never]
    # A time that cannot be placed now is not left where the zone until now put it: the host's zone is
    # the new one from here on, and the next zone would read it with that. It has no time again, with
    # the wall clock it had, as if it had never been given a zone.
    conn.executemany("UPDATE events SET ts_us = NULL, ts_naive_us = ?, ts_unc_us = 0, tz_basis = 'unknown', "
                     "tz_conf = 'ambiguous', interp_rev = ? WHERE event_id = ?",
                     [(_us(wall), rev, event_id) for event_id, wall in unplaced])
    conn.executemany("UPDATE events SET ts_us = ?, ts_naive_us = NULL, ts_unc_us = ?, tz_basis = ?, tz_conf = ?, "
                     "interp_rev = ? WHERE event_id = ?", changed)
    return len(changed), left


def _wall_now(ts_us: int | None, naive: int | None, tz: ZoneInfo, raw: Any = None) -> datetime | None:
    """The wall clock a time has now: its stored one, or the one the record wrote (with the year its
    placing gave it when it wrote none), or its instant read in the zone that placed it. What the record
    wrote comes first: a wall clock a daylight-saving change skips does not come back from the instant."""
    try:
        if naive is not None:
            return EPOCH + naive * US
        if ts_us is None:
            return None
        placed = (datetime(1970, 1, 1, tzinfo=timezone.utc) + ts_us * US).astimezone(tz).replace(tzinfo=None)
        try:
            written = _parse(raw, "auto") if raw is not None else None
        except TimeError:
            written = None
        if written is not None and written.offset is None and not written.utc:
            if written.yearless is not None:
                month, day, h, m, s, us = written.yearless
                return datetime(placed.year, month, day, h, m, s, us)
            if written.wall is not None:
                return written.wall
        return placed
    except (OverflowError, ValueError):
        return None


def _placed(wall: datetime, tz: ZoneInfo) -> tuple[int, int] | None:
    """``_local``, or None for a wall clock the zone takes out of range (31 December 9999 west of UTC)."""
    try:
        return _local(wall, tz)
    except (OverflowError, ValueError):
        return None


def _bare_walls(rows: list[tuple], base: int) -> tuple[list[tuple], int, set[int]]:
    """Wall clocks for lines written without a year that no file date ever dated: (event, stream,
    wall clock), how many have no day in their year, and the events of the logs whose years were told
    from the order of their lines.

    Within one log, in the order of its lines, the first is in ``base``. A month that falls back by
    half a year or more is the next year (the log ran over New Year), and one that jumps ahead by as
    much is the year before again (a line of the old year written after the first of the new one: lines
    a few seconds out of order must not put everything after them a year off). ``year_for`` settles
    the same at ingest, line by line, with a file's date to go by; here there is only the order."""
    out, lost = [], 0
    state: dict[int, tuple[int, int]] = {}   # stream -> (the month of its line before, years since its first)
    crossed: set[int] = set()                # the streams whose lines are not all in one year
    for event_id, stream_id, (month, day, h, m, s, us) in rows:
        before, ahead = state.get(stream_id, (month, 0))
        if before - month >= 6:
            ahead += 1
        elif month - before >= 6:
            ahead -= 1
        if ahead:
            crossed.add(stream_id)
        state[stream_id] = (month, ahead)
        try:
            out.append((event_id, stream_id, datetime(base + ahead, month, day, h, m, s, us)))
        except ValueError:   # 29 February of a year that has none, or a year no date holds
            lost += 1
    return out, lost, {event_id for event_id, stream_id, _ in out if stream_id in crossed}


def _dated(rows: list[tuple], tz: ZoneInfo, rev: int, year: int) -> tuple[list[tuple], list[tuple[int, datetime]]]:
    """The host's times written without a year, dated with a person's year: (updates, the lines that
    could not be, with their wall clock).

    Each line has the year its file's date gave it (or a year given before; ``year_for`` at ingest,
    line by line, so a line a few seconds out of order is not a year off). ``year`` is the year of the
    host's earliest such line, and every line moves by the same number of years, which keeps the order
    the files' dates gave the logs (auth.log.1 before auth.log across New Year). With one log the year
    is a person's: ``user_override``, ``derived``. With more than one, the order between them still
    rests on the files' dates: ``assumed``. A line the new year has no day for (29 February) or takes
    out of range is given back with its wall clock (``user_zone`` puts it back to no time)."""
    if not rows:
        return [], []
    shift = year - min(wall for _, _, wall in rows).year
    several = len({stream_id for _, stream_id, _ in rows}) > 1
    out, left = [], []
    for event_id, _, wall in rows:
        try:
            moved = wall.replace(year=wall.year + shift)
        except ValueError:
            left.append((event_id, wall))
            continue
        placed = _placed(moved, tz)
        if placed is None:
            left.append((event_id, wall))
            continue
        ts, unc = placed
        out.append((ts, unc, "user_override", "derived" if not (unc or several) else "assumed", rev, event_id))
    return out, left
