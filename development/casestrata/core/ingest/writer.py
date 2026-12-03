"""Writer: the rows of a stream, from its first batch to its seal (docs/spec/05_DESIGN_SPEC.md 5.6-5.8).

The engine is the only writer of the evidence database, and what parsing produces is written here.
A stream passes through in this order:

    open_stream()        pending -> running. The identity (stream_uid, sha256, size) and the parser
                         are in the ledger before a worker sees a byte.
    StreamWriter.add()   records and issues as the worker sends them, a transaction per batch
    StreamWriter.seal()  completed or partial, sealed = 1, generation + 1. Only now do queries see
                         the rows (they filter on ``sealed``).
    abandon()            failed, cancelled or blocked instead: the rows are removed

``close_unread()`` ends a stream that is never parsed (unsupported, parser_missing, blocked),
``close_duplicate()`` one whose content was parsed before under another lineage, and
``cleanup_unsealed()`` is for an engine that starts: it removes what a dead engine left half written.

What a record becomes:

    records_raw  the raw bytes as the parser kept them, compressed (codec 2 zstd, or 1 zlib) with the
                 dictionary of the stream (codec_dicts: records picked evenly from its first batch, made
                 once per stream and kept in the same file, since without it the records cannot be
                 read). A record the codec does not make smaller is kept as it is (codec 0). Design
                 spec 7.2
    raw_fts      every value of ``fields``, without the key names (rowid = raw_id)
    events       one row per time the normalizer found (frames.Record with its ``norm``, Phase B),
                 with the columns, attrs and times the worker made. A record without its normalized
                 form (a worker asked not to normalize, Phase A) makes one row without a time:
                 ts_us and ts_naive_us NULL, tz_basis 'unknown', ``ts_field`` ``NO_TIME``.
    fs_rows,     instead of all of the above, for a $MFT or $J stream (``core/ingest/fsrows.py``): one
    usn_rows     row per record under the stream's fs_sources row; no raw record, no event

Each event joins the log unit (host, artifact, channel, scope) of its record, made when it is first
seen; the scope and coverage come from the stream's origin: 'live' and observed for an original,
'tool' or 'export' without coverage for the rest. The unit's first and last time and its event
count are brought up to date when the stream is sealed.

Nothing the worker sent is trusted beyond its form (``core/frames.py`` checked that) and the rules
that do not depend on it: a column or attribute the field dictionary does not have, a value of the
wrong type, a lane that is not one, a time basis the stream's origin cannot have (a derived stream
with an exact time, 5.10) are ``Rejected``, as is a stream that names the same place twice or whose
end frame does not match what arrived.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from casestrata.core import frames, ids, normalize, timeliner
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.connect import immediate
from casestrata.core.errors import CaseStrataError
from casestrata.core.frames import Norm, Record
from casestrata.core.ingest import coverage, fsrows, gaps
from casestrata.core.parsers import ParseIssue, RawRecord

BATCH = 5000              # records in one transaction ...
BATCH_BYTES = 32 * 2**20  # ... or this many bytes of them, whichever comes first
REASONS_MAX = 32          # different (kind, reason) of one stream that get a warning row of their own
SAMPLES = 5               # samples kept in one warning row
NO_TIME = frames.NO_TIME  # ts_field of an event that no time field made. Part of its event_uid: never change it
OVERFLOW = "other_reasons"      # the warning the reasons beyond REASONS_MAX are added up in
DUPLICATE = "duplicate_record_ref"
MISMATCH = "count_mismatch"
NOT_NORMAL = "bad_normalized_form"   # a normalized record the field dictionary or the origin rules refuse
NOT_FS_ROW = "bad_fs_row"            # a record of a $MFT or $J stream that cannot be its row
HOST_TIME_ZONE = "host_time_zone"     # the event type of a record that names its host's time zone
CHANGED = "source_changed"
INTERRUPTED = "engine_interrupted"  # the engine died while the stream was being read

LANE = "other"            # until the normalizer assigns one (Phase B)
REOPENED = ("pending", "running", "cancelled")  # the states a stream is made running from
UNREAD_STATES = ("unsupported", "parser_missing", "blocked")
ABANDON_STATES = ("failed", "cancelled", "blocked")
SEVERITIES = ("info", "degraded", "blocking")  # ascending
# origin -> (scope, coverage_basis) of the log unit its streams join (design spec 5.10)
UNITS = {"original": ("live", "observed"), "tool_output": ("tool", "none"), "query_export": ("export", "none")}

_INSERT_RAW = "INSERT INTO records_raw (raw_id, codec, dict_id, payload) VALUES (?, ?, ?, ?)"
# zstd with the dictionary (codec 2), zlib when zstandard cannot be imported (codec 1): design spec 7.2.
# On flaws.cloud's CloudTrail both made a record 18% of its size; zstd level 3 did it twelve times faster.
ZSTD_LEVEL = 3
ZLIB_LEVEL = 6
DICT_RECORDS = 100      # the records a dictionary is made of, picked evenly from a stream's first batch
DICT_BYTES = 32 * 1024  # the tail of them that is the dictionary (as far back as zlib can look)
DICT_MIN = 256          # fewer bytes than this make no dictionary worth keeping

try:
    import zstandard
except ImportError:     # a required dependency (13.1); without it the records are still compressed
    zstandard = None


def codec() -> int:
    """The codec records are written with here: 2 (zstd) or 1 (zlib)."""
    return 2 if zstandard is not None else 1


def dictionary(conn: sqlite3.Connection, artifact: str, raws: list[bytes]) -> tuple[int, bytes] | None:
    """(dict_id, dictionary) made from ``raws``, a stream's first batch: DICT_RECORDS of them picked
    evenly, since a file's first records are often all of one kind and the rest of it is not (one
    dictionary of the first 40 records of a case's first file left flaws.cloud's CloudTrail at 47% of
    its size, one of each file's first batch at 23%). None when there is too little to make one.
    Inside the caller's transaction. The bytes are the dictionary for either codec (zstd takes them
    as raw content), so a row made under one serves the other."""
    step = max(1, len(raws) // DICT_RECORDS)
    sample = b"".join(raws[::step][:DICT_RECORDS])[-DICT_BYTES:]
    if len(sample) < DICT_MIN:
        return None
    sha = hashlib.sha256(sample).digest()
    row = conn.execute("SELECT dict_id FROM codec_dicts WHERE sha256 = ?", (sha,)).fetchone()
    if row is None:   # the same bytes made before (the stream read again, a copy): one row serves both
        row = (conn.execute("INSERT INTO codec_dicts (codec, artifact, sha256, dict, created_at) VALUES (?, ?, ?, ?, ?)",
                            (codec(), artifact, sha, sample, _now())).lastrowid,)
    return row[0], sample


def packer(found: tuple[int, bytes] | None) -> Callable[[bytes], tuple[int, int | None, bytes]]:
    """What packs the records of one batch: raw bytes -> (codec, dict_id, payload). A record the codec
    does not make smaller (one already compressed, a tiny one) is kept as it is (codec 0)."""
    dict_id = found[0] if found else None
    if zstandard is not None:
        data = zstandard.ZstdCompressionDict(found[1], dict_type=zstandard.DICT_TYPE_RAWCONTENT) if found else None
        # the frame holds the size, which rawstore's ceiling on what a record unpacks to needs
        zstd = zstandard.ZstdCompressor(level=ZSTD_LEVEL, dict_data=data, write_content_size=True)

        def squeeze(raw: bytes) -> tuple[int, bytes]:
            return 2, zstd.compress(raw)
    else:
        def squeeze(raw: bytes) -> tuple[int, bytes]:
            deflater = zlib.compressobj(ZLIB_LEVEL, zlib.DEFLATED, 15, zdict=found[1]) if found \
                else zlib.compressobj(ZLIB_LEVEL)
            return 1, deflater.compress(raw) + deflater.flush()

    def pack(raw: bytes) -> tuple[int, int | None, bytes]:
        kind, out = squeeze(raw)
        if len(out) >= len(raw):
            return 0, None, raw
        return kind, dict_id, out
    return pack


_INSERT_FTS = "INSERT INTO raw_fts (rowid, text) VALUES (?, ?)"
_INSERT_EVENT = ("INSERT INTO events (event_uid, stream_id, unit_id, raw_id, record_ref, ts_field, time_kind, "
                 "tz_basis, tz_conf, artifact, lane) VALUES (?, ?, ?, ?, ?, ?, 'other', 'unknown', 'ambiguous', ?, ?)")
COLUMNS = tuple(sorted(normalize.COLUMNS))
_INSERT_FULL = ("INSERT INTO events (event_uid, stream_id, unit_id, raw_id, record_ref, ts_field, ts_us, ts_naive_us, "
                "ts_unc_us, ts_raw, time_kind, tz_basis, tz_conf, host_id, artifact, lane, summary, attrs, "
                + ", ".join(COLUMNS) + ") VALUES (" + ", ".join("?" * (18 + len(COLUMNS))) + ")")
INT_COLUMNS = frozenset({"logon_type", "pid", "parent_pid", "src_port", "dst_port"})
# The bases a time may have, by the origin of its stream (design spec 5.10, 6.4).
BASES_OF = {"original": frozenset({"explicit_offset", "utc_by_format", "user_override", "host_config", "year_assumed",
                                   "unknown"}),
            "tool_output": frozenset({"external_tool", "user_override", "unknown"}),
            "query_export": frozenset({"external_tool", "user_override", "unknown"})}
ISSUE_SEVERITY = {"normalization": "info", "timelining": "degraded"}


class Rejected(Exception):
    """What arrived cannot be the rows of this stream. ``reason`` is a short code for the ledger."""

    def __init__(self, reason: str, note: str = "") -> None:
        super().__init__(f"{reason}: {note}" if note else reason)
        self.reason = reason


@dataclass(frozen=True)
class Stream:
    """A stream that is being parsed, as the writer needs to know it."""
    stream_id: int
    stream_uid: bytes
    lineage: str
    origin: str
    artifact: str
    attempts: int  # how many times parsing it was started, this one included


@dataclass
class _Warning:
    severity: str
    count: int = 0
    first_ref: str | None = None
    last_ref: str | None = None
    samples: tuple[str, ...] = ()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _invalid(message: str, **detail: object) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _row(conn: sqlite3.Connection, stream_id: int) -> tuple:
    row = conn.execute("SELECT lineage, origin, state, stream_uid, attempts FROM streams WHERE stream_id = ?",
                       (stream_id,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "스트림이 없습니다", {"stream_id": stream_id})
    return row


def _identify(conn: sqlite3.Connection, stream_id: int, lineage: str, known: bytes | None,
              source: SpooledSource) -> bytes:
    """Write the identity of a stream that has none yet; the stream_uid. The identity of a stream
    never changes: content that is not what the ledger already names is ``Rejected``."""
    if known is not None:
        found = conn.execute("SELECT sha256 FROM streams WHERE stream_id = ?", (stream_id,)).fetchone()[0]
        if found != source.sha256:
            raise Rejected(CHANGED, "the content is not what this stream was first read as")
        return known
    case_uid = conn.execute("SELECT value FROM meta WHERE key = 'case_uid'").fetchone()[0]
    uid = ids.stream_uid(case_uid, lineage, source.sha256)
    conn.execute("UPDATE streams SET stream_uid = ?, sha256 = ?, sha1 = ?, byte_size = ? WHERE stream_id = ?",
                 (uid, source.sha256, source.sha1, source.size, stream_id))
    return uid


def open_stream(conn: sqlite3.Connection, stream_id: int, source: SpooledSource, *, parser: str,
                parser_version: str, fidelity: str, artifact: str, origin: str = "original") -> Stream:
    """Make the stream ``running`` and write down what is about to parse it.

    From ``pending``; from ``running`` when an earlier start did not get to an end (the engine
    died; ``cleanup_unsealed()`` removed the rows); from ``cancelled`` when the ingest is asked for
    again. Each call counts as one attempt. Raises ``Rejected`` when the content differs from the
    first attempt's, E_INVALID_PARAMS in any other state. A failed stream is not opened again: it
    was set aside as poison.

    ``origin`` is what the parser reads, ``original`` or ``tool_output``. It becomes the stream's,
    except under a query-export root, where every stream is a query export (design spec 5.10).
    """
    if origin not in ("original", "tool_output"):
        raise ValueError(f"not what a parser reads: {origin!r}")
    with immediate(conn):
        lineage, found, state, uid, attempts = _row(conn, stream_id)
        if state not in REOPENED:
            raise _invalid("스트림이 파싱을 기다리고 있지 않습니다", stream_id=stream_id, state=state)
        uid = _identify(conn, stream_id, lineage, uid, source)
        origin = found if found == "query_export" else origin
        conn.execute("UPDATE streams SET state = 'running', state_reason = NULL, finished_at = NULL, parser = ?, "
                     "parser_version = ?, fidelity = ?, artifact_guess = ?, origin = ?, attempts = attempts + 1 "
                     "WHERE stream_id = ?",
                     (parser, parser_version, fidelity, artifact, origin, stream_id))
    return Stream(stream_id, uid, lineage, origin, artifact, attempts + 1)


def _must_run(conn: sqlite3.Connection, stream_id: int) -> None:
    row = conn.execute("SELECT state FROM streams WHERE stream_id = ?", (stream_id,)).fetchone()
    if row is None or row[0] != "running":
        raise _invalid("스트림이 실행 중이 아닙니다", stream_id=stream_id)


def retry(conn: sqlite3.Connection, stream: Stream) -> Stream:
    """Start over on a running stream whose worker did not finish: remove its rows, count the attempt."""
    _must_run(conn, stream.stream_id)
    clear(conn, stream.stream_id)
    with immediate(conn):
        conn.execute("UPDATE streams SET attempts = attempts + 1 WHERE stream_id = ?", (stream.stream_id,))
    return Stream(stream.stream_id, stream.stream_uid, stream.lineage, stream.origin, stream.artifact,
                  stream.attempts + 1)


def close_unread(conn: sqlite3.Connection, stream_id: int, state: str, reason: str | None = None, *,
                 source: SpooledSource | None = None, artifact: str | None = None) -> None:
    """End a stream that is not parsed: ``unsupported``, ``parser_missing`` or ``blocked``.

    From ``pending``; from ``cancelled`` when the ingest is asked for again and the stream cannot be
    read now as it was begun (it would otherwise be taken up by every ingest of the root, and stay
    cancelled). ``source`` is its spooled copy when it was read: the hash stays in the ledger even
    though no parser took it. A cancelled stream has its identity already, and content that is not
    what it was begun as is ``Rejected``. ``artifact`` is what it was recognised as, if anything.
    """
    if state not in UNREAD_STATES:
        raise ValueError(f"not how an unread stream ends: {state!r}")
    with immediate(conn):
        lineage, _, found, uid, _ = _row(conn, stream_id)
        if found not in ("pending", "cancelled"):
            raise _invalid("스트림이 읽기를 기다리고 있지 않습니다", stream_id=stream_id, state=found)
        if source is not None:
            _identify(conn, stream_id, lineage, uid, source)
        conn.execute("UPDATE streams SET state = ?, state_reason = ?, artifact_guess = ?, finished_at = ? "
                     "WHERE stream_id = ?", (state, reason, artifact, _now(), stream_id))


def find_twin(conn: sqlite3.Connection, sha256: bytes, *, parser: str, parser_version: str, origin: str,
              where: Callable[[str], bool] | None = None, root_id: int | None = None) -> int | None:
    """The sealed stream that already holds the events of this content, or None.

    The same bytes, parsed by the same parser in the same version, and of the same origin: an
    original and a query export of it are counted apart (design spec 5.10). ``where``: only a
    stream whose lineage it accepts (a parser that reads the name of its file gives the same
    records only under the same name). ``root_id``: only a stream of that root (a parser whose
    records name no machine: the same bytes in another collection are that collection's records).
    """
    rows = conn.execute("SELECT stream_id, lineage FROM streams WHERE sha256 = ? AND sealed = 1 AND duplicate_of IS NULL "
                        "AND parser = ? AND parser_version = ? AND origin = ? AND (? IS NULL OR root_id = ?) "
                        "ORDER BY stream_id", (sha256, parser, parser_version, origin, root_id, root_id))
    return next((stream_id for stream_id, lineage in rows if where is None or where(lineage)), None)


def close_duplicate(conn: sqlite3.Connection, stream_id: int, source: SpooledSource, twin_id: int) -> str:
    """End a stream whose content was parsed before, as stream ``twin_id``; its state.

    The stream keeps its own lineage and identity, points at its twin (``duplicate_of``) and gets
    no events of its own: one file found in two places is one set of events (design spec 4.1). It
    is sealed in the state its twin ended in, with the twin's parser and origin.

    From the states ``open_stream()`` takes a stream up from. One that was begun before has its
    identity already: content that is not what it was then is ``Rejected``. Its rows must be gone
    (``cleanup_unsealed()``, ``abandon()``), since sealing it would show them.
    """
    with immediate(conn):
        lineage, origin, state, uid, _ = _row(conn, stream_id)
        if state not in REOPENED:
            raise _invalid("스트림이 파싱을 기다리고 있지 않습니다", stream_id=stream_id, state=state)
        # No index leads from a stream to its events (it would cost every insert), so only a stream
        # that was begun before is looked at.
        if state != "pending" and conn.execute("SELECT 1 FROM events WHERE stream_id = ? LIMIT 1",
                                               (stream_id,)).fetchone():
            raise _invalid("스트림에 이전 시도의 행이 남아 있습니다", stream_id=stream_id, rows=True)
        twin = conn.execute("SELECT state, parser, parser_version, fidelity, artifact_guess, origin FROM streams "
                            "WHERE stream_id = ? AND sealed = 1 AND duplicate_of IS NULL AND sha256 = ?",
                            (twin_id, source.sha256)).fetchone()
        if twin is None or (twin[5] == "query_export") != (origin == "query_export"):
            raise _invalid("같은 내용·출처의 봉인된 스트림이 아닙니다", stream_id=stream_id, twin=twin_id)
        _identify(conn, stream_id, lineage, uid, source)
        conn.execute("UPDATE streams SET state = ?, state_reason = NULL, parser = ?, parser_version = ?, fidelity = ?, "
                     "artifact_guess = ?, origin = ?, sealed = 1, duplicate_of = ?, finished_at = ? WHERE stream_id = ?",
                     (*twin, twin_id, _now(), stream_id))
        conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
    return twin[0]


def _merge(conn: sqlite3.Connection, stream_id: int, kind: str, reason: str, new: _Warning) -> None:
    """Add ``new`` to the warning row of (stream, kind, reason). Inside the caller's transaction."""
    row = conn.execute("SELECT warning_id, severity, count, first_ref, last_ref, sample_json FROM ingest_warnings "
                       "WHERE stream_id = ? AND kind = ? AND reason = ?", (stream_id, kind, reason)).fetchone()
    if row is None:
        conn.execute("INSERT INTO ingest_warnings (stream_id, kind, severity, reason, count, first_ref, last_ref, "
                     "sample_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     (stream_id, kind, new.severity, reason, new.count, new.first_ref, new.last_ref,
                      json.dumps(list(new.samples))))
        return
    warning_id, severity, count, first_ref, last_ref, sample_json = row
    samples = json.loads(sample_json or "[]")
    samples = (samples + [sample for sample in new.samples if sample not in samples])[:SAMPLES]
    conn.execute("UPDATE ingest_warnings SET severity = ?, count = ?, first_ref = ?, last_ref = ?, sample_json = ? "
                 "WHERE warning_id = ?",
                 (max(severity, new.severity, key=SEVERITIES.index), count + new.count,
                  first_ref if first_ref is not None else new.first_ref,
                  new.last_ref if new.last_ref is not None else last_ref, json.dumps(samples), warning_id))


def warn(conn: sqlite3.Connection, stream_id: int, kind: str, severity: str, reason: str, *, count: int = 1,
         ref: str | None = None, sample: str | None = None) -> None:
    """Add to the aggregated warning (stream, kind, reason) (design spec 5.8).

    One row however often it happens: the count, the first and the last place and up to ``SAMPLES``
    samples. When two severities meet, the row keeps the higher.
    """
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity: {severity!r}")
    with immediate(conn):
        _merge(conn, stream_id, kind, reason, _Warning(severity, count, ref, ref, (sample,) if sample else ()))


def relisted(conn: sqlite3.Connection, stream_id: int, notes: Sequence[ParseIssue],
             settled: Sequence[str] = ()) -> int:
    """A sealed container was listed once more (an image read whole after a triage read). Its rows, its
    state and its seal stay. Of ``notes``, what the second listing says, those the ledger row does not
    have yet are added to it (the others it has from the first listing: they are not counted twice).
    The warnings whose reason is in ``settled`` are removed: what they said was left has been read.
    Returns how many were removed."""
    with immediate(conn):
        row = conn.execute("SELECT sealed FROM streams WHERE stream_id = ?", (stream_id,)).fetchone()
        if row is None or row[0] != 1:
            raise _invalid("봉인된 스트림이 아닙니다", stream_id=stream_id)
        have = set(conn.execute("SELECT kind, reason FROM ingest_warnings WHERE stream_id = ?", (stream_id,)).fetchall())
        for note in notes:
            if (note.kind, note.reason) not in have and note.reason not in settled:
                have.add((note.kind, note.reason))
                _merge(conn, stream_id, note.kind, note.reason,
                       _Warning(note.severity, max(1, note.lost), None, None, (note.sample,) if note.sample else ()))
        gone = 0
        for reason in settled:
            gone += conn.execute("DELETE FROM ingest_warnings WHERE stream_id = ? AND reason = ?",
                                 (stream_id, reason)).rowcount
        if gone:
            conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
    return gone


def _values(fields: Any) -> str:
    """Every value in ``fields`` as one text for the full-text index, without the key names.

    Walks with a list of its own instead of recursing: the fields came from a worker and may be
    nested a thousand deep.
    """
    out: list[str] = []
    todo = [fields]
    while todo:
        value = todo.pop()
        if isinstance(value, dict):
            todo.extend(reversed(value.values()))
        elif isinstance(value, list):
            todo.extend(reversed(value))
        elif isinstance(value, bool):
            out.append("true" if value else "false")
        elif value is not None:
            out.append(str(value))
    return " ".join(out).replace("\x00", " ")  # NUL ends a text for SQLite's own functions


class StreamWriter:
    """Writes one running stream. Used from one thread, the one that owns ``conn``.

    What the object holds changes only once the transaction that wrote it is committed. When a
    batch or the seal fails, whatever the cause, the records are still held and the next call
    writes them again: a seal can never count records that are not in the database. A writer is
    not used any more after its stream was sealed or abandoned.
    """

    def __init__(self, conn: sqlite3.Connection, stream: Stream, rule_ids: Mapping[str, int] | None = None) -> None:
        self._conn = conn
        self._stream = stream
        self._rule_ids = dict(rule_ids or {})  # rule uid -> rule_id: what the worker's matches are stored as
        self._pending: list[tuple[str, bytes, str, Norm | None]] = []  # (record_ref, raw, text to index, norm)
        self._pending_bytes = 0
        # A $MFT or $J stream: its records are file-system rows (core/ingest/fsrows.py), not events.
        self._fs = fsrows.Rows(stream.stream_uid, stream.artifact, stream.origin) \
            if stream.artifact in fsrows.KINDS else None
        self._rows: list[tuple] = []  # file-system rows held, without their fs_source_id
        self._warnings: dict[tuple[str, str], _Warning] = {}
        self._rules = normalize.default()
        self._units: dict[int, list[Any]] = {}  # unit_id -> [events, first_us, last_us], of committed batches
        self._hosts: set[int] = set()           # hosts of committed batches
        self._dict: tuple[int, bytes] | None = None  # (dict_id, dictionary) of the stream, once committed
        self._zones: list[tuple[str | None, str, str]] = []  # (host, zone, record_ref) of host_time_zone events
        self.records = 0  # record frames taken
        self.lost = 0     # the sum of ``lost`` over the issues taken
        self.unplaced = 0  # records taken that became no row (a $J record without a time): lost here, not by the worker
        self.events = 0   # event rows committed

    def add(self, frame: RawRecord | ParseIssue) -> None:
        """Take one frame of the stream. Raises ``Rejected`` when a batch cannot be this stream's rows."""
        if isinstance(frame, RawRecord):
            norm = frame.norm if isinstance(frame, Record) else None
            if self._fs is not None:
                self._add_row(frame, norm)
            else:
                if norm is not None:
                    self._accept(norm)
                text = _values(frame.fields)  # the fields themselves are not kept: a batch is its raw bytes and this
                self.records += 1
                self._pending.append((frame.record_ref, frame.raw, text, norm))
                self._pending_bytes += len(frame.raw) + len(text)
                if norm is not None:
                    for kind, reason in norm.issues:
                        self._note(ParseIssue(reason, frame.record_ref, kind, ISSUE_SEVERITY[kind]))
                    if norm.columns.get("event_type") == HOST_TIME_ZONE and isinstance(norm.attrs.get("time_zone"), str):
                        self._zones.append((norm.host, norm.attrs["time_zone"], frame.record_ref))
            if len(self._pending) + len(self._rows) >= BATCH or self._pending_bytes >= BATCH_BYTES:
                with immediate(self._conn):
                    written = self._write()
                self._take(written)
                self._pending = []
                self._rows = []
                self._pending_bytes = 0
        elif isinstance(frame, ParseIssue):
            self.lost += frame.lost
            self._note(frame)
        else:
            raise TypeError(f"not a frame of a stream: {type(frame).__name__}")

    def _add_row(self, frame: RawRecord, norm: Norm | None) -> None:
        """A record of a file-system stream: checked and made its row now, written with the batch."""
        assert self._fs is not None
        if norm is not None:
            raise Rejected(NOT_NORMAL, "a file-system record with a normalized form")
        try:
            row = self._fs.take(frame.record_ref, frame.fields)
        except ValueError as exc:
            raise Rejected(NOT_FS_ROW, str(exc)) from None
        self.records += 1
        if row is not None:
            self._rows.append(row)
            self._pending_bytes += 256
        else:
            self.unplaced += 1
        for reason, ref, severity in self._fs.notes:
            self._note(ParseIssue(reason, ref, "timelining", severity))
        self._fs.notes.clear()

    def _note(self, issue: ParseIssue) -> None:
        key, sample = (issue.kind, issue.reason), issue.sample
        if key not in self._warnings and len(self._warnings) >= REASONS_MAX:
            # A worker can make up reasons without end, and each would be a row.
            key, sample = (issue.kind, OVERFLOW), issue.reason
        entry = self._warnings.setdefault(key, _Warning(issue.severity))
        entry.severity = max(entry.severity, issue.severity, key=SEVERITIES.index)
        entry.count += 1
        if issue.record_ref:
            entry.first_ref = entry.first_ref if entry.first_ref is not None else issue.record_ref
            entry.last_ref = issue.record_ref
        if sample and len(entry.samples) < SAMPLES and sample not in entry.samples:
            entry.samples += (sample,)

    def _host_zone(self, host: str | None, zone: str, ref: str, warnings: dict[tuple[str, str], _Warning]) -> None:
        """The host's own evidence names its time zone (the SYSTEM hive, 6.4 row 4): it becomes the
        host's zone (``host_config``) unless a human gave one. Inside the seal's transaction, so a
        stream that fails names no zone. A second, different zone from the evidence does not replace
        the first: that is said (``time_zone_conflict``) and left for a human."""
        def say(reason: str, severity: str) -> None:
            entry = warnings.setdefault(("timelining", reason), _Warning(severity))
            entry.count += 1
            entry.first_ref = entry.first_ref or ref
            entry.last_ref = ref
            if len(entry.samples) < SAMPLES and zone[:200] not in entry.samples:
                entry.samples += (zone[:200],)

        name = timeliner.windows_zone(zone) or zone.strip()
        if timeliner.zone(name) is None:
            return say("unknown_time_zone", "info")
        row = self._conn.execute("SELECT host_id, tz_name, tz_basis FROM hosts WHERE name = ?", (host or "",)).fetchone()
        if not host or row is None:
            return say("time_zone_without_host", "info")
        host_id, known, basis = row
        if basis == "user_override":
            return
        if basis == "host_config":
            if known != name:
                say("time_zone_conflict", "degraded")
            return
        self._conn.execute("UPDATE hosts SET tz_name = ?, tz_basis = 'host_config', tz_evidence = ? WHERE host_id = ?",
                           (name, f"{self._stream.lineage} {ref} {zone}"[:1000], host_id))

    def _accept(self, norm: Norm) -> None:
        """Raises ``Rejected`` for a normalized form that cannot be this stream's, whatever its form."""
        stream, fields = self._stream, self._rules.fields
        if stream.artifact and norm.artifact != stream.artifact:
            raise Rejected(NOT_NORMAL, f"artifact {norm.artifact!r} in a stream of {stream.artifact!r}")
        if norm.lane not in self._rules.lanes:
            raise Rejected(NOT_NORMAL, f"lane {norm.lane!r}")
        for name, value in norm.columns.items():
            if name not in normalize.COLUMNS:
                raise Rejected(NOT_NORMAL, f"column {name!r}")
            if value is not None and (type(value) is not int if name in INT_COLUMNS else type(value) is not str):
                raise Rejected(NOT_NORMAL, f"column {name} of the wrong type")  # a bool or a float is neither
            if name == "outcome" and value not in normalize.OUTCOMES:
                raise Rejected(NOT_NORMAL, "outcome")
        for name in norm.attrs:
            if name not in fields or fields[name].storage != "attr":
                raise Rejected(NOT_NORMAL, f"attribute {name!r}")
        allowed = BASES_OF[stream.origin]
        for time in norm.times:
            if time.tz_basis not in allowed:
                raise Rejected(NOT_NORMAL, f"a {stream.origin} stream with a {time.tz_basis} time")

    def _host_id(self, hosts: dict[str, int], name: str | None, fqdn: str | None = None) -> int:
        """The host of a name, made if it is not there; 0 for no name. Its full name (``fqdn``) is
        kept the first time one is seen. Inside the caller's transaction."""
        if not name:
            return 0
        if name not in hosts:
            row = self._conn.execute("SELECT host_id FROM hosts WHERE name = ?", (name,)).fetchone()
            hosts[name] = row[0] if row else self._conn.execute("INSERT INTO hosts (name, fqdn) VALUES (?, ?)",
                                                                (name, fqdn)).lastrowid
            if row and fqdn:
                self._conn.execute("UPDATE hosts SET fqdn = ? WHERE host_id = ? AND fqdn IS NULL", (fqdn, row[0]))
        return hosts[name]

    def _unit_id(self, units: dict[tuple[int, str, str], int] | None = None, host_id: int = 0,
                 artifact: str | None = None, channel: str = "") -> int:
        """The log unit of (host, artifact, channel) in the scope of the stream's origin, made if it is
        not there. Inside the caller's transaction. Looked up again in each transaction: one made in a
        transaction that was rolled back is not there any more."""
        units = {} if units is None else units
        artifact = self._stream.artifact if artifact is None else artifact
        key = (host_id, artifact, channel)
        if key not in units:
            scope, basis = UNITS[self._stream.origin]
            row = self._conn.execute("SELECT unit_id FROM log_units WHERE host_id = ? AND artifact = ? AND "
                                     "channel = ? AND scope = ?", (*key, scope)).fetchone()
            units[key] = row[0] if row else self._conn.execute(
                "INSERT INTO log_units (host_id, artifact, channel, scope, coverage_basis) VALUES (?, ?, ?, ?, ?)",
                (*key, scope, basis)).lastrowid
        return units[key]

    def _write(self) -> tuple[dict[int, list[Any]], set[int], int, tuple[int, bytes] | None]:
        """Insert the records held. Inside the caller's transaction, and without a change to this
        object: the records are let go, and what they added is taken in (``_take``), after the commit.
        Returns (unit_id -> [events, first_us, last_us], the hosts, the events written, the stream's
        dictionary)."""
        stream = self._stream
        if self._fs is not None:
            return self._write_rows()
        first = self._conn.execute("SELECT coalesce(max(raw_id), 0) + 1 FROM records_raw").fetchone()[0]
        numbered = list(enumerate(self._pending, first))
        hosts: dict[str, int] = {}
        units: dict[tuple[int, str, str], int] = {}
        stats: dict[int, list[Any]] = {}
        plain, full = [], []
        matched: list[tuple[bytes, tuple[str, ...]]] = []  # (event_uid of a record's first event, rule uids)

        def count(unit: int, ts: int | None) -> None:
            entry = stats.setdefault(unit, [0, None, None])
            entry[0] += 1
            if ts is not None:
                entry[1] = ts if entry[1] is None else min(entry[1], ts)
                entry[2] = ts if entry[2] is None else max(entry[2], ts)

        for raw_id, (ref, _, _, norm) in numbered:
            if norm is None:
                unit = self._unit_id(units)
                plain.append((ids.event_uid(stream.stream_uid, ref, NO_TIME), stream.stream_id, unit, raw_id, ref,
                              NO_TIME, stream.artifact, LANE))
                count(unit, None)
                continue
            host_id = self._host_id(hosts, norm.host, norm.fqdn)
            unit = self._unit_id(units, host_id, norm.artifact, norm.channel)
            attrs = json.dumps(dict(norm.attrs), ensure_ascii=False, sort_keys=True) if norm.attrs else None
            columns = [norm.columns.get(name) for name in COLUMNS]
            if norm.rules and norm.times:
                rested = norm.matched or ((),) * len(norm.rules)
                matched.append((ids.event_uid(stream.stream_uid, ref, norm.times[0].ts_field),
                                tuple(zip(norm.rules, rested))))
            for t in norm.times:
                full.append((ids.event_uid(stream.stream_uid, ref, t.ts_field), stream.stream_id, unit, raw_id, ref,
                             t.ts_field, t.ts_us, t.ts_naive_us, t.ts_unc_us, t.ts_raw, t.time_kind, t.tz_basis,
                             t.tz_conf, host_id or None, norm.artifact, norm.lane, norm.summary, attrs, *columns))
                count(unit, t.ts_us)
        try:
            # kept by _take only once committed: a batch that is rolled back takes a new dictionary with it
            book = self._dict or dictionary(self._conn, stream.artifact, [raw for _, raw, _, _ in self._pending])
            pack = packer(book)
            self._conn.executemany(_INSERT_RAW, [(raw_id, *pack(raw)) for raw_id, (_, raw, _, _) in numbered])
            self._conn.executemany(_INSERT_FTS, [(raw_id, text) for raw_id, (_, _, text, _) in numbered])
            self._conn.executemany(_INSERT_EVENT, plain)
            self._conn.executemany(_INSERT_FULL, full)
            hits = []
            for uid, uids in matched:
                found = [(self._rule_ids[u], fields) for u, fields in uids if u in self._rule_ids]
                if found:
                    (event_id,) = self._conn.execute("SELECT event_id FROM events WHERE event_uid = ?", (uid,)).fetchone()
                    hits += [(rule_id, event_id, json.dumps(list(fields)) if fields else None) for rule_id, fields in found]
            self._conn.executemany("INSERT OR IGNORE INTO detections (rule_id, event_id, matched) VALUES (?, ?, ?)", hits)
        except sqlite3.IntegrityError as exc:
            if "events.event_uid" not in str(exc):
                raise
            # Two records of one stream at the same place would be one event_uid: one citation, two rows.
            raise Rejected(DUPLICATE) from exc
        return stats, {h for h in hosts.values() if h}, len(plain) + len(full), book

    def _write_rows(self) -> tuple[dict[int, list[Any]], set[int], int, None]:
        """``_write`` for a file-system stream: its fs_sources row, then the rows held. The log unit
        counts rows; a $J stream's rows have times, a $MFT's do not."""
        assert self._fs is not None
        stream = self._stream
        source = fsrows.source_id(self._conn, stream.stream_id, self._fs.kind, stream.lineage, stream.origin)
        unit = None  # made at the seal: a unit nothing points at yet is not safe from clear() before then
        rows = [(row[0], source, *row[1:]) for row in self._rows]
        try:
            self._conn.executemany(fsrows.INSERT_FS if self._fs.kind == "mft" else fsrows.INSERT_USN, rows)
        except sqlite3.IntegrityError as exc:
            if "UNIQUE" not in str(exc):
                raise
            raise Rejected(DUPLICATE) from exc  # two records at one place: one citation, two rows
        times = [row[2] for row in self._rows] if self._fs.kind == "usn" else []  # usn_uid, usn, ts_us, ...
        entry = [len(rows), min(times) if times else None, max(times) if times else None]
        return ({unit: entry} if rows else {}), set(), 0, None

    def _take(self, written: tuple[dict[int, list[Any]], set[int], int, tuple[int, bytes] | None]) -> None:
        """Take in what a committed ``_write`` added."""
        stats, hosts, events, found = written
        self._dict = found
        for unit, (n, low, high) in stats.items():
            entry = self._units.setdefault(unit, [0, None, None])
            entry[0] += n
            if low is not None:
                entry[1] = low if entry[1] is None else min(entry[1], low)
                entry[2] = high if entry[2] is None else max(entry[2], high)
        self._hosts |= hosts
        self.events += events

    def seal(self, end: frames.End) -> str:
        """The worker ended with ``end``: write what is left and make the rows visible.

        Returns the state, ``partial`` when a record was lost and ``completed`` otherwise. Raises
        ``Rejected`` when ``end`` does not count what arrived; nothing is sealed then.

        Lost is what the worker could not read and what arrived but became no row here
        (``unplaced``): either way the stream does not hold all that its file held.
        """
        if (end.records, end.lost) != (self.records, self.lost):
            raise Rejected(MISMATCH, f"the worker counted {end.records} records and {end.lost} lost, "
                                     f"{self.records} and {self.lost} arrived")
        stream = self._stream
        lost = self.lost + self.unplaced
        state = "partial" if lost else "completed"
        with immediate(self._conn):
            stats, hosts, events, _ = self._write()
            units = {unit: list(entry) for unit, entry in self._units.items()}
            for unit, (n, low, high) in stats.items():
                entry = units.setdefault(unit, [0, None, None])
                entry[0] += n
                if low is not None:
                    entry[1] = low if entry[1] is None else min(entry[1], low)
                    entry[2] = high if entry[2] is None else max(entry[2], high)
            if None in units:  # a file-system stream's rows: their unit is made now
                n, low, high = units.pop(None)
                entry = units.setdefault(self._unit_id(), [0, None, None])
                entry[0] += n
                if low is not None:
                    entry[1] = low if entry[1] is None else min(entry[1], low)
                    entry[2] = high if entry[2] is None else max(entry[2], high)
            if not units:  # a stream of no records still belongs to its unit
                units[self._unit_id()] = [0, None, None]
            for unit, (n, low, high) in sorted(units.items()):
                self._conn.execute("INSERT INTO unit_streams (unit_id, stream_id, first_us, last_us, records) "
                                   "VALUES (?, ?, ?, ?, ?)", (unit, stream.stream_id, low, high, n))
                self._conn.execute(
                    "UPDATE log_units SET event_count = event_count + ?, "
                    "first_us = CASE WHEN ? IS NULL THEN first_us WHEN first_us IS NULL OR ? < first_us THEN ? "
                    "ELSE first_us END, "
                    "last_us = CASE WHEN ? IS NULL THEN last_us WHEN last_us IS NULL OR ? > last_us THEN ? "
                    "ELSE last_us END WHERE unit_id = ?", (n, low, low, low, high, high, high, unit))
            coverage.refresh(self._conn, units)  # a derived unit is declared only while all its streams are
            warnings = dict(self._warnings)
            # Only a host's own evidence names its zone (6.4 row 4): an export or a tool's output does not.
            for host, zone, ref in (self._zones if stream.origin == "original" else ()):
                self._host_zone(host, zone, ref, warnings)
            for (kind, reason), entry in warnings.items():
                _merge(self._conn, stream.stream_id, kind, reason, entry)
            gaps.record(self._conn, stream.stream_id, stream.artifact or "", lost)
            all_hosts = self._hosts | hosts
            host = next(iter(all_hosts)) if len(all_hosts) == 1 else 0
            done = self._conn.execute(
                "UPDATE streams SET state = ?, sealed = 1, records_ok = ?, records_failed = ?, events_emitted = ?, "
                "host_id = CASE WHEN ? THEN ? ELSE host_id END, "
                "host_basis = CASE WHEN ? THEN 'records' ELSE host_basis END, "
                "finished_at = ? WHERE stream_id = ? AND state = 'running'",
                (state, self.records - self.unplaced, lost, self.events + events, host, host, host, _now(),
                 stream.stream_id)).rowcount
            if not done:
                raise _invalid("스트림이 실행 중이 아닙니다", stream_id=stream.stream_id)
            self._conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
        return state


def clear(conn: sqlite3.Connection, stream_id: int) -> int:
    """Remove the rows of an unsealed stream; returns how many events. ``BATCH`` at a time, so the
    rows of a large stream do not go in one transaction. A log unit the stream alone had made and
    never joined goes with them."""
    removed = 0
    while True:
        with immediate(conn):
            rows = conn.execute("SELECT event_id, raw_id FROM events WHERE stream_id = ? LIMIT ?",
                                (stream_id, BATCH)).fetchall()
            conn.executemany("DELETE FROM detections WHERE event_id = ?", [(event_id,) for event_id, _ in rows])
            conn.executemany("DELETE FROM events WHERE event_id = ?", [(event_id,) for event_id, _ in rows])
            raw_ids = [(raw_id,) for _, raw_id in rows]
            conn.executemany("DELETE FROM raw_fts WHERE rowid = ?", raw_ids)
            # Several events can share one record (one per time field): it goes with the last of them.
            conn.executemany("DELETE FROM records_raw WHERE raw_id = ? AND NOT EXISTS "
                             "(SELECT 1 FROM events WHERE raw_id = ?1)", raw_ids)
            fs_removed = fsrows.clear(conn, stream_id, BATCH)
            conn.execute("DELETE FROM log_units WHERE NOT EXISTS (SELECT 1 FROM unit_streams u WHERE "
                         "u.unit_id = log_units.unit_id) AND NOT EXISTS (SELECT 1 FROM events e WHERE "
                         "e.unit_id = log_units.unit_id)")
        removed += len(rows)
        if len(rows) < BATCH and fs_removed < BATCH:
            return removed


def abandon(conn: sqlite3.Connection, stream_id: int, state: str, reason: str, *, kind: str | None = None,
            severity: str = "blocking") -> None:
    """End a ``running`` stream without sealing it: ``failed``, ``cancelled`` or ``blocked``.

    Its rows are removed. A failed or blocked stream gets a warning that says why (kind ``poison``
    for failed and ``blocked`` for blocked unless ``kind`` says otherwise); a cancelled one gets none.
    """
    if state not in ABANDON_STATES:
        raise ValueError(f"not how an unfinished stream ends: {state!r}")
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity: {severity!r}")
    _must_run(conn, stream_id)  # before a row is touched
    clear(conn, stream_id)
    with immediate(conn):
        conn.execute("UPDATE streams SET state = ?, state_reason = ?, finished_at = ? WHERE stream_id = ?",
                     (state, reason, _now(), stream_id))
        if state != "cancelled":
            kind = kind or ("poison" if state == "failed" else "blocked")
            _merge(conn, stream_id, kind, reason, _Warning(severity, 1))


def still_cancelled(conn: sqlite3.Connection, stream_id: int, reason: str) -> None:
    """Say anew why a ``cancelled`` stream waits: an import that took it up could not go on with it (its
    file is not there now). Its state, its identity and its rows (it has none) stay as they are."""
    with immediate(conn):
        changed = conn.execute("UPDATE streams SET state_reason = ? WHERE stream_id = ? AND state = 'cancelled'",
                               (reason, stream_id)).rowcount
    if not changed:
        raise _invalid("취소된 스트림이 아닙니다", stream_id=stream_id)


def interrupted(conn: sqlite3.Connection, stream_id: int, limit: int) -> bool:
    """Write down that the engine died while this ``running`` stream was being read. True when that
    was the ``limit``-th time and the stream was given up for it (``failed``); otherwise it stays
    ``running``, to be parsed again.

    The count is the stream's warning ``engine_interrupted`` (kind ``poison``): ``info`` while the
    stream is still tried, ``blocking`` once it is given up. ``attempts`` does not measure this: an
    archive is taken up again by every engine that goes on with an import, however the one before
    stopped.
    """
    if limit < 1:
        raise ValueError(f"not a number of times: {limit!r}")
    _must_run(conn, stream_id)
    before = conn.execute("SELECT count FROM ingest_warnings WHERE stream_id = ? AND kind = 'poison' AND reason = ?",
                          (stream_id, INTERRUPTED)).fetchone()
    if (before[0] if before else 0) + 1 >= limit:
        abandon(conn, stream_id, "failed", INTERRUPTED)  # its warning counts this time too
        return True
    with immediate(conn):
        _merge(conn, stream_id, "poison", INTERRUPTED, _Warning("info", 1))
    return False


def cleanup_unsealed(conn: sqlite3.Connection) -> list[tuple[int, int]]:
    """Remove the rows of every stream a dead engine left ``running``; (stream_id, attempts) of each.

    The streams stay ``running``: the engine parses them again with ``open_stream()`` or gives them
    up with ``abandon()``, by how often they were tried.
    """
    # A running stream is never sealed (a CHECK of the ledger).
    left = conn.execute("SELECT stream_id, attempts FROM streams WHERE state = 'running' ORDER BY stream_id").fetchall()
    for stream_id, _ in left:
        clear(conn, stream_id)
    return [(stream_id, attempts) for stream_id, attempts in left]
