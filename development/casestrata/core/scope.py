"""What the collection holds and what was made of it, by host (docs/spec/05_DESIGN_SPEC.md 6.1.2).

Each stream is matched against the baseline artifact table (``normalize/artifacts.yaml``). Nothing
of this is stored: it is worked out from the stream ledger every time, so a table that changes
applies to every case at once. The one thing a process remembers is what a sealed stream gave (typed
records or not, ``_Records``): that is asked of the events, costs a pass over the rows of the stream
when none of them is typed, and cannot change until the stream is read again or the case renormalized.

An entry of a host is

    interpreted      a stream of it was read whole or in part by a parser that interprets it, at
                     the version the table names or later, and gave what the entry promises: a typed
                     record (an event type, and so an evidence class) of the entry's codes (``kinds``)
                     or of any code, or file-system rows. That is what can be cited and adopted as
                     evidence of something; being read is not (design spec 6.1.2)
    untyped          read so, but what came of it has no event type: searchable, seen by no template,
                     rule or analysis (a Velociraptor result the parser has no kind for)
    no_records       every file of it read whole so, and nothing of the entry is in them (a SYSTEM hive
                     of Windows 7 has no BAM key; an empty file). Not "absent" either: there was nothing
                     that would record it
    not_interpreted  it was collected, but read by an older parser version or by another parser
                     (the plain text one): nothing typed came of it. A reparse makes it interpreted
    pending          collected, not read yet
    lost             collected, and its stream failed, was blocked or found no parser; or nothing of the
                     entry came of a file its parser could not read through (partial: damaged, over a
                     size limit), and the records may have been in what was not read
    raw_only         kept as text or as a file, by what the table says of it
    unsupported      not read, for the table's reason

A stream with no host takes its root's host when the root has exactly one (a KAPE or UAC folder is
one machine's); otherwise it is under the unknown host (""). A stream the table does not know of is
counted as unclassified (with a few paths as samples). A collection tool's own files (KAPE's copy
log, UAC's uac.log, Velociraptor's collection_context.json) tell which tool made a root; what that
tool usually gathers and the root lacks is ``missing``.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from collections import defaultdict
from dataclasses import dataclass, field

from casestrata.core.normalize import artifacts

UNREAD = ("pending", "running", "rebuilding", "cancelled")
LOST = ("failed", "blocked", "parser_missing")
READ = ("completed", "partial")
SAMPLES = 20
ORDER = ("not_interpreted", "untyped", "lost", "pending", "interpreted", "no_records", "raw_only", "unsupported")
# what an absence check cannot see through: what was not made into typed records, and what holds none
NOT_INTERPRETED = ("not_interpreted", "untyped", "no_records", "raw_only", "unsupported")


# where an older copy of a file sits: the hive backups Windows kept (config/RegBack), and the folders a
# collector gives the files of a volume shadow copy (\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN, KAPE's
# --vss, @GMT- snapshot names). They are other points in time of the same artifact, not more of it.
COPY = re.compile(r"/regback/|harddiskvolumeshadowcopy\d+|/@gmt-\d{4}\.|/vss\d+/|/shadow_?copy\d*/")


@dataclass(frozen=True)
class Item:
    id: str
    title: str
    os: str
    status: str
    streams: int
    reason: str | None = None
    copies: int = 0       # of those, older copies of the same file (RegBack, a shadow copy's folder; F17)
    untyped: int = 0      # of those, files read whose records of it have no event type: an interpreted entry
    #                       can hold them (a Velociraptor result of an artifact the parser has no kind for)


@dataclass(frozen=True)
class HostScope:
    host: str
    items: tuple[Item, ...]
    host_from_root: bool = False   # some of its streams had no host and took their root's


@dataclass(frozen=True)
class CollectorSeen:
    root: str
    collector: str
    title: str
    missing: tuple[Item, ...]


@dataclass(frozen=True)
class Scope:
    hosts: tuple[HostScope, ...]
    collectors: tuple[CollectorSeen, ...]
    unclassified: int
    unclassified_samples: tuple[str, ...]
    counts: dict[str, int] = field(default_factory=dict)
    table_sha256: str = ""


@dataclass
class _Stream:
    root: str
    lineage: str
    path: str
    state: str
    parser: str | None
    version: str | None
    origin: str
    host: str
    from_root: bool
    holder: int = 0       # the stream whose rows are its records: itself, or the twin it is a duplicate of
    reading: tuple = ()   # which reading of the holder they are of: its ``attempts`` and when it was sealed


# What the sealed streams of a case gave, kept for the process: {(database file, case): (the state of its
# interpretation, {question: answer})}. The newest cases only.
_KEPT: dict[tuple, tuple[tuple, dict[tuple, bool]]] = {}
_KEPT_LOCK = threading.Lock()
_KEEP = 8


class _Records:
    """What the streams of a case gave.

    A question is one probe of the events by ``stream_id``. That is quick when the stream has a typed
    record near its start, and a pass over all of its rows when it has none (a Velociraptor result of an
    artifact with no kind: a million rows took a quarter of a second, each time the scope was asked for).
    The rows of a sealed stream change in two ways only: it is read again (``attempts`` goes up and it is
    sealed at another time: the question is another), or the case is renormalized or a time of it
    reinterpreted (``interp_revisions`` gets a row, and what was kept is dropped). So an answer is kept for
    the process. While a revision is still running nothing is kept: its streams change one after another.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._seen: dict[tuple, bool] = {}
        runs, last, finished = conn.execute("SELECT count(*), coalesce(max(rev), 0), count(finished_at) "
                                            "FROM interp_revisions").fetchone()
        if runs != finished:
            return
        case = conn.execute("SELECT value FROM meta WHERE key = 'case_uid'").fetchone()
        where = (conn.execute("PRAGMA database_list").fetchone()[2], case[0] if case else None)
        with _KEPT_LOCK:   # the viewer answers on several threads
            kept = _KEPT.pop(where, None)
            if kept is not None and kept[0] == (runs, last):
                self._seen = kept[1]
            _KEPT[where] = ((runs, last), self._seen)   # the newest last
            while len(_KEPT) > _KEEP:
                del _KEPT[next(iter(_KEPT))]

    def _ask(self, what: str, stream: _Stream, kinds: tuple[str, ...], sql: str) -> bool:
        key = (what, stream.holder, stream.reading, kinds)
        if key not in self._seen:
            self._seen[key] = self._conn.execute(sql, (stream.holder, *kinds)).fetchone() is not None
        return self._seen[key]

    def typed(self, stream: _Stream, kinds: tuple[str, ...]) -> bool:
        if kinds:
            marks = ", ".join("?" * len(kinds))
            return self._ask("typed", stream, kinds, "SELECT 1 FROM events WHERE stream_id = ? AND event_code IN "
                             f"({marks}) AND event_type IS NOT NULL LIMIT 1")
        return self._ask("typed", stream, (), "SELECT 1 FROM events WHERE stream_id = ? AND event_type IS NOT NULL "
                         "LIMIT 1") or self._rows(stream)

    def any(self, stream: _Stream, kinds: tuple[str, ...]) -> bool:
        if kinds:
            marks = ", ".join("?" * len(kinds))
            return self._ask("any", stream, kinds, "SELECT 1 FROM events WHERE stream_id = ? AND event_code IN "
                             f"({marks}) LIMIT 1")
        return self._ask("any", stream, (), "SELECT 1 FROM events WHERE stream_id = ? LIMIT 1")

    def _rows(self, stream: _Stream) -> bool:
        """File-system rows ($MFT, $J): records, though not events."""
        return self._ask("rows", stream, (), "SELECT 1 FROM fs_sources f WHERE f.stream_id = ? AND (EXISTS (SELECT 1 "
                         "FROM fs_rows r WHERE r.fs_source_id = f.fs_source_id) OR EXISTS (SELECT 1 FROM usn_rows u "
                         "WHERE u.fs_source_id = f.fs_source_id))")


def _streams(conn: sqlite3.Connection) -> list[_Stream]:
    # The archives (containers) in one pass: parent_stream_id has no index, and a correlated EXISTS per stream
    # made this quadratic in the streams of the case (a disk image has hundreds of thousands).
    # What an external tool wrote is a stream of the stream it read (decision record 006), and that
    # stream is no archive for it: it is the evidence still, and is counted as before the tool ran.
    parents = {row[0] for row in conn.execute(
        "SELECT DISTINCT parent_stream_id FROM streams WHERE parent_stream_id IS NOT NULL AND stream_id NOT IN "
        "(SELECT output_stream_id FROM external_tool_runs WHERE output_stream_id IS NOT NULL)")}
    rows = [(*row, row[0] in parents) for row in conn.execute(
        "SELECT s.stream_id, r.label, s.lineage, s.state, coalesce(d.parser, s.parser), "
        "coalesce(d.parser_version, s.parser_version), coalesce(d.state, s.state), s.origin, s.host_id, "
        "coalesce(h.name, ''), s.duplicate_of, coalesce(d.attempts, s.attempts), "
        "coalesce(d.finished_at, s.finished_at) "
        "FROM streams s JOIN evidence_roots r ON r.root_id = s.root_id "
        "LEFT JOIN streams d ON d.stream_id = s.duplicate_of LEFT JOIN hosts h ON h.host_id = s.host_id "
        "WHERE s.host_id = 0 OR h.host_id IS NOT NULL ORDER BY s.stream_id")]
    hosts_of_root: dict[str, set[str]] = defaultdict(set)
    for _, root, _, _, _, _, _, _, host_id, host, _, _, _, parent in rows:
        if host_id and not parent:
            hosts_of_root[root].add(host)
    out = []
    for (stream_id, root, lineage, own_state, parser, version, state, origin, host_id, host, dup, tries, at,
         parent) in rows:
        if parent:   # an archive: its members are the streams
            continue
        from_root = False
        if not host_id and len(hosts_of_root[root]) == 1:
            host, from_root = next(iter(hosts_of_root[root])), True
        out.append(_Stream(root, lineage, artifacts.path_of(lineage), state if dup else own_state, parser, version,
                           origin, host if host_id or from_root else "", from_root, dup or stream_id, (tries, at)))
    return out


def _read(entry: artifacts.Entry, streams: list[_Stream]) -> list[_Stream]:
    return [s for s in streams if s.state in READ and entry.reads(s.parser, s.version)]


def _untyped(entry: artifacts.Entry, streams: list[_Stream], records: _Records) -> int:
    """The streams read so that gave records of the entry, none of them typed (6.1.2)."""
    if entry.status != "interpreted" or entry.along:
        return 0
    return sum(1 for s in _read(entry, streams) if not records.typed(s, entry.kinds) and records.any(s, entry.kinds))


def _status(entry: artifacts.Entry, streams: list[_Stream], records: _Records) -> str:
    if entry.status != "interpreted":
        return entry.status
    read = _read(entry, streams)
    if read and (entry.along or any(records.typed(s, entry.kinds) for s in read)):
        return "interpreted"
    if any(s.state in UNREAD for s in streams):
        return "pending"
    if any(records.any(s, entry.kinds) for s in read):
        return "untyped"
    # Nothing of the entry came of it. That says "no records" only when its parser read every file of it
    # through: a file it could not (partial) or one that failed may be where they were (9.3 c)
    if any(s.state in LOST for s in streams) or any(s.state != "completed" for s in read):
        return "lost"
    if read and len(read) == len(streams):
        return "no_records"
    return "not_interpreted"


def streams_of(conn: sqlite3.Connection) -> list[_Stream]:
    """The streams of the case as the scope places them: each under its own host, or under its root's when
    it names none and the root has exactly one. For a caller that asks more of them than ``measure`` says
    (which host a tool's output is of) and hands them to ``measure`` so that they are read once."""
    return _streams(conn)


def hosts_read_by(streams: list[_Stream], parsers: tuple[str, ...], states: tuple[str, ...] | None = None) -> dict[int, set[str]]:
    """Of the streams one of ``parsers`` read (in one of ``states``, any when None): the stream whose rows are
    its records -> the hosts it is placed under, in lower case (``""``: no host anyone knows)."""
    out: dict[int, set[str]] = defaultdict(set)
    for stream in streams:
        if stream.parser in parsers and (states is None or stream.state in states):
            out[stream.holder].add(stream.host.lower())
    return out


def measure(conn: sqlite3.Connection, table: artifacts.Table | None = None, *,
            streams: list[_Stream] | None = None) -> Scope:
    """The scope of the case ``conn`` holds. Inside the caller's read transaction."""
    table = table or artifacts.table()
    streams = _streams(conn) if streams is None else streams
    records = _Records(conn)
    per_host: dict[str, dict[str, list[_Stream]]] = defaultdict(lambda: defaultdict(list))
    from_root: dict[str, bool] = defaultdict(bool)
    marked: dict[str, set[str]] = defaultdict(set)     # by root: the collection tools one of whose files it has
    matched_in_root: dict[str, set[str]] = defaultdict(set)
    unclassified: list[str] = []
    for stream in streams:
        found, tools = table.held_by(stream.path, stream.parser)
        if tools:
            marked[stream.root].update(tool.id for tool in tools)
        if not found:
            if stream.origin == "original" and stream.state not in UNREAD:
                unclassified.append(stream.lineage)
            continue
        for entry in found:
            per_host[stream.host][entry.id].append(stream)
            matched_in_root[stream.root].add(entry.id)
        from_root[stream.host] = from_root[stream.host] or stream.from_root
    counts: dict[str, int] = defaultdict(int)
    hosts = []
    for host in sorted(per_host, key=lambda h: (h == "", h.lower())):
        items = []
        for entry in table.entries:
            held = per_host[host].get(entry.id)
            if not held:
                continue
            status = _status(entry, held, records)
            counts[status] += 1
            items.append(Item(entry.id, entry.title, entry.os, status, len(held), entry.reason,
                              sum(1 for s in held if COPY.search(s.path)), _untyped(entry, held, records)))
        items.sort(key=lambda i: (ORDER.index(i.status), i.title))
        hosts.append(HostScope(host, tuple(items), from_root[host]))
    seen = []
    for root, tools in sorted(marked.items()):
        for collector in table.collectors:
            if collector.id not in tools:
                continue
            missing = tuple(Item(e.id, e.title, e.os, "missing", 0, None) for e in
                            (table.entry(i) for i in collector.expects) if e and e.id not in matched_in_root[root])
            seen.append(CollectorSeen(root, collector.id, collector.title, missing))
    return Scope(tuple(hosts), tuple(seen), len(unclassified), tuple(unclassified[:SAMPLES]), dict(counts),
                 table.sha256.hex())


def state(conn: sqlite3.Connection, entry_id: str, host: str, table: artifacts.Table | None = None) -> str | None:
    """The status of one entry on ``host`` (its own streams and those of no known host), or None when
    nothing of it was collected there. What an absence check asks before it may say ``absent``.

    Only the streams read as they were collected count. A copy a tool or a query made (an export, a
    tool's output) may hold the entry's records, and those are shown as present; it does not stand for
    the artifact when the question is whether something is not there (design spec 5.10, 9.3)."""
    table = table or artifacts.table()
    entry = table.entry(entry_id)
    if entry is None:
        raise KeyError(entry_id)
    held = [s for s in _streams(conn) if s.origin == "original" and s.host.lower() in (host.lower(), "")
            and entry.holds(s.path, s.parser)]
    return _status(entry, held, _Records(conn)) if held else None
