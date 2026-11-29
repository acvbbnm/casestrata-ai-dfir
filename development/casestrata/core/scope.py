"""What the collection holds and what was made of it, by host (docs/spec/05_DESIGN_SPEC.md 6.1.2).

Each stream is matched against the baseline artifact table (``normalize/artifacts.yaml``). Nothing
of this is stored: it is worked out from the stream ledger every time, so a table that changes
applies to every case at once.

An entry of a host is

    interpreted      a stream of it was read whole or in part by a parser that interprets it, at
                     the version the table names or later
    not_interpreted  it was collected, but read by an older parser version or by another parser
                     (the plain text one): nothing typed came of it. A reparse makes it interpreted
    pending          collected, not read yet
    lost             collected, and its stream failed, was blocked or found no parser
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
from collections import defaultdict
from dataclasses import dataclass, field

from casestrata.core.normalize import artifacts

UNREAD = ("pending", "running", "rebuilding", "cancelled")
LOST = ("failed", "blocked", "parser_missing")
READ = ("completed", "partial")
SAMPLES = 20
ORDER = ("not_interpreted", "lost", "pending", "interpreted", "raw_only", "unsupported")
NOT_INTERPRETED = ("not_interpreted", "raw_only", "unsupported")   # what an absence check cannot see through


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


def _streams(conn: sqlite3.Connection) -> list[_Stream]:
    # The archives (containers) in one pass: parent_stream_id has no index, and a correlated EXISTS per stream
    # made this quadratic in the streams of the case (a disk image has hundreds of thousands).
    parents = {row[0] for row in conn.execute(
        "SELECT DISTINCT parent_stream_id FROM streams WHERE parent_stream_id IS NOT NULL")}
    rows = [(*row, row[0] in parents) for row in conn.execute(
        "SELECT s.stream_id, r.label, s.lineage, s.state, coalesce(d.parser, s.parser), "
        "coalesce(d.parser_version, s.parser_version), coalesce(d.state, s.state), s.origin, s.host_id, "
        "coalesce(h.name, ''), s.duplicate_of IS NOT NULL "
        "FROM streams s JOIN evidence_roots r ON r.root_id = s.root_id "
        "LEFT JOIN streams d ON d.stream_id = s.duplicate_of LEFT JOIN hosts h ON h.host_id = s.host_id "
        "WHERE s.host_id = 0 OR h.host_id IS NOT NULL ORDER BY s.stream_id")]
    hosts_of_root: dict[str, set[str]] = defaultdict(set)
    for _, root, _, _, _, _, _, _, host_id, host, _, parent in rows:
        if host_id and not parent:
            hosts_of_root[root].add(host)
    out = []
    for _, root, lineage, own_state, parser, version, state, origin, host_id, host, dup, parent in rows:
        if parent:   # an archive: its members are the streams
            continue
        from_root = False
        if not host_id and len(hosts_of_root[root]) == 1:
            host, from_root = next(iter(hosts_of_root[root])), True
        out.append(_Stream(root, lineage, artifacts.path_of(lineage), state if dup else own_state, parser, version,
                           origin, host if host_id or from_root else "", from_root))
    return out


def _status(entry: artifacts.Entry, streams: list[_Stream]) -> str:
    if entry.status != "interpreted":
        return entry.status
    if any(s.state in READ and entry.reads(s.parser, s.version) for s in streams):
        return "interpreted"
    if any(s.state in UNREAD for s in streams):
        return "pending"
    if any(s.state in LOST for s in streams):
        return "lost"
    return "not_interpreted"


def measure(conn: sqlite3.Connection, table: artifacts.Table | None = None) -> Scope:
    """The scope of the case ``conn`` holds. Inside the caller's read transaction."""
    table = table or artifacts.table()
    streams = _streams(conn)
    per_host: dict[str, dict[str, list[_Stream]]] = defaultdict(lambda: defaultdict(list))
    from_root: dict[str, bool] = defaultdict(bool)
    per_root: dict[str, list[_Stream]] = defaultdict(list)
    matched_in_root: dict[str, set[str]] = defaultdict(set)
    unclassified: list[str] = []
    for stream in streams:
        per_root[stream.root].append(stream)
        found = table.entries_for(stream.path, stream.parser)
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
            status = _status(entry, held)
            counts[status] += 1
            items.append(Item(entry.id, entry.title, entry.os, status, len(held), entry.reason,
                              sum(1 for s in held if COPY.search(s.path))))
        items.sort(key=lambda i: (ORDER.index(i.status), i.title))
        hosts.append(HostScope(host, tuple(items), from_root[host]))
    seen = []
    for root, held in sorted(per_root.items()):
        for collector in table.collectors:
            if not any(collector.pattern.fullmatch(s.path) for s in held):
                continue
            missing = tuple(Item(e.id, e.title, e.os, "missing", 0, None) for e in
                            (table.entry(i) for i in collector.expects) if e and e.id not in matched_in_root[root])
            seen.append(CollectorSeen(root, collector.id, collector.title, missing))
    return Scope(tuple(hosts), tuple(seen), len(unclassified), tuple(unclassified[:SAMPLES]), dict(counts),
                 table.sha256.hex())


def state(conn: sqlite3.Connection, entry_id: str, host: str, table: artifacts.Table | None = None) -> str | None:
    """The status of one entry on ``host`` (its own streams and those of no known host), or None when
    nothing of it was collected there. What an absence check asks before it may say ``absent``."""
    table = table or artifacts.table()
    entry = table.entry(entry_id)
    if entry is None:
        raise KeyError(entry_id)
    held = [s for s in _streams(conn) if s.host.lower() in (host.lower(), "") and entry.holds(s.path, s.parser)]
    return _status(entry, held) if held else None
