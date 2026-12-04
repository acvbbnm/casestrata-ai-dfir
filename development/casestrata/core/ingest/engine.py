"""Engine: the one process that ingests (docs/spec/05_DESIGN_SPEC.md 5, 7.4).

``Engine(case_dir).run()`` takes the engine lock of the case, puts in order what an engine that
died left behind, and then runs the jobs of the queue one at a time. Two kinds of job are done
here: ``register_root`` and ``ingest``.

An ingest job of one evidence root goes through these stages:

    discover   every file under the root gets its ``pending`` row first
    leads      the streams that matter first (security and system logs, the SYSTEM hive, detection
               logs, Prefetch) ...
    evidence   ... then everything else

A stream is spooled (read once, hashed) and then looked at:

    an archive (ZIP, tar)   its members become streams of their own. The archive stays ``running``
                            until the last of them has ended, then it is sealed.
    a disk image (F18)      as a ZIP: the files of its file systems are its members. One that no parser
                            takes is hashed where it lies, not copied (``archive.hash_member``).
    no parser claims it     ``unsupported``, with its hash
    parsed before           the same content, parser and origin are already sealed: it is sealed as
                            their duplicate, without events (design spec 4.1)
    otherwise               a worker parses it (``supervisor``)

Which of two streams with the same content gets the events does not depend on timing: while one
is being parsed, the other waits for how that ends.

When the engine cannot go on (the disk is full, the database fails) it ends its workers, fails the
job and stops. Rows of streams that were not sealed are invisible to queries, and the next engine
removes them (``writer.cleanup_unsealed``).
"""
from __future__ import annotations

import heapq
import json
import itertools
import os
import re
import shutil
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casestrata.core import CORE_VERSION, connect, control, ids, normalize, timeliner, worker
from casestrata.core import rules as rule_engine
from casestrata.core.accessor import archive, discover, roots, triage
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.accessor.spool import CHANGED, INSUFFICIENT_DISK, SPOOL_DIR, STAGED_DIR, Blocked, Spool
from casestrata.core.errors import CaseStrataError
from casestrata.core import frames
from casestrata.core.frames import End
from casestrata.core.ingest import (candidates, coverage, detections, gaps, graph, lock, partition_hosts, renormalize,
                                    ruleguard,
                                    supervisor, tools, writer)
from casestrata.core.parsers import HEAD_BYTES, ParseIssue, Parser, companions, registry

INTERRUPTIONS = 5        # deaths of the engine while one stream was being read, before that stream is given up
HELD_MAX = 64 * 2**20    # bytes of tar members that wait for their twin before the tar is read on
RULES_ENV = "CASESTRATA_RULES"   # folders of rules to read besides those shipped (os.pathsep between)
LATEST_OFFSET = timedelta(hours=14)  # the zone furthest ahead of UTC: a local date is never later than this
HEARTBEAT = 5.0          # seconds between two signs of life in engine_state
LOOK = 0.25              # seconds between two looks at whether the job was asked to stop
ZIP_FIRST = -1           # the place in the queue of a ZIP: its members, leads among them, are known only once it is listed
ARCHIVE = "archive"
CONTAINER_FAILED = "container_failed"
UNSUPPORTED = "unsupported"
RAW_ONLY = "raw_only"
TOOL_WORK = "tool-"      # the work folder of one run of an external tool, in the spool: tool-<job>
TOOL_INTERRUPTED = "tool_run_interrupted"
TOOL_UNRECOGNISED = "tool_output_unrecognised"
REST = 9                 # the priority of a stream that is not a lead

# File names that are read first, in the order of reading (design spec 5.2). Lower-case, and as a
# lineage spells them: the "%" of a channel log's file name is "%25" there.
_LEADS = (
    ("security.evtx", "system.evtx"),
    ("system",),  # the hive: it holds the time zone of the host
    ("microsoft-windows-windows defender%254operational.evtx", "microsoft-windows-sysmon%254operational.evtx"),
)


def priority(lineage: str) -> int:
    """When a stream is read: 0 first, ``REST`` last. By its file name, since nothing else is known yet."""
    name = registry.stream_name(lineage).lower()
    for rank, names in enumerate(_LEADS):
        if name in names:
            return rank
    return len(_LEADS) if name.endswith(".pf") else REST


_WAITING = ", ".join(f"'{state}'" for state in writer.REOPENED)  # for SQL: the states an import takes up


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _warning_kind(reason: str) -> str:
    return reason if reason in ("archive_budget", "source_changed") else "blocked"


def _knows(parser: Parser, head: bytes, name: str) -> bool:
    """Whether the parser takes the stream for one it reads."""
    try:
        return bool(parser.sniff(head, name) > 0)
    except Exception:
        return False


def _note(notice: archive.Notice) -> ParseIssue:
    """What an archive says about itself, as an issue of its stream. An archive that was cut short
    or stopped at a limit lost members, so its stream is partial."""
    return ParseIssue(notice.reason, "", notice.kind, notice.severity, 0 if notice.severity == "info" else 1,
                      notice.detail[:500])


@dataclass
class _Item:
    """A stream to look at."""
    stream_id: int
    lineage: str
    state: str                             # pending, or running: left by an engine that died; ``AGAIN``: a
                                           # container read to its end before, listed once more (--full-disk)
    os_path: str | None = None             # a file under the root ...
    member: archive.Member | None = None   # ... or a member
    container: _Container | None = None    # of this archive
    twin_key: tuple | None = None          # set while it waits for a stream of the same content
    stub: SpooledSource | None = None      # its hash and size from when it was read
    held: SpooledSource | None = None      # its copy, kept while it waits when it cannot be read again
    parser_name: str | None = None         # what an external tool wrote: read by the parser of its adapter


@dataclass
class _Container:
    """An archive whose members are being read."""
    item: _Item
    stream: writer.Stream
    source: SpooledSource
    listing: Iterator[archive.Member | archive.Notice] | None
    notes: list[ParseIssue] = field(default_factory=list)
    open_members: int = 0  # members that were queued and have not ended
    siblings: dict[str, archive.Member] = field(default_factory=dict)  # ZIP: members a parser may want along (F17)
    along: archive.Along | None = None                                 # tar: the same, read ahead (archive.tar_along)
    parts: tuple[SpooledSource, ...] = ()  # a split image: the segments after the first, spooled (F18)

    def discard(self) -> None:
        self.source.discard()
        for part in self.parts:
            _drop_part(part)
        for copy in (self.along.found.values() if self.along is not None else ()):
            copy.discard()
        self.along = None


_ALONG = (".log1", ".log2", "-wal", "-journal")


_SEGMENT = re.compile(r"\.(?:e[0-9]{2}|e[a-z]{2}|[0-9]{3})$", re.IGNORECASE)
STAGE_MARGIN = (3, 2)  # free space the segments of a split image need: their size times 1.5


def _gap(missing: str, later: Iterator[str], there: Callable[[str], bool], notes: list[ParseIssue]) -> None:
    """A segment of a split image that is not there while one after it is (E01 and E03, no E02): the segments are
    read up to the gap, as before, and the gap is said (``missing_segment``, a loss), never taken for the end of
    the image (patch 9-1). ``later``: the names after ``missing``, in order."""
    beyond = next((name for name in later if there(name)), None)
    if beyond is not None:
        notes.append(ParseIssue("missing_segment", missing, severity="degraded", lost=1,
                                sample=f"{beyond} is there, {missing} is not"))


def _drop_part(part: SpooledSource) -> None:
    """Discard a segment an image was read with; one taken out of a ZIP takes its staging folder along once
    that is empty."""
    if part.path is not None and os.path.basename(os.path.dirname(os.path.dirname(part.path))) == STAGED_DIR:
        Spool.unstage(part)
    else:
        part.discard()


def _is_segment(lineage: str) -> bool:
    """Whether a ZIP member may be a later segment of a split image (``x.E02``, ``x.EAA``, ``x.002``)."""
    return _SEGMENT.search(lineage.rsplit("/", 1)[-1].rsplit("!", 1)[-1]) is not None


def _may_go_along(lineage: str) -> bool:
    """Whether a ZIP member is a file some parser reads along with another (a hive's log, a database's
    write-ahead log, /etc/hostname): only those are kept by name for the lookup."""
    name = lineage.rsplit("/", 1)[-1].rsplit("!", 1)[-1].lower()
    return name.endswith(_ALONG) or name == "hostname"


def rule_artifacts(ruleset: rule_engine.Ruleset) -> frozenset[str] | None:
    """The artifacts a rule of the set can fit; None when one of them fits any."""
    found: set[str] = set()
    for rule in ruleset.active:
        if rule.artifacts is None:
            return None
        found |= rule.artifacts
    return frozenset(found)


def sweep_members(evidence: sqlite3.Connection) -> int:
    """Members of an archive that will not be read again, and that have not ended, are blocked; how
    many. Those that wait, and those an import began (an engine that died, a job that was cancelled):
    no import takes them up without their archive. Goes round again, since such a member may be an
    archive with members of its own."""
    total = 0
    while True:
        rows = evidence.execute(
            "SELECT m.stream_id, m.state FROM streams m JOIN streams a ON a.stream_id = m.parent_stream_id "
            f"WHERE m.state IN ({_WAITING}) AND a.state IN ('failed', 'blocked') ORDER BY m.stream_id LIMIT 1000"
        ).fetchall()
        if not rows:
            return total
        for stream_id, state in rows:
            if state == "running":  # its rows go, and it gets the same warning
                writer.abandon(evidence, stream_id, "blocked", CONTAINER_FAILED)
            else:
                writer.close_unread(evidence, stream_id, "blocked", CONTAINER_FAILED)
                writer.warn(evidence, stream_id, "blocked", "blocking", CONTAINER_FAILED)
        total += len(rows)


class _Cancelled(Exception):
    """The job was asked to stop (raised by ``_Import._tick``)."""


AGAIN = "sealed"   # the state of an item that is a container read to its end before and listed once more


class _Import:
    """One ingest job on one root."""

    def __init__(self, engine: Engine, job: control.Job, root: roots.Root) -> None:
        self._engine = engine
        self._job = job
        self._root = root
        self._evidence = engine.evidence
        self._control = engine.control
        self._spool = engine.spool
        self._budget = archive.Budget.for_spool(engine.spool, **engine.archive_limits)
        self._sup = supervisor.Supervisor(engine.case_dir, engine.evidence, engine.control, job.job_uid,
                                          workers=engine.workers, limits=engine.limits, command=engine.command)
        self._queue: list[tuple[int, int, _Item]] = []
        self._order = itertools.count()
        self._tars: list[_Container] = []
        self._containers: list[_Container] = []
        self._parsing: dict[tuple, int] = {}         # (sha256, parser, version, origin) of the streams with a worker
        self._parked: dict[tuple, list[_Item]] = {}  # the streams of the same content that wait for one of those
        self._running: dict[int, _Item] = {}
        # An ingest that asks for the whole disk lists once more the images that were read as a triage
        # collection is, and the archives they are in: their stream ids (``_to_list_again``).
        self._whole = (job.params or {}).get("full_disk") is True
        self._again: set[int] = set()
        self._held = 0       # bytes of copies kept by parked tar members
        self._leads = 0      # leads that have not ended
        self._import_id = 0
        self._beat = time.monotonic()
        self._looked = float("-inf")

    # --- the job ---------------------------------------------------------------------------------

    def run(self) -> dict[str, Any] | None:
        """Ingest the root. Returns the summary, or None when the job was cancelled."""
        try:
            return self._run()
        except BaseException:
            self._sup.close()
            raise

    def run_only(self, items: Sequence[_Item]) -> dict[str, Any] | None:
        """Read the streams given and nothing else of the root (what an external tool wrote), as an
        ingest reads the streams it finds. Returns the summary, or None when the job was cancelled."""
        try:
            self._import_id = self._begin_import()
            self._set_import("running")
            control.set_stage(self._control, self._job.job_uid, "evidence")
            for item in items:
                if item.held is not None:
                    self._held += item.held.size
                self._push(item)
            try:
                while self._queue or self._tars or self._sup.busy:
                    self._tick()
                    self._fill()
                    for done in self._sup.poll():
                        self._ended(done)
            except _Cancelled:
                return self._cancel()
            self._inherit_hosts()
            self._resolve_times()
            candidates.refresh(self._evidence)
            self._set_import("finished")
            return {"import_id": self._import_id, "memory_limited": self._sup.confined is not False}
        except BaseException:
            self._sup.close()
            raise

    def _run(self) -> dict[str, Any] | None:
        job_uid, root_id = self._job.job_uid, self._root.root_id
        self._import_id = self._begin_import()
        control.set_stage(self._control, job_uid, "discover")
        found = discover.discover(self._evidence, self._root)
        waiting = dict(self._evidence.execute(
            "SELECT stream_id, state FROM streams WHERE root_id = ? AND parent_stream_id IS NULL "
            f"AND state IN ({_WAITING})", (root_id,)))
        self._again = self._to_list_again() if self._whole else set()
        for one in found:
            if one.added and one.entry.state == "blocked":
                self._warn_blocked(one.stream_id, one.entry.reason)
            elif one.entry.state == "pending" and one.stream_id in waiting:
                self._push(_Item(one.stream_id, one.entry.lineage, waiting[one.stream_id], os_path=one.entry.os_path))
            elif one.entry.state == "pending" and one.stream_id in self._again:
                self._push(_Item(one.stream_id, one.entry.lineage, AGAIN, os_path=one.entry.os_path))
        self._set_import("running")
        stage = "leads"
        control.set_stage(self._control, job_uid, stage)
        try:
            while self._queue or self._tars or self._sup.busy:
                self._tick()
                self._fill()
                for done in self._sup.poll():
                    self._ended(done)
                if stage == "leads" and not self._leads:
                    stage = "evidence"
                    control.set_stage(self._control, job_uid, stage)
        except _Cancelled:
            return self._cancel()
        if stage == "leads":  # nothing waited: there was no lead to wait for
            control.set_stage(self._control, job_uid, "evidence")
        sweep_members(self._evidence)
        self._close_unreachable()
        self._inherit_hosts()
        self._resolve_times()
        found = candidates.refresh(self._evidence)
        if found:
            control.add_event(self._control, self._job.job_uid, "info",
                              f"{found} remaining candidates")
        self._set_import("finished")
        states = dict(self._evidence.execute("SELECT state, count(*) FROM streams WHERE root_id = ? GROUP BY state",
                                             (root_id,)))
        return {"import_id": self._import_id, "root_id": root_id, "streams": states,
                "memory_limited": self._sup.confined is not False}

    def _to_list_again(self) -> set[int]:
        """The disk images of the root that were read to their end as a triage collection is (they carry
        the note ``skipped_os_triage``), with the archives they are in: what an ingest that asks for the
        whole disk lists once more. An image that is the copy of another has no members of its own."""
        out: set[int] = set()
        rows = self._evidence.execute(
            "SELECT s.stream_id FROM streams s JOIN ingest_warnings w ON w.stream_id = s.stream_id WHERE s.root_id = ? "
            "AND s.sealed = 1 AND s.duplicate_of IS NULL AND s.parser = ? AND w.reason = ?",
            (self._root.root_id, archive.IMAGE, triage.SKIPPED)).fetchall()
        for (stream_id,) in rows:
            while stream_id is not None and stream_id not in out:
                out.add(stream_id)
                stream_id = self._evidence.execute("SELECT parent_stream_id FROM streams WHERE stream_id = ? AND "
                                                   "sealed = 1", (stream_id,)).fetchone()
                stream_id = stream_id[0] if stream_id else None
        return out

    def _begin_import(self) -> int:
        with connect.immediate(self._evidence):
            row = self._evidence.execute("SELECT import_id FROM imports WHERE job_uid = ?",
                                         (self._job.job_uid,)).fetchone()
            if row:  # the job ran before and its engine died
                self._evidence.execute("UPDATE imports SET state = 'discovering', finished_at = NULL "
                                       "WHERE import_id = ?", row)
                return row[0]
            return self._evidence.execute(
                "INSERT INTO imports (root_id, job_uid, engine_version, norm_hash, state, started_at) "
                "VALUES (?, ?, ?, ?, 'discovering', ?)",
                (self._root.root_id, self._job.job_uid, CORE_VERSION, self._engine.rules.norm_hash, _now())).lastrowid

    def _zones(self) -> dict[str, tuple[str, str]]:
        """The time zones known for hosts, for the worker's Timeliner."""
        return {name: (tz, basis) for name, tz, basis in self._evidence.execute(
            "SELECT name, tz_name, tz_basis FROM hosts WHERE tz_name IS NOT NULL AND tz_basis IS NOT NULL")}

    def _inherit_hosts(self) -> None:
        """What in a disk image's partition names no machine is of the machine the partition is of
        (``partition_hosts``): before the zones, so that its local times are placed by that machine's."""
        done = partition_hosts.inherit(self._evidence)
        if done["streams"]:
            control.add_event(self._control, self._job.job_uid, "info",
                              f"{done['streams']} streams of disk images given the machine of their partition "
                              f"({done['events']} events)")

    def _resolve_times(self) -> None:
        """Give the naive events of a host its zone, now that the import may have found it (6.4)."""
        hosts = self._evidence.execute(
            "SELECT h.host_id, h.tz_name, h.tz_basis FROM hosts h WHERE h.tz_name IS NOT NULL AND h.tz_basis IS NOT NULL "
            "AND EXISTS (SELECT 1 FROM events e JOIN streams s ON s.stream_id = e.stream_id WHERE e.host_id = h.host_id "
            "AND e.tz_basis = 'unknown' AND e.ts_naive_us IS NOT NULL AND s.origin = 'original')").fetchall()
        for host_id, tz_name, tz_basis in hosts:
            with connect.immediate(self._evidence):
                rev = self._evidence.execute(
                    "INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, started_at) "
                    "VALUES ('host_tz_resolved', ?, ?, ?, ?)",
                    (json.dumps({"host_id": host_id}), json.dumps({"tz_name": tz_name, "tz_basis": tz_basis}),
                     self._engine.rules.norm_hash, _now())).lastrowid
                changed = timeliner.resolve_time(self._evidence, host_id, tz_name, tz_basis, rev)
                if changed:   # the spans and gaps of its units carry those times (9.1, 9.3)
                    gaps.follow(self._evidence, host_id)
                self._evidence.execute("UPDATE interp_revisions SET rows_changed = ?, finished_at = ? WHERE rev = ?",
                                       (changed, _now(), rev))
                self._evidence.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
            control.add_event(self._control, self._job.job_uid, "info",
                              f"host {host_id}: {changed} events given the zone {tz_name}")

    def _set_import(self, state: str) -> None:
        with connect.immediate(self._evidence):
            self._evidence.execute("UPDATE imports SET state = ?, finished_at = ? WHERE import_id = ?",
                                   (state, None if state == "running" else _now(), self._import_id))

    def _tick(self) -> None:
        """Between two pieces of work: a sign of life now and then, and a look at whether the job
        was asked to stop (raises ``_Cancelled``). Also while the engine works on streams that need
        no worker, which can be all of them for a while: a folder of files no parser reads, a ZIP
        of many members."""
        now = time.monotonic()
        if now - self._beat >= HEARTBEAT:
            self._beat = now
            control.heartbeat(self._control)
        if now - self._looked >= LOOK:
            self._looked = now
            if control.get(self._control, self._job.job_uid).cancel_requested:
                raise _Cancelled

    def _close_unreachable(self) -> None:
        """What has not ended when everything found was looked at was not found by this import: a
        file removed since an earlier import listed it, or one under a folder that could not be
        read this time. It gets a ``not_found`` warning, and is read when it is there again:

        - one that was never read is closed as ``blocked`` (``not_found``), and discovery gives the
          lineage a fresh row when it finds it again;
        - one that was begun before has its identity, made of its lineage and its content: should
          it be there again it is that stream again, and a second row would be a second stream of
          that identity. It stays one an import takes up: ``cancelled``, and a line in the job log
          says how many. No warning: it would stay on the stream once it is read after all. One
          a stopped engine left (``engine_stopped``: "the next engine reads it on") is ``not_found``
          from now on: no engine reads it on as things are.
        """
        rows = self._evidence.execute(
            f"SELECT stream_id, state, state_reason FROM streams WHERE root_id = ? AND state IN ({_WAITING}) "
            "ORDER BY stream_id DESC", (self._root.root_id,)).fetchall()
        begun = 0
        for stream_id, state, reason in rows:
            if state == "pending":
                writer.close_unread(self._evidence, stream_id, "blocked", discover.NOT_FOUND)
                self._warn_blocked(stream_id, discover.NOT_FOUND)
                continue
            if state == "running":
                writer.abandon(self._evidence, stream_id, "cancelled", discover.NOT_FOUND)
            elif reason == supervisor.STOPPED:
                writer.still_cancelled(self._evidence, stream_id, discover.NOT_FOUND)
            begun += 1
        if begun:
            control.add_event(self._control, self._job.job_uid, "warning",
                              f"{begun} streams begun by an earlier import were not found; they stay cancelled "
                              "and are read when they are there again")

    def _cancel(self) -> None:
        """End the workers. What was not begun stays ``pending`` for a later import."""
        for done in self._sup.cancel():
            self._running.pop(done.task.stream.stream_id)
            done.task.source.discard()
        waiting = [item for _, _, item in self._queue] + [item for items in self._parked.values() for item in items]
        for item in waiting:
            for source in (item.held, item.member.spooled if item.member else None):
                if source is not None:
                    source.discard()
            if item.state == "running":  # left by an engine that died, and not begun again
                writer.abandon(self._evidence, item.stream_id, "cancelled", supervisor.CANCELLED)
        for container in reversed(self._containers):  # the inner ones first
            if container.listing is not None:
                container.listing.close()  # type: ignore[attr-defined]
            if container.item.state != AGAIN:         # one listed again is sealed, and stays as it was read
                writer.abandon(self._evidence, container.stream.stream_id, "cancelled", supervisor.CANCELLED)
            container.discard()
        self._set_import("cancelled")
        return None

    # --- the queue -------------------------------------------------------------------------------

    def _push(self, item: _Item) -> None:
        """Queue a stream that was just found. A ZIP goes first: listing it is cheap (its directory)
        and tells where its leads are. A tar is read in order and cannot be listed ahead."""
        rank = priority(item.lineage)
        if rank < REST:
            self._leads += 1
        elif registry.stream_name(item.lineage).lower().endswith(".zip"):
            rank = ZIP_FIRST
        if item.container is not None:
            item.container.open_members += 1
        heapq.heappush(self._queue, (rank, next(self._order), item))

    def _fill(self) -> None:
        """Begin streams while a worker is free. A tar is read on only when nothing else waits, so
        it is not unpacked far ahead of the parsing."""
        while self._sup.free and (self._queue or self._tars):
            if self._queue:
                self._begin(heapq.heappop(self._queue)[2])
            elif self._held > HELD_MAX:
                break
            else:
                self._next_member(self._tars[-1])
            self._tick()

    @contextmanager
    def _reading(self, container: _Container) -> Iterator[None]:
        """Mark the archive as being read by the engine itself, as a stream with a worker is marked.
        Should the engine die on it, the next one finds the mark (``Engine._recover``). When the
        reading fails in any other way the mark is removed with all others (``Engine._do``)."""
        if container.item.state == AGAIN:   # sealed: nothing of it is to be given up should the engine die on it
            yield
            return
        lineage = container.item.lineage
        control.set_inflight(self._control, self._job.job_uid, lineage, attempt=container.stream.attempts,
                             worker_pid=os.getpid())
        try:
            yield
        except _Cancelled:  # a stop that was asked for: the engine did not die on it
            control.end_inflight(self._control, self._job.job_uid, lineage)
            raise
        control.end_inflight(self._control, self._job.job_uid, lineage)

    def _next_member(self, container: _Container) -> None:
        with self._reading(container):
            found = next(container.listing, None)
        if found is None:
            container.listing = None
            self._tars.remove(container)
            self._maybe_seal(container)
        elif isinstance(found, archive.Notice):
            container.notes.append(_note(found))
        else:
            self._record(container, [found])

    def _record(self, container: _Container, members: Sequence[archive.Member]) -> None:
        """Give the members their ledger rows and queue the ones that are still to be read."""
        if not members:
            return
        rows = discover.record(self._evidence, self._root, members, parent_stream_id=container.stream.stream_id)
        ids = [one.stream_id for one in rows]
        states = dict(self._evidence.execute(
            f"SELECT stream_id, state FROM streams WHERE stream_id IN ({', '.join('?' * len(ids))})", ids))
        for one in rows:
            member, state = one.entry, states[one.stream_id]
            if member.state == "pending" and state in writer.REOPENED:
                self._push(_Item(one.stream_id, member.lineage, state, member=member, container=container))
                continue
            if member.state == "pending" and one.stream_id in self._again:   # an image in an archive, or its archive
                self._push(_Item(one.stream_id, member.lineage, AGAIN, member=member, container=container))
                continue
            if one.added and member.state == "blocked":
                self._warn_blocked(one.stream_id, member.reason)
            if member.spooled is not None:  # a tar member that ended in an earlier import: its copy is not needed
                member.spooled.discard()

    # --- one stream ------------------------------------------------------------------------------

    def _begin(self, item: _Item) -> None:
        if item.twin_key is not None and not self._parse_after_all(item):
            return
        if item.state == "pending" and item.member is not None and item.member.opener is not None and \
                self._unread_in_image(item):
            return
        try:
            source = self._read(item)
        except Blocked as exc:
            if item.state == AGAIN:
                return self._not_again(item, f"cannot be read now ({exc.reason})")
            return self._end_unread(item, "blocked", exc.reason, None)
        if item.state == AGAIN:
            return self._list_again(item, source)
        if item.state != "pending" and not self._as_before(item, source):
            return
        name = registry.stream_name(item.lineage)
        head = source.head(HEAD_BYTES)
        if item.parser_name is None:
            kind = archive.kind_of(name, head)
            if kind is not None:
                return self._open_archive(item, source, kind)
            if archive.is_unsupported_archive(name, head):
                return self._end_unread(item, "blocked", archive.UNSUPPORTED_ARCHIVE, source)
            choice = registry.choose(head, name, self._engine.parsers, item.lineage)
        else:
            # What an external tool wrote is read by the parser of its adapter, as a tool's output, and
            # by no other: never as whatever its bytes look like, which could file it as an original.
            forced = registry.get(item.parser_name, self._engine.parsers)
            choice = registry.Choice(forced if forced is not None and forced.origin == "tool_output" else None, 1.0)
        notes = [ParseIssue(f"sniff_failed:{broken}", severity="degraded") for broken in choice.broken]
        parser = choice.parser
        if parser is None:
            return self._end_unread(item, UNSUPPORTED, None, source, notes)
        if item.parser_name is not None and not _knows(parser, head, name):
            # another version of the tool, or another profile: read as that parser reads it, and said
            notes.append(ParseIssue(TOOL_UNRECOGNISED, severity="degraded"))
        origin = "query_export" if self._root.source_class == "query_export" else parser.origin
        key = (source.sha256, parser.name, parser.version, origin)
        bound = getattr(parser, "path_bound", False)
        if companions(parser, name if item.os_path is None else os.path.basename(item.os_path)) or bound is True:
            # What it gives depends on the files next to it as well (a hive's logs, /etc/hostname), or
            # on where it is (whose profile a shell history is in, which machine's folder): two streams
            # of the same content are not the same stream then, and neither is the other's twin.
            key = (*key, item.stream_id)
        elif bound == "name":
            # It reads the name of its file and nothing else of the path (a syslog parser notes which
            # log a line is from): the same bytes under the same name are the same records wherever
            # the file is, so a copy of a collection beside it is still read once.
            key = (*key, name)
        if getattr(parser, "root_bound", False) and len(key) == 4:
            # Its records name no machine (a shortcut, a prefetch file, $MFT, $J): which machine they
            # are of is which collection the file is in. The same bytes twice in one collection are
            # read once; in another collection they are that collection's, and are read there.
            key = (*key, ("root", self._root.root_id))
        # Also for a stream that was begun before: its twin may have been sealed since, or be with
        # a worker now.
        twin = self._twin(key)
        if twin is not None:
            self._duplicate(item, source, twin)
            return source.discard()
        if key in self._parsing:
            return self._park(item, key, source)
        if parser.fidelity == RAW_ONLY:
            notes.append(ParseIssue(RAW_ONLY, severity="info"))
        stream = writer.open_stream(self._evidence, item.stream_id, source, parser=parser.name,
                                    parser_version=parser.version, fidelity=parser.fidelity,
                                    artifact=choice.artifact or parser.artifacts[0], origin=parser.origin)
        along = self._companions(item, parser, name, notes)
        item.twin_key = key
        self._parsing[key] = item.stream_id
        self._running[item.stream_id] = item
        # A worker reads the rules anew for its stream, and a folder of thousands takes a second: it is
        # asked for them only where a rule can fit the stream (every record of a stream is of its artifact).
        fits = self._engine.rule_artifacts is None or stream.artifact in self._engine.rule_artifacts
        try:
            self._sup.start(supervisor.Task(stream, source, parser.name, parser.version, tuple(notes),
                                            self._engine.rules.norm_hash.hex(), self._zones(),
                                            year_hint=self._year_hint(item), companions=along,
                                            rules_hash=self._engine.ruleset.sha256.hex() if fits else "",
                                            rules_dirs=self._engine.rules_dirs if fits else (),
                                            rule_ids=self._engine.rule_ids))
        except BaseException:
            for _, copy in along:
                copy.discard()
            raise

    def _list_again(self, item: _Item, source: SpooledSource) -> None:
        """A container that was read to its end before is listed once more, for the files of a disk image
        that a triage read left (``--full-disk``). Only when it is the content that was read: its row,
        its hash and its seal stay as they are, and the members the ledger has are not read twice."""
        known, kind = self._evidence.execute("SELECT sha256, parser FROM streams WHERE stream_id = ?",
                                             (item.stream_id,)).fetchone()
        if bytes(known) != source.sha256:
            source.discard()
            return self._not_again(item, "is not the content that was read")
        if kind != archive.kind_of(registry.stream_name(item.lineage), source.head(HEAD_BYTES)):
            source.discard()
            return self._not_again(item, "is not read as the container it was read as")
        self._open_archive(item, source, kind)

    def _listed_again(self, container: _Container) -> None:
        """A sealed container was listed once more and every member the listing gave has ended. What the
        listing says now that its ledger row does not say yet is added to the row. The note of an image
        that says what a triage read left goes, unless the listing was cut short (the limits of an
        import): then not every file has a row, and the note still holds."""
        cut = any(note.kind == "archive_budget" for note in container.notes)
        whole = not cut and not any(note.reason == triage.SKIPPED for note in container.notes)
        # listed to its end, every file of it has a row: a listing that was cut before says nothing true any more
        gone = writer.relisted(self._evidence, container.stream.stream_id, container.notes,
                               settled=(triage.SKIPPED, archive.MEMBER_LIMIT) if whole else ())
        if gone:
            control.add_event(self._control, self._job.job_uid, "info",
                              f"{container.item.lineage} listed again: the files a triage read left were read")
        elif cut:
            control.add_event(self._control, self._job.job_uid, "warning",
                              f"{container.item.lineage} listed again, and the listing stopped at a limit of the "
                              "import: not every file of it was read")

    def _not_again(self, item: _Item, why: str) -> None:
        control.add_event(self._control, self._job.job_uid, "warning",
                          f"{item.lineage} {why}: it is not listed again, and stays as it was read")
        self._closed(item)

    def _unread_in_image(self, item: _Item) -> bool:
        """A file of a disk image that is no container and that no parser takes is hashed where it lies and
        ended as ``unsupported``, without a copy in the spool (F18): an image holds a whole disk, most of
        which nothing reads. True when that is how it ended."""
        name = registry.stream_name(item.lineage)
        try:
            head = archive.member_head(item.member, HEAD_BYTES)
        except Blocked:
            return False                   # read as any member, which says why it cannot be
        if archive.kind_of(name, head) is not None:
            return False
        if archive.is_unsupported_archive(name, head):
            try:
                stub = archive.hash_member(item.member, self._budget, self._tick)
            except Blocked as exc:
                self._end_unread(item, "blocked", exc.reason, None)
                return True
            self._end_unread(item, "blocked", archive.UNSUPPORTED_ARCHIVE, stub)
            return True
        choice = registry.choose(head, name, self._engine.parsers, item.lineage)
        if choice.parser is not None:
            return False
        try:
            stub = archive.hash_member(item.member, self._budget, self._tick)
        except Blocked as exc:
            self._end_unread(item, "blocked", exc.reason, None)
            return True
        notes = [ParseIssue(f"sniff_failed:{broken}", severity="degraded") for broken in choice.broken]
        self._end_unread(item, UNSUPPORTED, None, stub, notes)
        return True

    @staticmethod
    def _year_hint(item: _Item) -> str | None:
        """The latest date a stream can hold (6.4): the day its file was last written, on the clock
        of the zone furthest ahead of UTC (+14:00). A line is written in the host's local time, which
        can be a day ahead of the UTC date; the hint must not fall before it. A member of a ZIP or a tar
        takes the time the archive kept for it (F17: tar's mtime and ZIP's extended timestamp are UTC; a
        ZIP's DOS time is the archiver's clock, a day either way at most, which the +14:00 and the
        year's width absorb), and a file of a disk image its last write in its file system (F18). What a ``.gz`` file holds is the file it compressed: the time gzip kept in its
        header (the compressed file's last write, as logrotate's gzip keeps it), else the ``.gz`` file's own."""
        try:
            if item.os_path is None:
                member, outer = item.member, item.container.item if item.container is not None else None
                if member is None:
                    return None
                single_gz = member.lineage.lower().rsplit("!", 1)[0].endswith(".gz") and \
                    not member.lineage.lower().rsplit("!", 1)[0].endswith(".tar.gz")
                if member.written:
                    stamp = member.written
                elif single_gz and outer is not None and outer.os_path is not None:
                    stamp = os.stat(outer.os_path).st_mtime
                else:
                    return None
            else:
                stamp = os.stat(item.os_path).st_mtime
            return (datetime.fromtimestamp(stamp, timezone.utc) + LATEST_OFFSET).date().isoformat()
        except (OSError, OverflowError, ValueError):
            return None

    def _companions(self, item: _Item, parser: Parser, name: str,
                    notes: list[ParseIssue]) -> tuple[tuple[str, SpooledSource], ...]:
        """The files ``parser`` reads along with the stream (a hive's transaction logs), spooled as
        the stream is: from the same folder of the root, by name without regard to case. A member of a
        ZIP gets those of the same folder of the ZIP (F17); a member of a tar those that were read ahead
        when the tar was opened (``archive.tar_along``: a tar is read from the front, and the file next to
        one may come later). A file of a disk image gets those of the same folder of its file system
        (F18). One that cannot be read, or was not read ahead, is said and left out."""
        wanted = companions(parser, name if item.os_path is None else os.path.basename(item.os_path))
        if not wanted:
            return ()
        if item.os_path is None:
            return self._member_companions(item, wanted, notes)
        folder = os.path.dirname(item.os_path)
        try:
            present = {entry.name.lower(): entry.path for entry in os.scandir(folder)}
        except OSError:
            present = {}
        out = []
        for label, file_name in wanted.items():
            path = present.get(file_name.lower())
            if path is None:
                continue
            try:
                out.append((label, self._spool.file(self._root, path)))
            except Blocked as exc:
                notes.append(ParseIssue(f"companion_unreadable:{label}", severity="degraded", sample=exc.reason))
        return tuple(out)

    def _member_companions(self, item: _Item, wanted: Mapping[str, str],
                           notes: list[ParseIssue]) -> tuple[tuple[str, SpooledSource], ...]:
        container = item.container
        if container is None or item.member is None:
            notes.append(ParseIssue("companions_not_looked_up", severity="info"))
            return ()
        head, sep, _ = item.lineage.rpartition("/")
        if not sep or "!" in item.lineage[len(head):]:        # a member at the top of the archive
            head, sep, _ = item.lineage.rpartition("!")
        out = []
        if item.member.where is None and item.member.opener is None:
            # A member of a tar: those of its folder were read ahead when the tar was opened. The copy
            # is the container's, shared by the streams that want it (``_ended`` leaves it be). One
            # that was passed over is said, and so is a tar that was not seen to its end (or a .gz of
            # one file, which has no folder to look in): the file may be there and was not read along.
            along = container.along
            for label, file_name in wanted.items():
                key = f"{head}{sep}{file_name}".lower()
                if along is not None and key in along.found:
                    out.append((label, along.found[key]))
                elif along is not None and key in along.missed:
                    notes.append(ParseIssue(f"companion_unreadable:{label}", severity="degraded",
                                            sample="not read ahead of the tar's members: past the limits, or unreadable"))
                elif (along is None or not along.whole) and not any(n.reason == "companions_not_looked_up" for n in notes):
                    notes.append(ParseIssue("companions_not_looked_up", severity="info"))
            return tuple(out)
        for label, file_name in wanted.items():
            found = container.siblings.get(f"{head}{sep}{file_name}".lower())
            if found is None:
                continue
            try:
                out.append((label, archive.open_member(container.source, found, self._spool, self._budget)))
            except Blocked as exc:
                notes.append(ParseIssue(f"companion_unreadable:{label}", severity="degraded", sample=exc.reason))
        return tuple(out)

    def _twin(self, key: tuple) -> int | None:
        sha256, parser, version, origin, *bound = key
        same, root_id = None, None
        if bound and isinstance(bound[0], tuple):    # bound to its collection: only a stream of that root
            root_id = bound[0][1]
        elif bound and isinstance(bound[0], str):    # bound to the name of its file: only a stream of that name
            same = lambda lineage: registry.stream_name(lineage) == bound[0]   # noqa: E731
        elif bound:                                  # read with its companions, or by its place: no twin
            return None
        return writer.find_twin(self._evidence, sha256, parser=parser, parser_version=version, origin=origin,
                                where=same, root_id=root_id)

    def _duplicate(self, item: _Item, source: SpooledSource, twin: int) -> None:
        """Seal the stream as the duplicate of ``twin``, which holds the events of its content."""
        writer.close_duplicate(self._evidence, item.stream_id, source, twin)
        self._closed(item, "skipped_same_content")

    def _as_before(self, item: _Item, source: SpooledSource) -> bool:
        """A stream that was begun before has its identity, and that never changes. False, and the
        stream is given up, when what is there now is not the content it was begun as."""
        known = self._evidence.execute("SELECT sha256 FROM streams WHERE stream_id = ?", (item.stream_id,)).fetchone()[0]
        if known == source.sha256:
            return True
        source.discard()
        self._give_up(item, CHANGED)
        self._closed(item)
        return False

    def _give_up(self, item: _Item, reason: str) -> None:
        """A stream that was begun before (by an engine that died, or by a job that was cancelled)
        cannot be read now as it was then."""
        if item.state == "running":
            writer.abandon(self._evidence, item.stream_id, "blocked", reason, kind=_warning_kind(reason))
        else:  # cancelled: it has no rows to remove
            writer.close_unread(self._evidence, item.stream_id, "blocked", reason)
            self._warn_blocked(item.stream_id, reason)

    def _read(self, item: _Item) -> SpooledSource:
        """The spooled copy of the stream. Raises ``Blocked``."""
        if item.held is not None:
            source, item.held = item.held, None
            self._held -= source.size
            return source
        if item.member is None:
            return self._spool.file(self._root, item.os_path)
        if item.member.spooled is not None:
            return item.member.spooled
        return archive.open_member(item.container.source, item.member, self._spool, self._budget)

    def _park(self, item: _Item, key: tuple, source: SpooledSource) -> None:
        """The same content is being parsed right now: wait for how that ends."""
        item.twin_key = key
        item.stub = SpooledSource(source.sha256, source.size, sha1=source.sha1)
        if item.member is not None and item.member.spooled is not None:
            item.held = source  # a tar is read once: this copy is the only one there will be
            self._held += source.size
        else:
            source.discard()    # read again in the rare case that it has to be parsed after all
        self._parked.setdefault(key, []).append(item)

    def _parse_after_all(self, item: _Item) -> bool:
        """A stream that waited comes up again. True when it is now to be read and parsed itself."""
        key = item.twin_key
        twin = self._twin(key)
        if twin is not None:  # the usual end: the other one was sealed, this one is its duplicate
            if item.held is not None:
                self._held -= item.held.size
                item.held.discard()
            self._duplicate(item, item.stub, twin)
            return False
        return True  # the one it waited for failed: it is looked at again from the start

    def _end_unread(self, item: _Item, state: str, reason: str | None, source: SpooledSource | None,
                    notes: Sequence[ParseIssue] = ()) -> None:
        """The stream is not parsed: it could not be read, or nobody reads this kind of file."""
        if item.state == "pending":
            writer.close_unread(self._evidence, item.stream_id, state, reason, source=source)
            if state == "blocked":
                self._warn_blocked(item.stream_id, reason)
            else:
                writer.warn(self._evidence, item.stream_id, "coverage", "info", UNSUPPORTED)
        else:
            self._give_up(item, reason or state)
        for note in notes:
            writer.warn(self._evidence, item.stream_id, note.kind, note.severity, note.reason)
        if source is not None:
            source.discard()
        self._closed(item)

    def _warn_blocked(self, stream_id: int, reason: str) -> None:
        writer.warn(self._evidence, stream_id, _warning_kind(reason), "blocking", reason)

    def _closed(self, item: _Item, outcome: str = "processed") -> None:
        """The stream has ended, one way or another."""
        with connect.immediate(self._evidence):
            self._evidence.execute("INSERT OR IGNORE INTO import_streams (import_id, stream_id, outcome) "
                                   "VALUES (?, ?, ?)", (self._import_id, item.stream_id, outcome))
        if priority(item.lineage) < REST:
            self._leads -= 1
        if item.container is not None:
            item.container.open_members -= 1
            self._maybe_seal(item.container)

    def _ended(self, done: supervisor.Done) -> None:
        """A worker's stream has ended."""
        item = self._running.pop(done.task.stream.stream_id)
        done.task.source.discard()
        along = item.container.along if item.container is not None else None
        kept = along.found.values() if along is not None else ()
        for _, copy in done.task.companions:
            if not any(copy is one for one in kept):   # a tar's are the container's, for its other members too
                copy.discard()
        key = item.twin_key
        del self._parsing[key]
        if done.state == "failed":
            control.add_event(self._control, self._job.job_uid, "warning",
                              f"{item.lineage}: {done.reason} after {done.attempts} starts\n{done.note[-1000:]}".strip())
        self._closed(item)
        # Those that waited come up next, in the order they were found: they find their twin now,
        # or the first of them is parsed in its place.
        for waiting in reversed(self._parked.pop(key, [])):
            heapq.heappush(self._queue, (-1, -next(self._order), waiting))

    # --- archives --------------------------------------------------------------------------------

    def _open_archive(self, item: _Item, source: SpooledSource, kind: str) -> None:
        notes: list[ParseIssue] = []
        try:
            parts = self._image_parts(item, source, notes) if kind == archive.IMAGE else ()
        except Blocked as exc:    # a split image in a ZIP that the spool's volume has no room for
            if item.state == AGAIN:
                source.discard()
                return self._not_again(item, f"cannot be opened now ({exc.reason})")
            return self._end_unread(item, "blocked", exc.reason, source)
        try:
            listing = archive.members(kind, source, item.lineage, self._spool, self._budget, parts,
                                      whole_disk=(self._job.params or {}).get("full_disk") is True)
        except Blocked as exc:  # nested too deep
            for part in parts:
                _drop_part(part)
            if item.state == AGAIN:
                source.discard()
                return self._not_again(item, f"cannot be listed now ({exc.reason})")
            return self._end_unread(item, "blocked", exc.reason, source)
        if item.state == AGAIN:   # sealed: it is not opened, only what the ledger needs to know of it is taken
            uid, origin, attempts = self._evidence.execute(
                "SELECT stream_uid, origin, attempts FROM streams WHERE stream_id = ?", (item.stream_id,)).fetchone()
            stream = writer.Stream(item.stream_id, bytes(uid), item.lineage, origin, ARCHIVE, attempts)
        else:
            stream = writer.open_stream(self._evidence, item.stream_id, source, parser=kind, parser_version="1",
                                        fidelity="structured", artifact=ARCHIVE)
        container = _Container(item, stream, source, listing, notes, parts=parts)
        self._containers.append(container)
        if kind in (archive.TAR, archive.GZIP):   # members come one at a time, unpacked as they are read
            if kind == archive.TAR:
                # the file a parser reads along with a member may come after it: those are read ahead
                with self._reading(container):
                    container.along = archive.tar_along(source, item.lineage, _may_go_along, self._spool, self._tick,
                                                        members=self._budget.members_left)
            self._tars.append(container)
            return
        batch: list[archive.Member] = []
        with self._reading(container):
            for found in listing:  # a ZIP names all its members at once: they get their rows before one is read
                if found is None:  # an image at work on its listing
                    self._tick()
                    continue
                if isinstance(found, archive.Notice):
                    container.notes.append(_note(found))
                    continue
                batch.append(found)
                if found.state == "pending" and (found.where is not None or found.opener is not None) and \
                        (_may_go_along(found.lineage) or (kind == archive.ZIP and _is_segment(found.lineage))):
                    container.siblings[found.lineage.lower()] = found   # a later segment: for _image_parts
                if len(batch) >= discover.BATCH:
                    self._record(container, batch)
                    batch = []
                    self._tick()  # a directory of a million entries is not read in one go
        self._record(container, batch)
        container.listing = None
        self._maybe_seal(container)

    def _image_parts(self, item: _Item, source: SpooledSource, notes: list[ParseIssue]) -> tuple[SpooledSource, ...]:
        """What an image under the root is read with, from beside it, spooled: the segments after the first of
        a split image (``x.E02`` ... beside ``x.E01``, ``x.002`` ... beside ``x.001``) in order up to the first
        that is not there, or the parent of a differencing VHDX, the parent's parent and so on. One that cannot
        be read ends the list there, and is said; the image then says what it lacks. Only under a folder root:
        a root that is the image file alone is all the person approved, so nothing beside it is read; and only
        files that are no link, as discovery has it (each is also a stream of its own in the ledger).

        An image that is a member of a ZIP takes its later segments from the same folder of that ZIP. They are
        unpacked into ``spool/staged/<key>/`` (names this code makes) and read from there; the original is not
        touched. When the spool's volume has less free space than their size times 1.5, nothing is unpacked
        and ``Blocked(insufficient_disk_space)`` is raised: the image is not read with a part of its disk."""
        if item.os_path is None and item.member is not None and item.member.where is not None \
                and item.container is not None:
            return self._staged_parts(item, source, notes)
        if item.os_path is None or self._root.kind != "dir":
            return ()
        folder, name = os.path.split(item.os_path)
        try:
            present = {entry.name.lower(): entry.path for entry in os.scandir(folder)
                       if entry.is_file(follow_symlinks=False)}
        except OSError:
            return ()
        out: list[SpooledSource] = []
        parent, seen = archive.image_parent(source, name), {name.lower()}
        if parent is not None:
            while parent is not None and parent.lower() not in seen and len(out) < 16:
                seen.add(parent.lower())
                path = present.get(parent.lower())
                if path is None:
                    break
                try:
                    out.append(self._spool.file(self._root, path))
                except Blocked as exc:
                    notes.append(ParseIssue("image_part_unreadable", parent, severity="degraded", sample=exc.reason))
                    break
                parent = archive.image_parent(out[-1], parent)
            return tuple(out)
        parts = archive.image_parts(name)
        for part in parts:
            path = present.get(part.lower())
            if path is None:
                _gap(part, parts, lambda later: later.lower() in present, notes)
                break
            try:
                out.append(self._spool.file(self._root, path))
            except Blocked as exc:
                notes.append(ParseIssue("image_part_unreadable", part, severity="degraded", sample=exc.reason))
                break
        return tuple(out)

    def _staged_parts(self, item: _Item, source: SpooledSource,
                      notes: list[ParseIssue]) -> tuple[SpooledSource, ...]:
        """The later segments of a split image in a ZIP, unpacked into the staging folder (``_image_parts``)."""
        container = item.container
        head, sep, name = item.lineage.rpartition("/")
        if not sep or "!" in item.lineage[len(head):]:        # a member at the top of the archive
            head, sep, name = item.lineage.rpartition("!")
        found: list[archive.Member] = []
        parts = archive.image_parts(name)
        for part in parts:
            member = container.siblings.get(f"{head}{sep}{part}".lower())
            if member is None:
                _gap(part, parts, lambda later: f"{head}{sep}{later}".lower() in container.siblings, notes)
                break
            found.append(member)
        if not found:
            return ()
        need = sum(member.byte_size or 0 for member in found)
        free = self._spool.free_bytes()
        # Two measures, both before anything is unpacked: the volume now (their size times 1.5), and what is
        # left of the import's budget, which unpacks them (``Budget.for_spool``: half of what was free when the
        # import began). One that held them by the first and not by the second unpacked a few segments and read
        # the image with a part of its disk.
        if need * STAGE_MARGIN[0] // STAGE_MARGIN[1] > free:
            raise Blocked(INSUFFICIENT_DISK, f"{len(found)} segments of {need} bytes, {free} bytes free")
        if self._budget.exhausted or need > self._budget.bytes_left \
                or any((member.byte_size or 0) > self._budget.limits.member_bytes for member in found):
            raise Blocked(INSUFFICIENT_DISK, f"{len(found)} segments of {need} bytes, "
                                             f"{max(0, self._budget.bytes_left)} bytes left to the import")
        key = source.sha256.hex()[:12]
        out: list[SpooledSource] = []
        try:
            for n, member in enumerate(found, start=2):
                place = self._spool.staged(key, f"segment-{n:03d}")
                try:
                    out.append(archive.open_member(container.source, member, self._spool, self._budget, into=place))
                except Blocked as exc:   # as beside an image in a folder: the list ends there, and it is said
                    notes.append(ParseIssue("image_part_unreadable", member.lineage.rsplit("!", 1)[-1],
                                            severity="degraded", sample=exc.reason))
                    break
                self._tick()
        except BaseException:
            for part in out:
                _drop_part(part)
            raise
        return tuple(out)

    def _maybe_seal(self, container: _Container) -> None:
        """Seal the archive once it is listed and the last of its members has ended."""
        if container.listing is not None or container.open_members:
            return
        self._containers.remove(container)
        if container.item.state == AGAIN:
            self._listed_again(container)
            container.discard()
            return self._closed(container.item)
        out = writer.StreamWriter(self._evidence, container.stream)
        for note in container.notes:
            out.add(note)
        out.seal(End(0, out.lost))
        container.discard()
        self._closed(container.item)


class Engine:
    """The engine of one case."""

    def __init__(self, case_dir: str | os.PathLike[str], *, workers: int | None = None,
                 limits: supervisor.Limits = supervisor.Limits(), archive_limits: dict[str, int] | None = None,
                 parsers: Sequence[Parser] = registry.PARSERS,
                 command: Callable[[], list[str]] = worker.command,
                 rules_dirs: Sequence[str | os.PathLike[str]] | None = None) -> None:
        if workers is not None and (isinstance(workers, bool) or not isinstance(workers, int) or workers < 1):
            # With no worker nothing is ever parsed, and the job would wait for ever.
            raise CaseStrataError("E_INVALID_PARAMS", "엔진에는 워커가 하나 이상 있어야 합니다", {"workers": workers})
        try:
            # A rule set the compiler refuses keeps the engine from starting: no record is normalized by half of one.
            self.rules = normalize.default()
        except normalize.MappingError as exc:
            raise CaseStrataError("E_INVALID_PARAMS", "매핑 파일을 쓸 수 없습니다",
                                  {"file": exc.file, "problem": exc.problem}) from None
        # The folders of rules a person named (the rules of SigmaHQ, a team's own), read where they are
        # besides the rules shipped: given here, or in CASESTRATA_RULES (folders, the path separator between).
        named = rules_dirs if rules_dirs is not None else \
            [d for d in os.environ.get(RULES_ENV, "").split(os.pathsep) if d.strip()]
        self.rules_dirs = tuple(os.path.abspath(os.fspath(d)) for d in named)
        if len(self.rules_dirs) > frames.RULE_DIRS_MAX:
            raise CaseStrataError("E_INVALID_PARAMS", "규칙 폴더가 너무 많습니다", {"limit": frames.RULE_DIRS_MAX})
        try:
            self.ruleset = rule_engine.builtin(self.rules, self.rules_dirs)
        except rule_engine.RuleError as exc:
            raise CaseStrataError("E_INVALID_PARAMS", "탐지 규칙 파일을 쓸 수 없습니다", {"problem": str(exc)}) from None
        self.rule_artifacts = rule_artifacts(self.ruleset)
        self.rule_ids: dict[str, int] = {}
        self.case_dir = os.fspath(case_dir)
        self.workers = workers
        self.limits = limits
        self.archive_limits = dict(archive_limits or {})
        self.parsers = parsers
        self.command = command
        self.evidence: sqlite3.Connection
        self.control: sqlite3.Connection
        self.spool: Spool

    def run(self, *, once: bool = False, idle: float = 0.5) -> bool:
        """Run jobs: with ``once`` until the queue is empty, otherwise until the process is stopped.
        Returns False, having touched nothing, when another engine has the case."""
        held = lock.acquire(self.case_dir)
        if held is None:
            return False
        with held, closing(connect.open_evidence(self.case_dir, "engine")) as evidence, \
                closing(connect.open_control(self.case_dir)) as control_conn:
            self.evidence, self.control, self.spool = evidence, control_conn, Spool(self.case_dir)
            self._recover()
            self.rule_ids = detections.ensure(self.evidence, self.ruleset)
            while True:
                job = control.claim_next(self.control)
                if job is not None:
                    self._do(job)
                elif once:
                    return True
                else:
                    time.sleep(idle)
                    control.heartbeat(self.control)

    def _recover(self) -> None:
        """Put in order what an engine that died left behind (design spec 5.7, 7.4)."""
        control.engine_started(self.control, os.getpid(), uuid.uuid4().hex, CORE_VERSION)
        self.spool.purge()
        with os.scandir(self.spool.folder) as listing:   # the work folders of runs of an external tool that died
            for child in listing:
                if child.name.startswith(TOOL_WORK) and child.is_dir(follow_symlinks=False):
                    tools.remove_tree(child.path)
        # What a worker, or the engine itself, was reading when the last engine died. An engine that
        # stops in any orderly way leaves no such mark (``_do``).
        reading = {mark.lineage for mark in control.list_inflight(self.control)}
        control.clear_inflight(self.control)
        stopped = control.requeue_interrupted(self.control)
        cancelled = [job for job in stopped if job.state == "cancelled"]
        running = self.evidence.execute("SELECT stream_id, lineage FROM streams WHERE state = 'running' "
                                        "ORDER BY stream_id").fetchall()
        writer.cleanup_unsealed(self.evidence)
        for stream_id, lineage in running:
            if lineage in reading:  # at the fifth time it is given up: the engine keeps dying on it
                writer.interrupted(self.evidence, stream_id, INTERRUPTIONS)
        # What an external tool wrote for an engine that died before it was read: its copy is gone with
        # the spool, and running the program again is another run with another stream.
        for stream_id, state in self.evidence.execute(
                "SELECT s.stream_id, s.state FROM streams s JOIN external_tool_runs r ON r.output_stream_id = s.stream_id "
                f"WHERE s.state IN ({_WAITING}) ORDER BY s.stream_id").fetchall():
            self._close_tool_output(stream_id, state, TOOL_INTERRUPTED)
        for job in cancelled:
            if job.type == "ingest":  # nothing will take its streams up again
                rows = self.evidence.execute("SELECT stream_id FROM streams WHERE root_id = ? AND state = 'running' "
                                             "ORDER BY stream_id DESC", ((job.params or {}).get("root_id"),)).fetchall()
                for (stream_id,) in rows:
                    writer.abandon(self.evidence, stream_id, "cancelled", supervisor.CANCELLED)
        with connect.immediate(self.evidence):
            left = self.evidence.execute("SELECT import_id, job_uid FROM imports WHERE state IN "
                                         "('discovering', 'running')").fetchall()
            for import_id, job_uid in left:
                state = "cancelled" if any(job.job_uid == job_uid for job in cancelled) else "crashed"
                self.evidence.execute("UPDATE imports SET state = ?, finished_at = ? WHERE import_id = ?",
                                      (state, _now(), import_id))
        sweep_members(self.evidence)

    def _do(self, job: control.Job) -> None:
        try:
            if job.type == "register_root":
                result = self._register_root(job)
            elif job.type == "ingest":
                root = roots.get_root(self.evidence, (job.params or {}).get("root_id"))  # E_ROOT_NOT_REGISTERED
                if (job.params or {}).get("tool") is not None:   # an external tool on one stream of the root
                    result = self._run_tool(job, root)
                else:
                    result = _Import(self, job, root).run()
                if result is not None:   # the relationship graph follows what was read (E11)
                    result = {**result, "graph": graph.derive(self.evidence)}
            elif job.type == "derive_graph":
                result = graph.derive(self.evidence)
            elif job.type == "rescan_rules":
                result = self._rescan(job)
            elif job.type == "reinterpret" and (job.params or {}).get("kind") == "renormalize":
                result = self._renormalize(job)
            elif job.type == "reinterpret" and (job.params or {}).get("kind") == "user_tz":
                result = self._user_tz(job)
            else:
                raise CaseStrataError("E_INVALID_PARAMS", "이 엔진은 아직 그런 종류의 작업을 하지 않습니다",
                                      {"type": job.type})
        except CaseStrataError as exc:
            # The job cannot be done as asked. Rows a stream had got before that are removed, and its
            # ledger row stays running for the next import of the root. Its workers were ended.
            control.clear_inflight(self.control)
            writer.cleanup_unsealed(self.evidence)
            with connect.immediate(self.evidence):
                self.evidence.execute("UPDATE imports SET state = 'crashed', finished_at = ? WHERE job_uid = ? AND "
                                      "state IN ('discovering', 'running')", (_now(), job.job_uid))
            control.fail(self.control, job.job_uid, exc.code, exc.message)
        except (OSError, sqlite3.Error) as exc:
            # The disk is full or the database fails. Nothing more can be written, so nothing is
            # tidied up here: the streams stay running and unsealed, and the next engine removes
            # their rows. This engine stops; it was no stream that stopped it.
            with suppress(OSError, sqlite3.Error):
                control.clear_inflight(self.control)
            control.fail(self.control, job.job_uid, "E_STORAGE", f"{type(exc).__name__}: {exc}")
            raise
        except BaseException:
            # The engine is being stopped (Ctrl+C). Nothing stays marked as being read (no stream is to
            # blame), and nothing goes on saying that it runs: the job is back in the queue for the next
            # engine. Stopped a second time on the way, the next engine does the rest (``_recover``).
            with suppress(Exception):
                control.clear_inflight(self.control)
            with suppress(Exception):
                self._stopped()
            raise
        else:
            if result is None:
                control.confirm_cancel(self.control, job.job_uid)
            else:
                control.finish(self.control, job.job_uid, result)

    def _stopped(self) -> None:
        """The engine is stopped while a job runs. The job goes back into the queue, or ends as cancelled
        when that had been asked (``control.requeue_interrupted``, as a starting engine does for one
        that died); its import is closed; and the streams that were being read are ended as
        ``cancelled`` with none of their rows left: ``engine_stopped`` when the job goes on with the
        next engine, ``job_cancelled`` when it does not. Never ``pending``: a stream that was begun has
        its identity, and only ``cancelled`` is taken up again with one (``_as_before``,
        ``_close_unreachable``). The job first: it is what a person sees, and the rows of a large
        stream take a while to remove."""
        stopped = control.requeue_interrupted(self.control)
        cancelled = {(job.params or {}).get("root_id") for job in stopped
                     if job.state == "cancelled" and job.type == "ingest"}
        with connect.immediate(self.evidence):
            self.evidence.execute("UPDATE imports SET state = 'cancelled', finished_at = ? WHERE state IN "
                                  "('discovering', 'running')", (_now(),))
        for stream_id, root_id in self.evidence.execute(
                "SELECT stream_id, root_id FROM streams WHERE state = 'running' ORDER BY stream_id DESC").fetchall():
            reason = supervisor.CANCELLED if root_id in cancelled else supervisor.STOPPED
            writer.abandon(self.evidence, stream_id, "cancelled", reason)

    def _run_tool(self, job: control.Job, root: roots.Root) -> dict[str, Any] | None:
        """An ingest job with ``tool``: an external program a person named (``ingest/tools.py``, decision
        record 006) is run on a copy of one original stream of the root, and what it writes is ingested
        as a stream of that stream, ``tool_output``. The run is a row of ``external_tool_runs`` whether
        the program ended well or not. None when the job was asked to stop."""
        params = job.params or {}
        if job.requested_by != "human" and job.approval_uid is None:   # the queue holds an AI's request back as well
            raise CaseStrataError("E_HUMAN_ONLY", "외부 도구는 사람이 요청하거나 승인했을 때만 돌립니다")
        found = tools.adapter(params.get("tool"))
        if job.requested_by == "ai" and params.get("sandbox") not in tools.SANDBOXES:
            # an AI's run is run with the isolation the person signed (decide.grant_job), never with whatever
            # this engine's default is: one let in with none signed is not run (patch 7-1)
            raise CaseStrataError("E_INVALID_PARAMS", "승인에 격리 방식이 서명되어 있지 않아 도구를 돌리지 않습니다",
                                  {"reason": "sandbox_not_approved", "tool": found.name})
        sandbox = tools.sandbox_mode(params.get("sandbox"))
        tools.check(found, sandbox)                       # said before anything is read: never a run less kept apart
        named = params.get("stream")
        if not isinstance(named, str) or not named.startswith("st:"):   # a job names its stream by its key alone
            raise CaseStrataError("E_NOT_FOUND", "그런 스트림이 없습니다", {"stream": str(named)[:80]})
        # The same rule as where the run was asked for (tools.fits), looked at again: the row may have changed.
        stream_id, root_id, lineage, _, _, sha256, _, _, _, _, _ = tools.target(
            self.evidence, found, named)
        cite = ids.parse_cite(named)
        if root_id != root.root_id:
            raise CaseStrataError("E_INVALID_PARAMS", "그 루트의 스트림이 아닙니다", {"root_id": root.root_id})
        path = next((entry.os_path for entry in discover.walk(root)
                     if entry.lineage == lineage and entry.state == "pending"), None)
        if path is None:
            raise CaseStrataError("E_NOT_FOUND", "원본 파일을 지금은 읽을 수 없습니다", {"lineage": lineage[:200]})
        try:
            source = self.spool.file(root, path)          # a copy: the program never opens the original
        except Blocked as exc:
            raise CaseStrataError("E_NOT_FOUND", "원본 파일을 지금은 읽을 수 없습니다", {"reason": exc.reason}) from None
        work = Path(os.path.abspath(self.case_dir)) / SPOOL_DIR / f"{TOOL_WORK}{job.job_uid}"
        output: SpooledSource | None = None
        made: int | None = None
        try:
            if source.sha256 != bytes(sha256):
                raise CaseStrataError("E_INVALID_PARAMS", "원본이 적재한 뒤에 바뀌었습니다", {"lineage": lineage[:200]})
            tools.remove_tree(work)                       # what a run of this job that died left
            work.mkdir(parents=True)
            suffix = os.path.splitext(registry.stream_name(lineage))[1]
            copy = work / ("input" + (suffix if re.fullmatch(r"\.[A-Za-z0-9]{1,8}", suffix) else ""))
            with source.open() as handle, copy.open("wb") as out:
                shutil.copyfileobj(handle, out, 1 << 20)
            control.set_stage(self.control, job.job_uid, "discover")
            control.add_event(self.control, job.job_uid, "info",
                              f"{found.name} runs on a copy of stream {stream_id} ({sandbox})")
            beat = [time.monotonic()]

            def tick() -> None:
                # While the program runs: the engine is heard from, and a stop that was asked for ends it.
                now = time.monotonic()
                if now - beat[0] >= HEARTBEAT:
                    beat[0] = now
                    control.heartbeat(self.control)
                if control.get(self.control, job.job_uid).cancel_requested:
                    raise _Cancelled
            # What a program that writes files may write (Sprint 3): what an import may unpack, as a member is
            limits = archive.Budget.for_spool(self.spool, **self.archive_limits).limits
            try:
                ran = tools.run(found, copy, work, tick=tick, sandbox=sandbox, budget=limits.total_bytes)
            except _Cancelled:
                return None
            unread: str | None = ran.refused      # a link, a second name of another file: not taken
            if ran.output is not None:
                # What the program wrote is taken like a member of an archive: within what one member
                # may be, and one that cannot be read back is said, not the end of the engine.
                try:
                    handle = tools.open_output(ran.output, work)     # its own plain file, looked at again
                except tools.Refused as exc:
                    unread = exc.reason
                except OSError as exc:
                    unread = f"unreadable: {type(exc).__name__}"
                else:
                    with handle:
                        try:
                            output = self.spool.stream(iter(lambda: handle.read(1 << 20), b""),
                                                       max_bytes=min(limits.member_bytes, limits.total_bytes))
                        except Blocked as exc:
                            unread = f"{exc.reason}: {exc.note}"[:300]
            with connect.immediate(self.evidence):
                earlier = self.evidence.execute("SELECT count(*) FROM external_tool_runs WHERE input_stream_id = ? "
                                                "AND tool = ?", (stream_id, found.name)).fetchone()[0]
                name = None
                if output is not None:
                    # Its place in the ledger: under the stream the program read, a run of that tool on it.
                    # A tool's output from its first row on, never an original that waits to be read.
                    name = ids.member_lineage(lineage, f"tool/{found.name}/{earlier + 1}/{found.output}")
                    made = discover.record(self.evidence, root, [discover.StreamEntry(name, "", output.size)],
                                           parent_stream_id=stream_id, origin="tool_output")[0].stream_id
                run_id = self.evidence.execute(
                    "INSERT INTO external_tool_runs (job_uid, tool, tool_version, tool_sha256, args_json, "
                    "input_stream_id, input_sha256, output_stream_id, output_sha256, exit_code, started_at, "
                    "finished_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (job.job_uid, found.name, ran.version, ran.tool_sha256, ran.record(),
                     stream_id, source.sha256, made, output.sha256 if output is not None else None, ran.exit_code,
                     ran.started_at, ran.finished_at)).lastrowid
            result: dict[str, Any] = {"root_id": root.root_id, "tool_run": {
                "run_id": run_id, "tool": found.name, "tool_version": ran.version, "exit_code": ran.exit_code,
                "sandbox": ran.sandbox,
                "input": ids.format_cite("st", cite.uid), "output": None}}
            if made is None and unread is not None:
                control.add_event(self.control, job.job_uid, "warning",
                                  f"{found.name} ended with {ran.exit_code} and its output could not be taken: {unread}")
                return result
            if made is None and found.empty_ok and ran.exit_code == 0:
                # A scan that found nothing (YARA with no rule matched): a run like any other, recorded, with
                # nothing to read. Not a failure, and not a sign that the stream holds nothing either: only
                # that these rules did not match it.
                control.add_event(self.control, job.job_uid, "info", f"{found.name} ended with 0 and found nothing")
                result["tool_run"]["output"] = {"stream": None, "state": "no_records", "origin": "tool_output"}
                return result
            if made is None:              # the program ran and left nothing to read: said, with what it printed
                control.add_event(self.control, job.job_uid, "warning",
                                  f"{found.name} ended with {ran.exit_code} and left no output: {ran.said[-300:]}")
                return result
            item, output = _Item(made, name, "pending", held=output, parser_name=found.parser), None
            read = _Import(self, job, root).run_only([item])
            state, out_origin, uid = self.evidence.execute(
                "SELECT state, origin, stream_uid FROM streams WHERE stream_id = ?", (made,)).fetchone()
            if state in writer.REOPENED:  # the job was stopped, or its output was never begun: it is not read later
                self._close_tool_output(made, state, supervisor.CANCELLED)
            if read is None:
                return None
            result["tool_run"]["output"] = {"stream": ids.format_cite("st", bytes(uid)) if uid else None,
                                            "state": state, "origin": out_origin}
            return {**read, **result}
        finally:
            source.discard()
            if output is not None:
                output.discard()
            if not tools.remove_tree(work):           # said, so that what is left is looked for, never silent
                with suppress(CaseStrataError, sqlite3.Error):
                    control.add_event(self.control, job.job_uid, "warning",
                                      f"the work folder of this run could not be removed whole: {work.name}")

    def _close_tool_output(self, stream_id: int, state: str, reason: str) -> None:
        """End what an external tool wrote and nothing read to its end: no import takes it up again (the
        program would have to be run again, which is another run and another stream)."""
        if state == "running":
            writer.abandon(self.evidence, stream_id, "blocked", reason)
        else:
            writer.close_unread(self.evidence, stream_id, "blocked", reason)
            writer.warn(self.evidence, stream_id, "blocked", "blocking", reason)

    def _rescan(self, job: control.Job) -> dict[str, Any] | None:
        """``rescan_rules``: the detections again, with the rules this engine runs. None when the job
        was asked to stop (the run stays ``running`` with what it had scanned)."""
        def tick() -> None:
            control.heartbeat(self.control)
            if control.get(self.control, job.job_uid).cancel_requested:
                raise _Cancelled
        try:
            with ruleguard.Guard(self.ruleset, self.rules_dirs, self.rules, cwd=self.case_dir) as guard:
                return detections.rescan(self.evidence, self.ruleset, self.rule_ids, tick=tick, guard=guard)
        except ruleguard.GuardError as exc:
            raise CaseStrataError("E_INVALID_PARAMS", "탐지 규칙을 이 증거에 평가할 수 없습니다",
                                  {"problem": str(exc)[:400]}) from None
        except _Cancelled:
            return None

    def _renormalize(self, job: control.Job) -> dict[str, Any] | None:
        """``reinterpret`` with ``kind: renormalize``: the stored events again with the mappings this
        engine runs. Event identities stay; see core/ingest/renormalize.py."""
        params = job.params or {}
        stream_ids = params.get("stream_ids")
        if stream_ids is not None and (not isinstance(stream_ids, list) or not all(
                isinstance(i, int) and not isinstance(i, bool) for i in stream_ids)):
            raise CaseStrataError("E_INVALID_PARAMS", "stream_ids는 스트림 ID 목록입니다")

        def tick() -> None:
            control.heartbeat(self.control)
            if control.get(self.control, job.job_uid).cancel_requested:
                raise _Cancelled
        try:
            # The rules are evaluated again with the records: by the guard, as in a rescan.
            with ruleguard.Guard(self.ruleset, self.rules_dirs, self.rules, cwd=self.case_dir) as guard:
                done = renormalize.run(self.evidence, self.rules, ruleguard.Guarded(guard, self.ruleset), self.rule_ids,
                                       stream_ids=stream_ids, approval_uid=job.approval_uid, parsers=self.parsers,
                                       tick=tick)
                return {**done, "rules_given_up": guard.given_up} if guard.given_up else done
        except ruleguard.GuardError as exc:
            raise CaseStrataError("E_INVALID_PARAMS", "탐지 규칙을 이 증거에 평가할 수 없습니다",
                                  {"problem": str(exc)[:400]}) from None
        except _Cancelled:
            return None

    def _user_tz(self, job: control.Job) -> dict[str, Any]:
        """``reinterpret`` with ``kind: user_tz`` (Phase E, E9): a person gives a host's time zone. The
        host is marked with it (later reads use it), and its events whose time had no zone, or had one
        from the host's zone until now, are placed with it (``timeliner.user_zone``): ``tz_basis
        user_override``, ``derived``, or ``assumed`` with an hour of uncertainty inside a daylight-saving
        change. A time the record wrote with an offset or as UTC is left as it is. A time written without
        a year keeps the year it had unless the person gave the year too (``year``: the year of the host's
        earliest such line; every log moves by as much)."""
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
        if job.approval_uid is None:
            raise CaseStrataError("E_HUMAN_ONLY", "호스트 시간대는 사람의 승인으로만 정합니다")
        params = job.params or {}
        host, zone, year = params.get("host"), params.get("tz"), params.get("year")
        try:
            if not isinstance(zone, str):
                raise ZoneInfoNotFoundError(zone)
            ZoneInfo(zone)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise CaseStrataError("E_INVALID_PARAMS", "시간대는 IANA 이름입니다(Asia/Seoul, UTC 등)") from exc
        if year is not None and (not isinstance(year, int) or isinstance(year, bool) or not timeliner.YEAR_MIN <= year <= timeliner.YEAR_MAX):
            raise CaseStrataError("E_INVALID_PARAMS", f"연도는 {timeliner.YEAR_MIN}~{timeliner.YEAR_MAX} 사이의 정수입니다", {"field": "year"})
        with connect.immediate(self.evidence):
            row = self.evidence.execute("SELECT host_id, tz_name FROM hosts WHERE name = ? AND host_id <> 0",
                                        (host,)).fetchone()
            if row is None:
                raise CaseStrataError("E_NOT_FOUND", "그런 호스트가 없습니다", {"host": str(host)[:80]})
            self.evidence.execute("UPDATE hosts SET tz_name = ?, tz_basis = 'user_override', tz_evidence = ? "
                                  "WHERE host_id = ?", (zone, f"approval:{job.approval_uid}", row[0]))
            rev = self.evidence.execute(
                "INSERT INTO interp_revisions (kind, scope_json, params_json, norm_hash, approval_uid, started_at) "
                "VALUES ('user_tz_override', ?, ?, ?, ?, ?)",
                (json.dumps({"host": host}), json.dumps({"tz": zone} if year is None else {"tz": zone, "year": year}),
                 self.rules.norm_hash, job.approval_uid, _now())).lastrowid
            changed, left = timeliner.user_zone(self.evidence, row[0], zone, rev, year, previous=row[1])
            gaps.follow(self.evidence, row[0])   # the spans and gaps of its units carry those times (9.1, 9.3)
            self.evidence.execute("UPDATE interp_revisions SET rows_changed = ?, finished_at = ? WHERE rev = ?",
                                  (changed, _now(), rev))
            # times moved: what was approved, derived or paged on the events as they were is stale (4.3, 10.6)
            self.evidence.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
        out = {"host": host, "tz": zone, "rev": rev, "events_changed": changed}
        if left:   # out of range with this year or zone: they keep what they had, and it is said
            out["events_left"] = left
        if changed:
            out["graph"] = graph.derive(self.evidence)   # the lines' first and last times follow
        return out

    def _register_root(self, job: control.Job) -> dict[str, Any]:
        params = job.params or {}
        if job.approval_uid is None:
            # an AI may propose a root (Phase E, E7), but only a person's signed approval registers it
            raise CaseStrataError("E_HUMAN_ONLY", "증거 루트는 사람의 승인으로만 등록합니다")
        manifest = params.get("manifest")
        if manifest is not None:
            manifest = coverage.validate(manifest)  # before the root: a refused declaration registers nothing
        root = roots.register_root(self.evidence, self.case_dir, params.get("path"), params.get("label"),
                                   source_class=params.get("source_class", "collection"),
                                   approval_uid=job.approval_uid)
        out: dict[str, Any] = {"root_id": root.root_id, "label": root.label}
        if manifest is not None:  # the declaration of what the export was filtered by (5.10)
            out["manifest_id"] = coverage.declare(self.evidence, root.root_id, approval_uid=job.approval_uid,
                                                  **manifest)
        if params.get("ingest") is True:   # the person signed "register and read it": one confirmation (E7)
            follow = control.request(self.control, "ingest", {"root_id": root.root_id}, requested_by="human",
                                     approval_uid=job.approval_uid)
            out["ingest_job"] = follow.job_uid
        return out
