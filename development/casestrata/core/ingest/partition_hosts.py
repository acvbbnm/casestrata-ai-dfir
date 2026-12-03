"""The machine of a disk's files, for those that name none (the alpha test of 2026-12-01).

``$MFT``, ``$J``, Prefetch and shortcut files carry no machine name: read out of the image of a system
disk they had no host, so a query for a machine left them out and the attack flow put them at "place
unknown". A partition of a disk image is one machine's disk, and so is the folder of a collection that
holds a system (``C/Windows/...``). Where that place says which machine it is, its streams that name
none are that machine's.

    a partition    ``...!p2/`` of a disk image: of a stream that was read as an image. A folder named
                   ``p2`` in a ZIP or a tar is a folder. Its machine is the one its SYSTEM hive names
                   (Windows\\System32\\config\\SYSTEM), or the one the ``/etc/hostname`` at its root
                   names (a Linux disk; patch 4); without either, the one machine all its records
                   name. Two names and neither: none (a log may hold the name the machine had before
                   it was renamed). A hive and a hostname file that name two machines: none.
                   ``host_basis = container_partition``
                   A partition that says nothing itself (the boot and the recovery partition beside
                   the C: drive) is of the machine the image's other partitions name, when they name
                   one: a disk is one machine's. Two machines on one disk: none
    a system root  outside a partition: the folder (or the archive) ``Windows/System32/config/SYSTEM``
                   lies in, as a collection keeps it (``C/Windows/...``). What is under it is of the
                   machine that hive names. ``host_basis = system_root``. An image and a folder of
                   the same files give the same events. The folder (or the archive) ``etc/hostname``
                   lies in is a system root too, of the machine that file names; where a collection
                   keeps the system under ``[root]`` (UAC), what lies beside that folder (what the
                   collector ran on the machine) is that machine's as well
    a folder of    the hives copied out of a machine, as an imager's "protected files" gives them: the
    hives          folder a hive named ``system`` lies in with at least one of SAM, SECURITY, SOFTWARE and
                   DEFAULT beside it. What is in it and below it (the profiles' hives under ``Users``) is
                   of the machine ``system`` names, and so is a folder ``Users`` beside it when it is the
                   one folder of hives there. ``host_basis = hive_folder``. A ``system`` hive with no other
                   hive beside it speaks for itself only: a folder of files from several machines is not
                   made one machine's by it
    which streams  sealed, original, with no host, none of whose events names a host
    what changes   the stream's host and ``host_basis``, the host and the log unit of its events (the
                   unit of the same artifact and channel under that host), the unit of its gaps (its
                   own, by the event that marks each: patch 3-1), the host of its file rows.
                   The generation goes up when anything changed

It is done at the end of an import, before the hosts' time zones are applied: a log of the place
written in local time is then placed by its machine's zone like the machine's other logs. Done again,
it finds nothing left to do.
"""
from __future__ import annotations

import re
import sqlite3

from casestrata.core.connect import immediate
from casestrata.core.normalize import TRANSFORMS
from casestrata.core.parsers import path_of

BASIS = "container_partition"
ROOT_BASIS = "system_root"
HIVES_BASIS = "hive_folder"
PARTITION = re.compile(r"![pP]\d+/")                  # root:label/disk.E01 !p2/ Windows/...
SYSTEM_HIVE = "/windows/system32/config/system"
HIVE_PATH = "windows/system32/config/system"          # after the system root, which ends in / or !
BESIDE = ("sam", "security", "software", "default")   # the hives that lie in ``config`` with ``system``
PROFILES = "users/"
HOSTNAME_PARSER = "linux_config"                      # the parser that reads /etc/hostname (parsers/linux_more.py)
HOSTNAME_PATH = "etc/hostname"                        # after the system root; Linux names are of one case
COLLECTED_ROOT = "[root]/"                            # where UAC keeps the files of the machine it collected
Host = int | str     # a host of the case by its id; one no record named yet, by the name its hostname file holds


def _partition(lineage: str, images: set[str]) -> str | None:
    """The partition of a disk image the stream is in (``root:label/disk.E01!p2``), or None. The first
    ``!p<n>/`` whose container was read as an image: a folder of that name in an archive is not one."""
    for hit in PARTITION.finditer(lineage):
        if lineage[:hit.start()] in images:
            return lineage[:hit.end() - 1]
    return None


def _short(written: str) -> str | None:
    """The name a host of the case goes by: short, in lower case (design spec 6.3), as a record's host is."""
    return TRANSFORMS["host"][0](written)[0]


def _declared(conn: sqlite3.Connection, rows: list[tuple]) -> tuple[dict[int, Host], dict[str, str]]:
    """stream -> the machine it says its system is: of the ``/etc/hostname`` files among ``rows``, by the
    name each holds. The record of the file names no host of its own (the mapping gives the name as what
    the file says, ``attrs.workstation``); here it is read as the name of the machine. A host of the case
    by its id; one no record named yet by its short name, and made when a stream is given to it
    (``_host``): a file that gives nothing leaves no host behind. With it, short name -> the name with its
    domain, of the files that hold one. Inside the caller's transaction."""
    out: dict[int, Host] = {}
    full: dict[str, str] = {}
    for stream_id, lineage, _, _, parser in rows:
        if parser != HOSTNAME_PARSER or not lineage.endswith(HOSTNAME_PATH):
            continue
        row = conn.execute("SELECT json_extract(attrs, '$.workstation') FROM events WHERE stream_id = ? AND "
                           "event_code = 'hostname' ORDER BY event_id LIMIT 1", (stream_id,)).fetchone()
        written = str(row[0]).strip().lower().rstrip(".") if row and row[0] else ""
        name = _short(written) if written else None
        if not name:
            continue
        if written != name:
            full.setdefault(name, written)
        found = conn.execute("SELECT host_id FROM hosts WHERE name = ?", (name,)).fetchone()
        out[stream_id] = found[0] if found else name
    return out, full


def _host(conn: sqlite3.Connection, host: Host, full: dict[str, str]) -> int:
    """The id of ``host``; one known by its name alone is made now. The name with its domain is kept
    where the host has none yet."""
    if isinstance(host, int):
        (name,) = conn.execute("SELECT name FROM hosts WHERE host_id = ?", (host,)).fetchone()
    else:
        name = host
        found = conn.execute("SELECT host_id FROM hosts WHERE name = ?", (name,)).fetchone()
        host = found[0] if found else conn.execute("INSERT INTO hosts (name) VALUES (?)", (name,)).lastrowid
    if name in full:
        conn.execute("UPDATE hosts SET fqdn = ? WHERE host_id = ? AND fqdn IS NULL", (full[name], host))
    return host


def _machine(name: str, members: list[tuple], declared: dict[int, Host]) -> Host | None:
    """The host of the partition ``name`` these streams are of: (stream_id, lineage, host_id, host_basis,
    parser). What says whose system the disk holds comes first: the SYSTEM hive of a Windows disk, the
    ``/etc/hostname`` at the root of a Linux one (one deeper is a container's or a copy's). Two of them
    that name two machines: none."""
    first: set[Host] = {host for _, lineage, host, _, parser in members
                        if host and parser == "registry" and path_of(lineage).endswith(SYSTEM_HIVE)}
    first |= {declared[stream_id] for stream_id, lineage, _, _, _ in members
              if stream_id in declared and lineage == f"{name}/{HOSTNAME_PATH}"}
    if len(first) == 1:
        return next(iter(first))
    if first:
        return None
    named = {host for _, _, host, basis, _ in members if host and basis == "records"}
    return next(iter(named)) if len(named) == 1 else None


def _system_roots(rows: list[tuple], declared: dict[int, Host]) -> dict[str, Host]:
    """Of the streams outside the partitions of images: the place a system lies in -> its machine. The
    lineage of a SYSTEM hive that names a machine up to ``Windows/System32/config/SYSTEM``, and that of an
    ``/etc/hostname`` up to ``etc/hostname``. A collection that keeps the system under ``[root]`` (UAC)
    is that machine's as a whole: what it ran on the machine lies beside that folder."""
    out: dict[str, Host] = {}
    for stream_id, lineage, host, _, parser in rows:
        if host and parser == "registry" and lineage.lower().endswith(HIVE_PATH):
            root = lineage[:len(lineage) - len(HIVE_PATH)]
            if root.endswith(("/", "!")):            # "Windows" is a whole name, not the end of another
                out[root] = host
        elif stream_id in declared and lineage.endswith(HOSTNAME_PATH):
            root = lineage[:len(lineage) - len(HOSTNAME_PATH)]
            if not root.endswith(("/", "!")):
                continue
            out.setdefault(root, declared[stream_id])
            if root.endswith(COLLECTED_ROOT) and root[:-len(COLLECTED_ROOT)].endswith(("/", "!")):
                out.setdefault(root[:-len(COLLECTED_ROOT)], declared[stream_id])
    return out


def _folder(lineage: str) -> tuple[str, str]:
    """(the folder or archive the stream lies in, ending in ``/`` or ``!``; its name there, in lower case)."""
    cut = max(lineage.rfind("/"), lineage.rfind("!")) + 1
    return lineage[:cut], lineage[cut:].lower()


def _hive_folders(rows: list[tuple], hives: list[str]) -> dict[str, int]:
    """Of the streams outside the partitions of images: the folders of hives copied out of a machine, in
    lower case -> that machine. With the folder ``Users`` beside one, when no second folder of hives is
    beside it too. ``hives`` are the lineages of every file of the ledger that is named as one of those
    hives, read or not: a second folder of hives is one whether or not it says whose it is (its
    ``system`` gave no name, could not be read, or is not there)."""
    named: dict[str, set[int]] = {}
    beside: set[str] = set()
    for _, lineage, host, _, parser in rows:
        if parser != "registry" or lineage.lower().endswith(HIVE_PATH):    # a system root says more
            continue
        folder, name = _folder(lineage.lower())
        if name == "system" and host:
            named.setdefault(folder, set()).add(host)
        elif name in BESIDE:
            beside.add(folder)
    out = {folder: next(iter(hosts)) for folder, hosts in named.items() if len(hosts) == 1 and folder in beside}
    above: dict[str, set[str]] = {}
    for folder in {_folder(lineage.lower())[0] for lineage in hives} | set(out):
        if folder.endswith("/"):
            above.setdefault(_folder(folder[:-1])[0], set()).add(folder)
    for parent, folders in above.items():
        (one,) = folders if len(folders) == 1 else (None,)
        if parent and one in out and parent + PROFILES not in out:
            out[parent + PROFILES] = out[one]
    return out


def _named_as_hives(conn: sqlite3.Connection) -> list[str]:
    """The lineages of the files named ``system``, ``SAM``, ``SECURITY``, ``SOFTWARE`` or ``DEFAULT``,
    whatever their state."""
    ends = [f"%{cut}{name}" for name in ("system", *BESIDE) for cut in "/!"]
    return [lineage for (lineage,) in conn.execute(
        f"SELECT lineage FROM streams WHERE origin = 'original' AND ({' OR '.join(['lineage LIKE ?'] * len(ends))})", ends)]


def _unit(conn: sqlite3.Connection, host_id: int, like: int) -> int:
    """The log unit under ``host_id`` of the artifact, channel and scope of the unit ``like``."""
    artifact, channel, scope, basis = conn.execute(
        "SELECT artifact, channel, scope, coverage_basis FROM log_units WHERE unit_id = ?", (like,)).fetchone()
    row = conn.execute("SELECT unit_id FROM log_units WHERE host_id = ? AND artifact = ? AND channel = ? AND scope = ?",
                       (host_id, artifact, channel, scope)).fetchone()
    return row[0] if row else conn.execute(
        "INSERT INTO log_units (host_id, artifact, channel, scope, coverage_basis) VALUES (?, ?, ?, ?, ?)",
        (host_id, artifact, channel, scope, basis)).lastrowid


def _give(conn: sqlite3.Connection, stream_id: int, host_id: int, basis: str) -> int:
    """Make the stream the host's. Returns how many events changed."""
    changed = 0
    for (old,) in conn.execute("SELECT us.unit_id FROM unit_streams us JOIN log_units u ON u.unit_id = us.unit_id "
                               "WHERE us.stream_id = ? AND u.host_id = 0", (stream_id,)).fetchall():
        new = _unit(conn, host_id, old)
        moved = conn.execute("UPDATE events SET host_id = ?, unit_id = ? WHERE stream_id = ? AND unit_id = ?",
                             (host_id, new, stream_id, old)).rowcount
        conn.execute("UPDATE unit_streams SET unit_id = ? WHERE unit_id = ? AND stream_id = ?", (new, old, stream_id))
        conn.execute("UPDATE log_units SET event_count = event_count + ? WHERE unit_id = ?", (moved, new))
        conn.execute("UPDATE log_units SET event_count = max(0, event_count - ?) WHERE unit_id = ?", (moved, old))
        for unit in (old, new):
            conn.execute("UPDATE log_units SET first_us = (SELECT min(first_us) FROM unit_streams WHERE unit_id = ?), "
                         "last_us = (SELECT max(last_us) FROM unit_streams WHERE unit_id = ?) WHERE unit_id = ?",
                         (unit, unit, unit))
        # The gaps of this stream go with it, and no other's: a gap names the event of the stream that marks
        # it, a lost chunk the stream itself (core/ingest/gaps.py). Streams of several machines share the
        # unit of the unknown host until each is given its own: moved only when the unit was emptied, the
        # gaps of the first stream to go were left behind and went to whichever machine came last.
        conn.execute(
            "UPDATE unit_gaps SET unit_id = ? WHERE unit_id = ? AND (evidence_event_id IN "
            "(SELECT event_id FROM events WHERE stream_id = ?) OR (evidence_event_id IS NULL AND json_valid(detail) "
            "AND json_extract(detail, '$.stream_id') = ?))", (new, old, stream_id, stream_id))
        if conn.execute("SELECT 1 FROM unit_streams WHERE unit_id = ? LIMIT 1", (old,)).fetchone() is None:
            # nothing is left of the unit: a gap that names no stream (none is written so now) goes with the last
            conn.execute("UPDATE unit_gaps SET unit_id = ? WHERE unit_id = ?", (new, old))
            if conn.execute("SELECT 1 FROM events WHERE unit_id = ? LIMIT 1", (old,)).fetchone() is None:
                conn.execute("DELETE FROM log_units WHERE unit_id = ?", (old,))
        changed += moved
    conn.execute("UPDATE streams SET host_id = ?, host_basis = ? WHERE stream_id = ?", (host_id, basis, stream_id))
    conn.execute("UPDATE fs_sources SET host_id = ? WHERE stream_id = ? AND host_id = 0", (host_id, stream_id))
    return changed


def inherit(conn: sqlite3.Connection) -> dict[str, int]:
    """Give the host-less streams of each partition and each system root their machine; how many streams
    and events."""
    with immediate(conn):
        rows = conn.execute(
            "SELECT stream_id, lineage, host_id, host_basis, parser FROM streams WHERE sealed = 1 AND origin = 'original' "
            "ORDER BY stream_id").fetchall()
        images = {lineage for (lineage,) in conn.execute("SELECT lineage FROM streams WHERE parser = 'image'")}
        partitions: dict[str, list[tuple]] = {}
        loose: list[tuple] = []
        for row in rows:
            name = _partition(row[1], images) if images else None
            if name is not None:
                partitions.setdefault(name, []).append(row)
            else:
                loose.append(row)
        declared, full = _declared(conn, rows)
        machines = {name: _machine(name, members, declared) for name, members in partitions.items()}
        of_image: dict[str, set[Host]] = {}
        for name, host in machines.items():
            if host is not None:
                of_image.setdefault(name.rsplit("!", 1)[0], set()).add(host)
        given: list[tuple[int, Host, str]] = []             # stream, host, basis
        for name, members in partitions.items():
            host = machines[name]
            if host is None:              # it says nothing itself: the one machine of the rest of its image
                named = of_image.get(name.rsplit("!", 1)[0], set())
                host = next(iter(named)) if len(named) == 1 else None
            if host is not None:
                given += [(stream_id, host, BASIS) for stream_id, _, has, _, _ in members if not has]
        # The innermost place first; of a system root and a folder of hives at the same place, the system root.
        places = [(root, host, ROOT_BASIS) for root, host in _system_roots(loose, declared).items()] + \
                 [(folder, host, HIVES_BASIS) for folder, host in _hive_folders(loose, _named_as_hives(conn)).items()]
        places.sort(key=lambda place: (-len(place[0]), place[2] != ROOT_BASIS))
        for stream_id, lineage, has, _, _ in loose if places else ():
            if has:
                continue
            lower = lineage.lower()
            found = next(((host, basis) for place, host, basis in places
                          if (lineage.startswith(place) if basis == ROOT_BASIS else lower.startswith(place))), None)
            if found is not None:
                given.append((stream_id, *found))
        streams = events = 0
        for stream_id, host, basis in given:
            if conn.execute("SELECT 1 FROM events WHERE stream_id = ? AND host_id IS NOT NULL LIMIT 1",
                            (stream_id,)).fetchone():
                continue                  # its records name machines of their own
            events += _give(conn, stream_id, _host(conn, host, full), basis)
            streams += 1
        if streams:
            conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'generation'")
    return {"streams": streams, "events": events}
