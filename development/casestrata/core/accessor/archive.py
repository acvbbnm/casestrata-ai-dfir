"""Archives among the evidence: ZIP and tar (docs/spec/05_DESIGN_SPEC.md 5.2 and 5.4).

A collection usually arrives packed. The archive file is a stream like any other (spooled and
hashed once); what this module adds is its members, each a stream of its own whose lineage is
``<lineage of the archive>!<member name as stored>``.

- ZIP has a directory at its end. The members are listed from it without unpacking anything, so
  they all get a ``pending`` row first; one member is unpacked when it is its turn (``open_member``).
- tar and tar.gz have no directory. One pass from start to end lists the members and spools each
  as it goes by (``Member.spooled``).
- A file gzip compressed on its own (``auth.log.2.gz``, a CloudTrail log as S3 keeps it,
  ``x.json.gz``) is an archive of one member: the file without ``.gz``, unpacked as it is read.
  Concatenated gzip members (what ``cat a.gz b.gz`` makes) are one file, as ``gzip -d`` has it.
- A disk image (E01, VHD, VHDX, VMDK, raw; ``accessor/disk.py``, F18) is listed like a ZIP: its file
  systems name all their files first, each read when it is its turn (``Member.opener``). A file no
  parser takes is hashed where it lies and not copied to the spool (``hash_member``): an image holds a
  whole disk, most of which nothing reads.

Every byte of an archive is chosen by whoever made it, possibly the attacker. So nothing is ever
unpacked to a path, and everything is bounded (``Limits``): the size of one member, the unpacked
total of an import, the number of members, the nesting depth. A limit is an absolute size, never
a compression ratio, because an honest ``$J`` full of zeros compresses a thousandfold; a high
ratio is only reported. Sizes are counted as bytes come out, not as the archive declares them.

The ZIP directory is read here, entry by entry, and not with ``zipfile``: that module loads the
whole directory into memory before the first name can be looked at, which leaves no place to stop
an archive made of fifty million entries. tar is read with ``tarfile`` in stream mode, with a cap
on the metadata records it would otherwise read into memory whole.

What goes wrong with one member is a ``blocked`` member; what concerns the archive as a whole (cut
short, limit reached, high ratio) is a ``Notice`` for the warnings of the archive's stream.
"""
from __future__ import annotations

import gzip
import hashlib
import re
import stat
import struct
import tarfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from casestrata.core import ids
from casestrata.core.accessor import disk
from casestrata.core.accessor.discover import COLLISION, LINK, SPECIAL, UNREADABLE
from casestrata.core.accessor.spool import BUDGET, CHUNK, Blocked, Spool, SpooledSource

ZIP = "zip"
TAR = "tar"
GZIP = "gzip"
IMAGE = "image"

ENCRYPTED = "encrypted"
COMPRESSION = "unsupported_compression"  # a ZIP method other than stored and deflate
UNSUPPORTED_ARCHIVE = "unsupported_archive"  # 7z/RAR archive that needs a person to unpack (decision 23)

# Notice reasons.
MEMBER_LIMIT = "member_limit"  # the listing stopped: the import reached its number of members
HIGH_RATIO = "high_ratio"      # unpacks to more than Limits.ratio times its size; reported, not blocked
DAMAGED = "damaged_archive"    # the listing stopped at something that is not a valid archive
TRUNCATED = "truncated"        # a tar that ends without its end marker: probably cut short
BAD_NAME = "bad_member_name"   # members with an empty or oversized name were left out

NAME_MAX = 4096      # characters of a member name
HEADER_MAX = 2**20   # bytes of one tar metadata record (long name, pax header)
_SIZE_MAX = 2**63 - 1  # a declared size above this is not a size, and would not fit the ledger's column


@dataclass(frozen=True)
class Limits:
    """Resource limits of one import (design spec 5.4). Only a human changes them."""
    total_bytes: int                  # unpacked bytes of all archive members together
    member_bytes: int = 16 * 2**30    # one member
    members: int = 1_000_000          # entries of all archives together, folders included
    depth: int = 4                    # archives inside archives
    ratio: int = 200                  # unpacked size over archive size that is worth a notice


class Budget:
    """What is left of the limits. One per import, shared by every archive in it."""

    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.bytes_left = limits.total_bytes
        self.members_left = limits.members
        self.exhausted = False  # a member did not fit into the total: every later member is blocked

    @classmethod
    def for_spool(cls, spool: Spool, **changes: int) -> Budget:
        """The defaults: unpacked members may take half of what is free on the spool volume now."""
        return cls(Limits(**{"total_bytes": spool.free_bytes() // 2, **changes}))

    def take_member(self) -> bool:
        if self.members_left <= 0:
            return False
        self.members_left -= 1
        return True

    def spool(self, spool: Spool, chunks: Iterator[bytes], declared: int, into: str | None = None) -> SpooledSource:
        """Spool one member within the limits. Raises ``Blocked`` (``archive_budget`` when it does not fit).
        ``into``: kept at that place of the staging folder (``Spool.staged``)."""
        if self.exhausted:
            raise Blocked(BUDGET, "the unpacked total of the import is used up")
        if declared > self.limits.member_bytes:
            raise Blocked(BUDGET, f"member of {declared} bytes")
        if declared > self.bytes_left:
            self.exhausted = True
            raise Blocked(BUDGET, "the unpacked total of the import is used up")
        allowance = min(self.limits.member_bytes, self.bytes_left)
        try:
            spooled = spool.stream(chunks, max_bytes=allowance, into=into)
        except Blocked as exc:
            if exc.reason == BUDGET and allowance < self.limits.member_bytes:
                self.exhausted = True
            raise
        self.bytes_left -= spooled.size
        return spooled


@dataclass(frozen=True)
class Member:
    """One file stored in an archive. Has what the ledger needs (``discover.record``)."""
    lineage: str
    byte_size: int | None
    state: str = "pending"
    reason: str | None = None
    spooled: SpooledSource | None = None  # tar: the content, already read
    where: tuple[int, int, int, int] | None = field(default=None, repr=False)  # ZIP: offset, method, packed, CRC
    written: float | None = None  # when the file was last written: gzip's MTIME, a tar member's mtime, a ZIP
    #                               member's (its extended timestamp in UTC, else its DOS time on the archiver's clock),
    #                               an image's file's ($STANDARD_INFORMATION's or the inode's modification time)
    opener: Callable[[], Iterator[bytes]] | None = field(default=None, repr=False, compare=False)  # image: its content


@dataclass(frozen=True)
class Notice:
    """Something to tell about the archive as a whole; a row of ``ingest_warnings`` on its stream."""
    kind: str      # "archive_budget" or "extraction"
    severity: str  # "info", "degraded" or "blocking"
    reason: str
    detail: str = ""


class _Damaged(Exception):
    pass


def kind_of(name: str, head: bytes) -> str | None:
    """``ZIP``, ``TAR``, ``GZIP``, ``IMAGE`` or None, from the name and the first bytes together.

    Both must agree. By content alone every .docx, .jar and .apk is a ZIP and would be taken apart
    into streams nobody asked for; by name alone anything can be called ``.zip``. ``head`` is the
    first 4096 bytes (an ext superblock is at 1024).
    """
    lower = name.lower()
    if lower.endswith(".zip") and head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return ZIP
    if lower.endswith((".tar", ".tar.gz", ".tgz")) and (head[:2] == b"\x1f\x8b" or head[257:262] == b"ustar"):
        return TAR
    if lower.endswith(".gz") and head[:2] == b"\x1f\x8b":
        return GZIP
    if disk.looks_like(name, head):
        return IMAGE
    return None


def is_unsupported_archive(name: str, head: bytes) -> bool:
    """True for 7z and RAR archives whose name and magic bytes both agree (decision 23)."""
    lower = name.lower()
    if lower.endswith((".7z", ".7z.001")) and head[:6] == b"7z\xbc\xaf\x27\x1c":
        return True
    if lower.endswith(".rar") and head[:6] == b"Rar!\x1a\x07":
        return True
    return False


def members(kind: str, source: SpooledSource, lineage: str, spool: Spool, budget: Budget,
            parts: Iterable[SpooledSource] = (), *, whole_disk: bool = False) -> Iterator[Member | Notice | None]:
    """The members of the archive ``source``, whose own lineage is ``lineage``.

    Raises ``Blocked`` (``archive_budget``) when the archive is nested deeper than the limit.
    Members of a tar come spooled; whoever takes them discards them. ``parts`` are the segments that
    follow the first of a split image (``.E02``, ``.002`` ...), in order. An image's listing gives
    ``None`` now and then while it reads (a heartbeat: checking an E01's MD5 reads all of it). Of the image
    of a system disk the triage scope is listed (``triage.keep``), with ``whole_disk`` every file.
    """
    if lineage.count("!") >= budget.limits.depth:  # a raw "!" in a lineage is always a container level
        raise Blocked(BUDGET, f"nested deeper than {budget.limits.depth} archives")
    if kind == ZIP:
        return _zip_members(source, lineage, budget)
    if kind == TAR:
        return _tar_members(source, lineage, spool, budget)
    if kind == GZIP:
        return _gzip_members(source, lineage, spool, budget)
    if kind == IMAGE:
        return _image_members(source, lineage, budget, tuple(parts), whole_disk)
    raise ValueError(f"not an archive kind: {kind!r}")


def _name(parent: str, name: str) -> str | None:
    if not name or len(name) > NAME_MAX:
        return None
    return ids.member_lineage(parent, name)


class _Seen:
    """The lineages an archive has used so far, to tell a second member of the same name.

    Kept as hashes: an escaped name can take 24 KiB, and a million of them would be the memory the
    limit on the number of members is there to save. A hash is 32 bytes whatever the name.
    """

    def __init__(self) -> None:
        self._hashes: set[bytes] = set()

    def again(self, lineage: str) -> bool:
        """True when ``lineage`` was given before; it is remembered either way."""
        key = hashlib.sha256(lineage.encode("utf-8", "surrogatepass")).digest()
        before = len(self._hashes)
        self._hashes.add(key)
        return len(self._hashes) == before


def _closing(unpacked: int, source: SpooledSource, bad_names: int, budget: Budget) -> Iterator[Notice]:
    if bad_names:
        yield Notice("extraction", "degraded", BAD_NAME, f"{bad_names} members")
    if unpacked > source.size * budget.limits.ratio:
        yield Notice("archive_budget", "info", HIGH_RATIO, f"{unpacked} bytes from {source.size}")


# --- ZIP -------------------------------------------------------------------------------------------
# Record layouts: PKWARE APPNOTE.TXT 4.3.7 (local header), 4.3.12 (central header), 4.3.14-16 (end records).

_END = struct.Struct("<4s4H2LH")          # ..., size and offset of the directory, comment length
_LOCATOR = struct.Struct("<4sLQL")        # ..., offset of the ZIP64 end record, ...
_END64 = struct.Struct("<4sQ2H2L4Q")      # ..., entries, size and offset of the directory
_CENTRAL = struct.Struct("<4s6H3L5H2L")
_LOCAL = struct.Struct("<4s5H3L2H")
_STORED, _DEFLATED = 0, 8
_UNIX = 3            # "version made by", high byte
_MASK32 = 0xFFFFFFFF


def _zip_directory(handle: BinaryIO, size: int) -> tuple[int, int]:
    """Where the central directory starts and ends."""
    tail_size = min(size, _END.size + 0xFFFF)
    handle.seek(size - tail_size)
    tail = handle.read(tail_size)
    # The end record is the last thing in the file, followed only by the archive comment, whose length
    # it states. The signature may also occur inside the comment; a candidate that does not end
    # exactly at the end of the file is taken only when no candidate does.
    at, loose = len(tail), -1
    while True:
        at = tail.rfind(b"PK\x05\x06", 0, at)
        if at < 0 or at + _END.size + int.from_bytes(tail[at + 20:at + 22], "little") == len(tail):
            break
        if loose < 0 and at + _END.size <= len(tail):
            loose = at
    at = loose if at < 0 else at
    if at < 0:
        raise _Damaged("no end record")
    *_, cd_size, cd_offset, _comment = _END.unpack_from(tail, at)
    end_at = size - tail_size + at
    if end_at >= _LOCATOR.size:
        handle.seek(end_at - _LOCATOR.size)
        locator = handle.read(_LOCATOR.size)
        if locator[:4] == b"PK\x06\x07":
            where = _LOCATOR.unpack(locator)[2]
            if where > size:
                raise _Damaged("the ZIP64 end record lies outside the file")
            handle.seek(where)
            record = handle.read(_END64.size)
            if len(record) < _END64.size or record[:4] != b"PK\x06\x06":
                raise _Damaged("no ZIP64 end record")
            cd_size, cd_offset = _END64.unpack(record)[8:10]
    if cd_offset + cd_size > size:
        raise _Damaged("the directory lies outside the file")
    return cd_offset, cd_offset + cd_size


def _zip64(extra: bytes, *values: int) -> list[int]:
    """Sizes and offset with the 64-bit values of the ZIP64 extra field put in (APPNOTE 4.5.3)."""
    at = 0
    while at + 4 <= len(extra):
        tag, length = struct.unpack_from("<HH", extra, at)
        if tag == 1:
            body, used, out = extra[at + 4:at + 4 + length], 0, []
            for value in values:
                if value == _MASK32 and used + 8 <= len(body):
                    value = int.from_bytes(body[used:used + 8], "little")
                    used += 8
                out.append(value)
            return out
        at += 4 + length
    return list(values)


def _zip_members(source: SpooledSource, lineage: str, budget: Budget) -> Iterator[Member | Notice]:
    seen = _Seen()
    unpacked = bad_names = 0
    with source.open() as handle:
        try:
            at, end = _zip_directory(handle, source.size)
        except _Damaged as exc:
            yield Notice("extraction", "degraded", DAMAGED, str(exc))
            return
        handle.seek(at)
        while at < end:
            fixed = handle.read(_CENTRAL.size)
            if len(fixed) < _CENTRAL.size or fixed[:4] != b"PK\x01\x02":
                yield Notice("extraction", "degraded", DAMAGED, f"no directory entry at offset {at}")
                break
            (_, made, _, flags, method, dos_time, dos_date, crc, packed, size, name_len, extra_len, comment_len, _, _,
             attributes, where) = _CENTRAL.unpack(fixed)
            raw_name, extra = handle.read(name_len), handle.read(extra_len)
            if len(raw_name) < name_len or len(extra) < extra_len:
                yield Notice("extraction", "degraded", DAMAGED, f"directory entry at offset {at} is cut off")
                break
            handle.seek(comment_len, 1)
            at += _CENTRAL.size + name_len + extra_len + comment_len
            if not budget.take_member():
                yield Notice("archive_budget", "blocking", MEMBER_LIMIT, f"limit {budget.limits.members}")
                break
            # Names are UTF-8 when bit 11 says so and IBM code page 437 otherwise (APPNOTE appendix D).
            name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", "surrogateescape")
            mode = attributes >> 16 if made >> 8 == _UNIX else 0
            if name.endswith("/") or stat.S_ISDIR(mode):
                continue
            member = _name(lineage, name)
            if member is None:
                bad_names += 1
                continue
            size, packed, where = _zip64(extra, size, packed, where)
            if seen.again(member):
                yield Member(member, None, "blocked", COLLISION)
                continue
            if size > _SIZE_MAX:
                yield Member(member, None, "blocked", UNREADABLE)
            elif flags & 0x1:
                yield Member(member, size, "blocked", ENCRYPTED)
            elif stat.S_ISLNK(mode):
                yield Member(member, size, "blocked", LINK)
            elif stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                yield Member(member, size, "blocked", SPECIAL)
            elif method not in (_STORED, _DEFLATED):
                yield Member(member, size, "blocked", COMPRESSION)
            else:
                unpacked += size
                yield Member(member, size, where=(where, method, packed, crc), written=_zip_time(extra, dos_date, dos_time))
    yield from _closing(unpacked, source, bad_names, budget)


def _zip_time(extra: bytes, dos_date: int, dos_time: int) -> float | None:
    """A ZIP member's last write: the extended timestamp field (0x5455, APPNOTE 4.5.3 and Info-ZIP's extra field
    list, UTC seconds) when there is one, else the DOS date and time (local to the archiver, taken as UTC: it is
    only ever a bound for a year, with a day to spare)."""
    at = 0
    while at + 4 <= len(extra):
        tag, length = struct.unpack_from("<HH", extra, at)
        body = extra[at + 4:at + 4 + length]
        if tag == 0x5455 and len(body) >= 5 and body[0] & 1:
            return float(struct.unpack_from("<i", body, 1)[0])
        at += 4 + length
    year, month, day = 1980 + (dos_date >> 9), (dos_date >> 5) & 0xF, dos_date & 0x1F
    hour, minute, second = dos_time >> 11, (dos_time >> 5) & 0x3F, (dos_time & 0x1F) * 2
    try:
        import calendar
        return float(calendar.timegm((year, month, day, hour, minute, min(second, 59), 0, 0, 0))) if month and day else None
    except (ValueError, OverflowError):
        return None


def _unpack(handle: BinaryIO, method: int, packed: int, size: int, crc: int) -> Iterator[bytes]:
    """The content of a ZIP member whose data starts where ``handle`` stands. Checks size and CRC-32."""
    inflate = zlib.decompressobj(-zlib.MAX_WBITS) if method == _DEFLATED else None
    produced = check = 0
    data = b""
    while True:
        if not data and packed:
            data = handle.read(min(CHUNK, packed))
            if not data:
                raise Blocked(UNREADABLE, "the member's data ends early")
            packed -= len(data)
        if inflate is None:
            out, data = data, b""
        else:
            try:
                out = inflate.decompress(data, CHUNK)
            except zlib.error as exc:
                raise Blocked(UNREADABLE, "the member's data does not inflate") from exc
            data = inflate.unconsumed_tail
        if not out and not data and (not packed or (inflate is not None and inflate.eof)):
            break
        produced += len(out)
        if produced > size:
            raise Blocked(UNREADABLE, "the member unpacks to more than the archive declares")
        check = zlib.crc32(out, check)
        if out:
            yield out
    if produced != size or check != crc:
        raise Blocked(UNREADABLE, "size or checksum differs from what the archive declares")


def open_member(source: SpooledSource, member: Member, spool: Spool, budget: Budget,
                into: str | None = None) -> SpooledSource:
    """Unpack one ZIP member, or read one file of an image, into the spool. Raises ``Blocked``. ``into``: a
    ZIP member kept at that place of the staging folder (``Spool.staged``)."""
    if member.opener is not None and member.byte_size is not None:
        chunks = member.opener()
        try:
            return budget.spool(spool, _image_content(chunks, member.byte_size), member.byte_size)
        finally:
            chunks.close()  # type: ignore[attr-defined]
    if member.where is None or member.byte_size is None:
        raise ValueError("not a readable ZIP member")
    where, method, packed, crc = member.where
    with source.open() as handle:
        if where + _LOCAL.size > source.size:
            raise Blocked(UNREADABLE, "the member lies outside the archive")
        handle.seek(where)
        local = handle.read(_LOCAL.size)
        if len(local) < _LOCAL.size or local[:4] != b"PK\x03\x04":
            raise Blocked(UNREADABLE, "no member header where the directory points")
        name_len, extra_len = _LOCAL.unpack(local)[-2:]
        handle.seek(name_len + extra_len, 1)
        return budget.spool(spool, _unpack(handle, method, packed, member.byte_size, crc), member.byte_size, into)


# --- tar -------------------------------------------------------------------------------------------

_META_TYPES = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
               tarfile.SOLARIS_XHDTYPE)


class _CappedInfo(tarfile.TarInfo):
    """The header reader of tarfile, with two things added.

    tarfile reads a long-name or pax record into memory whole, whatever size its header declares,
    and a sparse map as long as the archive makes it; here these have a cap. And tarfile ends a pass
    the same quiet way for the end marker, for data that just stops and for a header that is not
    one; here the reason is kept (``stopped_by``).
    """

    @classmethod
    def fromtarfile(cls, archive: tarfile.TarFile) -> tarfile.TarInfo:
        try:
            return super().fromtarfile(archive)
        except tarfile.HeaderError as exc:
            archive.stopped_by = exc
            raise

    def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type not in _META_TYPES:
            archive.pending_meta = 0
            return super()._proc_member(archive)
        # tarfile reads the header that follows a metadata record while it still holds the record, so
        # records put one after another are all in memory until the member they lead to. The cap is
        # on that run as a whole, header blocks included (a run of empty records is a run too).
        weight = tarfile.BLOCKSIZE + self.size
        if self.type == tarfile.XGLTYPE:  # global headers add up over the archive: tarfile keeps their merged content
            archive.global_meta = getattr(archive, "global_meta", 0) + self.size
        elif self.type in (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE):
            # and gives every extended header a copy of it, which the run holds as well
            weight += getattr(archive, "global_meta", 0)
        spent = archive.pending_meta = getattr(archive, "pending_meta", 0) + weight
        if self.type == tarfile.XGLTYPE:
            spent = max(spent, archive.global_meta)
        if self.size < 0 or spent > HEADER_MAX:
            raise tarfile.HeaderError(f"metadata record of {self.size} bytes, {spent} with those before it")
        return super()._proc_member(archive)

    def _proc_sparse(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        # The map of an old GNU sparse member goes on in further blocks for as long as each block says
        # that one more follows. tarfile reads all of them into a list.
        return self._metered(archive, super()._proc_sparse, archive)

    def _proc_gnusparse_10(self, following: tarfile.TarInfo, pax_headers: dict, archive: tarfile.TarFile) -> None:
        # The map of a GNU sparse 1.0 member is a list of numbers in front of its data, as long as the
        # member says. tarfile reads all of it into a list.
        self._metered(archive, super()._proc_gnusparse_10, following, pax_headers, archive)

    @staticmethod
    def _metered(archive: tarfile.TarFile, read, *args):
        metered = _Metered(archive.fileobj)
        archive.fileobj = metered
        try:
            return read(*args)
        finally:
            archive.fileobj = metered.inner


class _Metered:
    """A stream that gives out at most ``HEADER_MAX`` bytes."""

    def __init__(self, inner: BinaryIO) -> None:
        self.inner = inner
        self.left = HEADER_MAX

    def read(self, size: int) -> bytes:
        self.left -= size
        if self.left < 0:
            raise tarfile.HeaderError("sparse map larger than a metadata record may be")
        return self.inner.read(size)

    def tell(self) -> int:
        return self.inner.tell()


def _tar_content(archive: tarfile.TarFile, info: tarfile.TarInfo) -> Iterator[bytes]:
    # Whatever tarfile raises while it reads bytes an attacker may have written is damage, not a bug of ours.
    try:
        handle = archive.extractfile(info)
        while chunk := handle.read(CHUNK):
            yield chunk
    except Exception as exc:
        raise Blocked(UNREADABLE, f"the archive is damaged inside this member: {exc}") from exc


ALONG_BYTES = 256 * 2**20   # of files read along with others, taken from one tar ahead of its members
ALONG_MEMBERS = 4096


@dataclass
class Along:
    """What ``tar_along`` read ahead of a tar's members: the copies by lineage in lower case, the
    lineages it had to pass over (past the limits, or unreadable), and whether it saw the tar to
    its end. A file that is in neither, of a tar seen whole, is not in the tar."""
    found: dict[str, SpooledSource] = field(default_factory=dict)
    missed: set[str] = field(default_factory=set)
    whole: bool = False


def tar_along(source: SpooledSource, lineage: str, wanted: Callable[[str], bool], spool: Spool,
              tick: Callable[[], None] | None = None, members: int | None = None) -> Along:
    """The members of a tar that some parser reads along with another file (``wanted`` says which, by
    their lineage): a hive's logs, a database's write-ahead log, /etc/hostname. A tar is read from
    the front, and the file beside one may come after it, so these are taken in a pass of their own
    before the members are read. A UAC collection is a tar: without this its time zone file names no
    machine.

    Within limits of its own (``ALONG_BYTES`` in all, ``ALONG_MEMBERS``), not the import's: what is
    taken here is read again as a member. What does not fit or cannot be read is named in ``missed``,
    and a damaged archive leaves ``whole`` false, so that the stream that wanted the file says it went
    without (the pass that reads the members says what is wrong with the archive). ``tick`` is called
    between members and may raise (a stop that was asked for): that goes up to the caller, and the
    copies made so far are removed (nobody else knows of them).

    ``members`` is how many members the import may still list (``Budget.members_left``): the pass
    stops there too, without having seen the tar to its end. It walked a tar of any number of members
    before, for as long as that took, where the pass that reads them stops at the limit."""
    out = Along()
    try:
        return _tar_along(out, source, lineage, wanted, spool, tick, members)
    except BaseException:
        for copy in out.found.values():
            copy.discard()
        out.found.clear()
        raise


def _tar_along(out: Along, source: SpooledSource, lineage: str, wanted: Callable[[str], bool], spool: Spool,
               tick: Callable[[], None] | None, members: int | None) -> Along:
    left = ALONG_BYTES
    with source.open() as handle:
        mode = "r|gz" if source.head(2) == b"\x1f\x8b" else "r|"
        try:
            archive = tarfile.open(fileobj=handle, mode=mode, encoding="utf-8", errors="surrogateescape",
                                   tarinfo=_CappedInfo)
        except Exception:  # noqa: BLE001  any failure of tarfile here is a damaged archive
            return out
        passed = 0
        while True:
            try:
                info = archive.next()
            except Exception:  # noqa: BLE001  damaged from here on: what came before is kept
                return out
            if info is None:
                # seen to its end only when the pass stopped at the end marker: tarfile ends the same
                # quiet way for data that just stops and for a header that is not one (``_CappedInfo``)
                out.whole = isinstance(getattr(archive, "stopped_by", None), tarfile.EOFHeaderError)
                return out
            archive.members.clear()
            if members is not None and passed >= members:
                return out      # as far as the import lists: ``whole`` stays false
            passed += 1
            if tick is not None and passed % 500 == 0:
                tick()
            if not info.isreg():
                continue
            member = _name(lineage, info.name)
            if member is None or member.lower() in out.found or not wanted(member):
                continue   # of two members of one name the first is the one that is read
            if len(out.found) >= ALONG_MEMBERS or not 0 <= info.size <= left:
                out.missed.add(member.lower())
                continue
            try:
                copy = spool.stream(_tar_content(archive, info), max_bytes=left)
            except Blocked:
                out.missed.add(member.lower())
                continue
            except (tarfile.TarError, EOFError, zlib.error):   # the content is damaged: nothing after it is known
                out.missed.add(member.lower())
                return out
            out.found[member.lower()] = copy
            left -= copy.size


def _tar_members(source: SpooledSource, lineage: str, spool: Spool, budget: Budget) -> Iterator[Member | Notice]:
    seen = _Seen()
    unpacked = bad_names = 0
    with source.open() as handle:
        mode = "r|gz" if source.head(2) == b"\x1f\x8b" else "r|"
        try:
            # Names are read as UTF-8 on every PC; bytes that are not UTF-8 stay as they are (escaped in the lineage).
            archive = tarfile.open(fileobj=handle, mode=mode, encoding="utf-8", errors="surrogateescape",
                                   tarinfo=_CappedInfo)
        except Exception as exc:  # the same goes for headers: any failure of tarfile here is a damaged archive
            yield Notice("extraction", "degraded", DAMAGED, str(exc))
            return
        while True:
            try:
                info = archive.next()
            except Exception as exc:
                yield Notice("extraction", "degraded", DAMAGED, str(exc))
                break
            if info is None:
                # A complete tar ends with a block of zeros. Anything else that ended the pass is worth telling:
                # members behind that point, if there were any, are not in the ledger.
                stop = getattr(archive, "stopped_by", None)
                if isinstance(stop, tarfile.InvalidHeaderError):
                    yield Notice("extraction", "degraded", DAMAGED, f"not a header at offset {archive.offset}")
                elif not isinstance(stop, tarfile.EOFHeaderError):
                    yield Notice("extraction", "degraded", TRUNCATED, "no end-of-archive marker")
                break
            archive.members.clear()  # tarfile before 3.13 remembers every member it has passed
            if not budget.take_member():
                yield Notice("archive_budget", "blocking", MEMBER_LIMIT, f"limit {budget.limits.members}")
                break
            if info.isdir():
                continue
            member = _name(lineage, info.name)
            if member is None:
                bad_names += 1
            elif seen.again(member):
                yield Member(member, None, "blocked", COLLISION)
            elif not 0 <= info.size <= _SIZE_MAX:
                yield Member(member, None, "blocked", UNREADABLE)
            elif info.issym() or info.islnk():
                yield Member(member, None, "blocked", LINK)
            elif not info.isreg():
                yield Member(member, None, "blocked", SPECIAL)
            else:
                unpacked += info.size
                try:
                    spooled = budget.spool(spool, _tar_content(archive, info), info.size)
                except Blocked as exc:
                    yield Member(member, info.size, "blocked", exc.reason)
                else:
                    yield Member(member, spooled.size, spooled=spooled, written=float(info.mtime) if info.mtime else None)
    yield from _closing(unpacked, source, bad_names, budget)


# --- gzip --------------------------------------------------------------------------------------------

_ESCAPED = re.compile(r"%u([0-9A-F]{4})|%([0-9A-F]{2})")


def _inner_name(lineage: str) -> str:
    """The name of what a ``.gz`` file holds: its own name without ``.gz``, as ``gzip -d`` names it.
    The lineage spells the name escaped (ids.member_lineage); the member name is given back unescaped."""
    name = lineage.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
    name = _ESCAPED.sub(lambda m: chr(int(m[1] or m[2], 16)), name)
    return name[:-3] if name.lower().endswith(".gz") and len(name) > 3 else name + ".out"


def _gzip_content(handle: BinaryIO, header: dict[str, float]) -> Iterator[bytes]:
    try:
        with gzip.GzipFile(fileobj=handle, mode="rb") as unpacked:
            while chunk := unpacked.read(CHUNK):
                if "mtime" not in header and unpacked.mtime:
                    header["mtime"] = float(unpacked.mtime)   # the first member's; 0 means none was kept
                yield chunk
    except (OSError, EOFError, zlib.error) as exc:   # cut short, not gzip past its header, a bad checksum
        raise Blocked(UNREADABLE, f"the gzip data is damaged: {exc}") from exc


def _gzip_members(source: SpooledSource, lineage: str, spool: Spool, budget: Budget) -> Iterator[Member | Notice]:
    member = _name(lineage, _inner_name(lineage))
    if member is None:
        yield from _closing(0, source, 1, budget)
        return
    if not budget.take_member():
        yield Notice("archive_budget", "blocking", MEMBER_LIMIT, f"limit {budget.limits.members}")
        return
    unpacked = 0
    header: dict[str, float] = {}
    with source.open() as handle:
        try:
            spooled = budget.spool(spool, _gzip_content(handle, header), 0)   # its size is known only once unpacked
        except Blocked as exc:
            yield Member(member, None, "blocked", exc.reason)
        else:
            unpacked = spooled.size
            yield Member(member, spooled.size, spooled=spooled, written=header.get("mtime"))
    yield from _closing(unpacked, source, 0, budget)


# --- disk images (F18) ------------------------------------------------------------------------------

def image_parts(name: str) -> Iterator[str]:
    """The names of the segments that follow a first segment (``x.E01``: ``x.E02`` ...; ``x.001``: ``x.002``
    ...), in order, to be looked up without regard to case."""
    return disk.part_names(name)


def image_parent(source: SpooledSource, name: str) -> str | None:
    """The file name of the parent of a differencing VHDX, to be looked for beside it; None for any other."""
    return disk.parent_name(source, name)


def _image_members(source: SpooledSource, lineage: str, budget: Budget,
                   parts: tuple[SpooledSource, ...], whole_disk: bool = False) -> Iterator[Member | Notice | None]:
    seen = _Seen()
    unpacked = bad_names = 0
    name = lineage.rsplit("!", 1)[-1].rsplit("/", 1)[-1]
    whole = SpooledSource(source.sha256, source.size + sum(p.size for p in parts))   # for the ratio: all segments
    for found in disk.walk(source, name, parts, whole=whole_disk):
        if found is None:
            yield None
            continue
        if isinstance(found, disk.Note):
            yield Notice("extraction", found.severity, found.reason, found.detail)
            continue
        if not budget.take_member():
            yield Notice("archive_budget", "blocking", MEMBER_LIMIT, f"limit {budget.limits.members}")
            break
        path = found.label if isinstance(found, disk.Unread) else found.path
        member = _name(lineage, path)
        if member is None:
            bad_names += 1
            continue
        if seen.again(member):
            yield Member(member, None, "blocked", COLLISION)
        elif isinstance(found, disk.Unread):
            yield Member(member, None, "blocked", found.reason)
        elif found.size > _SIZE_MAX:
            yield Member(member, None, "blocked", UNREADABLE)
        elif found.reason is not None or found.open is None:
            yield Member(member, found.size, "blocked", found.reason or UNREADABLE, written=found.written)
        else:
            unpacked += found.size
            yield Member(member, found.size, written=found.written, opener=found.open)
    yield from _closing(unpacked, whole, bad_names, budget)


def _image_content(chunks: Iterator[bytes], size: int) -> Iterator[bytes]:
    """The content of an image's file, as its file system gives it: exactly ``size`` bytes, or ``Blocked``."""
    produced = 0
    try:
        for piece in chunks:
            produced += len(piece)
            if produced > size:
                raise Blocked(UNREADABLE, "the file gives more bytes than its size")
            yield piece
    except disk.DiskError as exc:
        raise Blocked(UNREADABLE, f"{exc.reason}: {exc.detail}"[:200]) from exc
    except disk.DAMAGE as exc:
        raise Blocked(UNREADABLE, f"the file system does not hold: {exc}"[:200]) from exc
    if produced != size:
        raise Blocked(UNREADABLE, f"the file's runs give {produced} of its {size} bytes")


def member_head(member: Member, size: int) -> bytes:
    """The first ``size`` bytes of an image's file, without reading the rest. Raises ``Blocked``."""
    if member.opener is None:
        raise ValueError("not a file of an image")
    chunks = member.opener()
    out = b""
    try:
        for piece in _image_content(chunks, member.byte_size or 0):
            out += piece
            if len(out) >= size:
                break
    finally:
        chunks.close()  # type: ignore[attr-defined]
    return out[:size]


def hash_member(member: Member, budget: Budget, tick: Callable[[], None] | None = None) -> SpooledSource:
    """The identity of an image's file, read where it lies and not copied: its hashes and size, and no
    content (a ``SpooledSource`` with neither ``data`` nor ``path``). A file larger than a member may be is
    not read (``archive_budget``): the size is the image's to say, and a sparse file can say petabytes.
    ``tick`` is called now and then (a large file takes a while). Raises ``Blocked``."""
    if member.opener is None or member.byte_size is None:
        raise ValueError("not a file of an image")
    if member.byte_size > budget.limits.member_bytes:
        raise Blocked(BUDGET, f"member of {member.byte_size} bytes")
    sha256, sha1, size = hashlib.sha256(), hashlib.sha1(usedforsecurity=False), 0
    chunks = member.opener()
    try:
        for count, piece in enumerate(_image_content(chunks, member.byte_size)):
            sha256.update(piece)
            sha1.update(piece)
            size += len(piece)
            if tick is not None and count % 64 == 63:
                tick()
    finally:
        chunks.close()  # type: ignore[attr-defined]
    return SpooledSource(sha256.digest(), size, sha1=sha1.digest())
