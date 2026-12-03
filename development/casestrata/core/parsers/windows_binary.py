"""Binary Windows artifacts of Phase F11, each from its public description (13.3):

    job               a Windows XP and 2003 scheduled task (``Tasks\\*.job``, [MS-TSCH] 2.4.1): the fixed-length
                      section (status, exit code, last run time as a local SYSTEMTIME), then the application,
                      its parameters, working folder, author, comment and the triggers
    evt               a Windows XP and 2003 event log (``*.evt``): ``EVENTLOGRECORD`` structures (Microsoft
                      Learn), found by their ``LfLe`` signature since the file is circular, each checked by
                      the length it carries at both ends. Insertion strings are ``s0``, ``s1`` ...
    ntfs_boot         an NTFS volume's ``$Boot``: the boot sector's volume serial number (what a shortcut's
                      DriveSerialNumber and ``vol`` show is its low 32 bits) and cluster size
    defender_history  a Microsoft Defender DetectionHistory file: its layout has no public description, so the
                      threat name, the resources it named (``file:_``, ``regkey:_`` ...) and the user's SID are
                      carved from its UTF-16 text (``partial_interpretation``, info)
"""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.windows_more import _Whole, _whole

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

JOB_STATUS = {0x41300: "ready", 0x41301: "running", 0x41302: "disabled", 0x41303: "has_not_run", 0x41304: "no_more_runs",
              0x41305: "not_scheduled", 0x41306: "terminated", 0x41307: "no_valid_triggers"}
TRIGGERS = {0: "once", 1: "daily", 2: "weekly", 3: "monthly_date", 4: "monthly_dow", 5: "on_idle", 6: "at_system_start",
            7: "at_logon"}


def _systemtime(data: bytes, at: int) -> str | None:
    year, month, _dow, day, hour, minute, second, ms = struct.unpack_from("<8H", data, at)
    if not (1601 <= year <= 9999 and 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 62):
        return None
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{ms:03d}"


class JobParser(_Whole):
    name = "job"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("job",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if name.lower().endswith(".job") and len(head) >= 70 and struct.unpack_from("<H", head, 2)[0] == 1 else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        data = _whole(src, 1 << 20)
        if len(data) > 1 << 20:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {1 << 20} bytes")
            data = data[:1 << 20]
        try:
            fields = self._fields(data, ctx)
        except (struct.error, ValueError) as exc:
            yield ParseIssue("not_a_job_file", "file:0", lost=1, sample=str(exc)[:80])
            return
        yield RawRecord("file:0", fields, data)

    @staticmethod
    def _fields(data: bytes, ctx: ParseContext) -> dict[str, Any]:
        exit_code, status, flags = struct.unpack_from("<III", data, 40)
        at = 70                                          # after the fixed section and the running instance count

        def text() -> str:
            nonlocal at
            count = struct.unpack_from("<H", data, at)[0]
            at += 2
            value = data[at:at + 2 * count].decode("utf-16-le", "replace").rstrip("\x00")
            at += 2 * count
            return value
        app, parameters, folder, author, comment = text(), text(), text(), text(), text()
        for _ in range(2):                                # user data and reserved data: sized blobs
            at += 2 + struct.unpack_from("<H", data, at)[0]
        count = struct.unpack_from("<H", data, at)[0]
        at += 2
        triggers = []
        for _ in range(min(count, 64)):
            if at + 48 > len(data):
                break
            by, bm, bd = struct.unpack_from("<3H", data, at + 4)
            hour, minute = struct.unpack_from("<2H", data, at + 16)
            kind = struct.unpack_from("<I", data, at + 32)[0]
            triggers.append(f"{TRIGGERS.get(kind, kind)} {by:04d}-{bm:02d}-{bd:02d} {hour:02d}:{minute:02d}")
            at += 48
        fields = {"kind": "job", "name": ctx.name, "app": app or None, "parameters": parameters or None,
                  "working_dir": folder or None, "author": author or None, "comment": comment or None,
                  "last_run": _systemtime(data, 52), "status": JOB_STATUS.get(status, hex(status)), "exit_code": exit_code,
                  "triggers": "; ".join(triggers) or None, "command": " ".join(p for p in (app, parameters) if p) or None}
        return {k: v for k, v in fields.items() if v is not None}


EVT_CHANNELS = {"secevent.evt": "Security", "sysevent.evt": "System", "appevent.evt": "Application"}


def sid_text(raw: bytes) -> str | None:
    if len(raw) < 8 or raw[0] != 1 or len(raw) < 8 + 4 * raw[1]:
        return None
    subs = struct.unpack_from(f"<{raw[1]}I", raw, 8)
    return "S-1-" + "-".join([str(int.from_bytes(raw[2:8], "big")), *map(str, subs)])


class EvtParser(_Whole):
    name = "evt"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "1"
    artifacts = ("evt",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.9 if len(head) >= 48 and head[4:8] == b"LfLe" and struct.unpack_from("<I", head, 0)[0] == 0x30 else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        return self._record(raw, 0, ctx)

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        data = _whole(src, 512 * 2**20)
        if len(data) > 512 * 2**20:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {512 * 2**20} bytes")
            data = data[:512 * 2**20]
        seen = 0
        for hit in re.finditer(b"LfLe", data):
            start = hit.start() - 4
            if start <= 0:
                continue                                 # the file header
            fields = self._record(data, start, ctx)
            if fields is None:
                continue
            length = struct.unpack_from("<I", data, start)[0]
            seen += 1
            yield RawRecord(f"off:{start}", fields, data[start:start + length])
        if not seen:
            yield ParseIssue("no_event_records", "file:0", severity="info")

    @staticmethod
    def _record(data: bytes, start: int, ctx: ParseContext) -> dict[str, Any] | None:
        if start < 0 or start + 0x38 > len(data):
            return None
        length = struct.unpack_from("<I", data, start)[0]
        if not 0x38 <= length <= 0x10000 or start + length > len(data) or \
                struct.unpack_from("<I", data, start + length - 4)[0] != length:
            return None
        (number, generated, written, event_id, event_type, strings, category, _flags, _closing, string_at, sid_len,
         sid_at, data_len, data_at) = struct.unpack_from("<IIIIHHHHIIIIII", data, start + 8)
        body = data[start:start + length]
        names = body[0x38:].decode("utf-16-le", "replace").split("\x00")
        source, computer = (names + ["", ""])[:2]
        texts = body[string_at:data_at if data_at > string_at else length - 4].decode("utf-16-le", "replace").split("\x00")
        texts = texts[:strings]
        fields: dict[str, Any] = {"kind": "record", "record": number, "generated": generated, "written": written,
                                  "event_id": event_id & 0xFFFF, "event_type": event_type, "category": category,
                                  "source": source, "computer": computer,
                                  "channel": EVT_CHANNELS.get(ctx.name.lower(), ctx.name.rsplit(".", 1)[0]),
                                  "sid": sid_text(body[sid_at:sid_at + sid_len]) if sid_len else None}
        for i, value in enumerate(texts):
            fields[f"s{i}"] = value
        return {k: v for k, v in fields.items() if v not in (None, "")}


class BootParser(_Whole):
    name = "ntfs_boot"
    version = "1"
    artifacts = ("ntfs_boot",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.95 if name.lower() == "$boot" and head[3:11] == b"NTFS    " else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        data = _whole(src, 1 << 16)
        if len(data) > 1 << 16:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {1 << 16} bytes")
            data = data[:1 << 16]
        if data[3:11] != b"NTFS    " or len(data) < 512:
            yield ParseIssue("not_an_ntfs_boot_sector", "file:0", lost=1)
            return
        per_sector, per_cluster = struct.unpack_from("<HB", data, 11)
        serial = struct.unpack_from("<Q", data, 72)[0]
        low = serial & 0xFFFFFFFF
        yield RawRecord("file:0", {"kind": "volume", "serial": f"{serial:016X}",
                                   "volume_serial": f"{low >> 16:04X}-{low & 0xFFFF:04X}",
                                   "cluster_size": per_sector * per_cluster,
                                   "total_sectors": struct.unpack_from("<Q", data, 40)[0]}, data[:512])


_THREAT = re.compile(r"[A-Za-z]+:[A-Za-z0-9]+/[A-Za-z0-9._!#-]+")
_RESOURCE = re.compile(r"(?:file|regkey|regkeyvalue|process|containerfile|service|startup|behavior|amsi_script):_\S+")
_SID = re.compile(r"S-1-5-\d+(?:-\d+){1,6}")


def utf16_strings(data: bytes, least: int = 4) -> list[str]:
    return [m.group().decode("utf-16-le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % least, data)]


class DefenderHistoryParser(_Whole):
    name = "defender_history"
    version = "1"
    artifacts = ("defender_history",)

    def sniff(self, head: bytes, name: str) -> float:
        return 0.0

    def sniff_path(self, head: bytes, path: str) -> float:
        return 0.9 if "/windows defender/scans/history/service/detectionhistory/" in path else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        data = _whole(src, 16 * 2**20)
        if len(data) > 16 * 2**20:   # past what is read whole: said, and only that much is read
            yield ParseIssue("file_too_large", "file:0", lost=1, sample=f"more than {16 * 2**20} bytes")
            data = data[:16 * 2**20]
        strings = utf16_strings(data)
        threat = next((s for s in strings if _THREAT.fullmatch(s)), None)
        resources = [s for s in strings if _RESOURCE.match(s)]
        sid = next((m.group() for s in strings for m in [_SID.search(s)] if m), None)
        yield ParseIssue("partial_interpretation", "file:0", severity="info", sample="carved from the file's text")
        if threat is None and not resources:
            yield ParseIssue("no_detection_found", "file:0", lost=1)
            return
        fields = {"kind": "detection", "threat": threat, "resource": resources[0].split(":_", 1)[1] if resources else None,
                  "resources": "; ".join(resources) or None, "sid": sid}
        yield RawRecord("file:0", {k: v for k, v in fields.items() if v}, data[:65536])
