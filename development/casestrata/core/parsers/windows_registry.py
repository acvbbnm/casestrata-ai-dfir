"""Windows registry hives, read with ``regipy`` (docs/spec/05_DESIGN_SPEC.md 6.1).

A record is one key: its path in the hive, the time it was last written (FILETIME as the hive holds
it), its values and how many subkeys it has. Keys are handed out parent first, in the order the hive
lists them. ``record_ref`` is ``key:<path>`` (a path seen before gets ``:<n>``; a path too long for a
reference is ``key#<sha1 of the path>``).

    hive          what the hive is, from its file name: system, software, sam, security, ntuser,
                  usrclass, amcache, default, components, bcd, other
    key           \\ControlSet001\\Control\\TimeZoneInformation (the hive's root is \\)
    last_write    FILETIME integer
    values        [{name, type, data}], data as regipy reads it: text, an integer, a list of text,
                  hex for binary; at most VALUES_MAX values and DATA_MAX characters each (values_cut)
    kind          key, or time_zone for the TimeZoneInformation key of the current control set
    host          the computer name, on every key of a SYSTEM hive that has one
    time_zone     on the time_zone key: TimeZoneKeyName (a Windows zone name)

What is kept as the raw record is the JSON of those fields: regipy does not hand out the cell bytes.

A hive whose two sequence numbers differ was not written back in full (it is "dirty"): the rest of
what was written is in its transaction logs. The engine hands the logs over when they are next to
the hive (``companions``: <name>.LOG1, <name>.LOG2) and they are applied to a copy before reading:

    transaction_logs_applied   info, with how many pages came from the logs
    dirty_hive                 degraded: dirty, and no log was there to apply
    transaction_log_unreadable degraded: a log could not be applied; the hive is read as it is
    subkeys_unreadable         the subkey list of a key could not be read (lost 1, degraded)
    values_unreadable          the values of a key could not be read in full (degraded; the key is kept)
    key_loop                   a subkey list leads back to a key already read (degraded)
    too_deep                   keys below DEPTH_MAX are not read (lost 1, degraded)

A transaction log is a stream of its own as well. It is claimed here so that it is not taken for
something unknown, and it gives no records (``transaction_log``, info): what it holds is in the
events of its hive.
"""
from __future__ import annotations

import hashlib
import logging
import os
import shutil
import tempfile
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord
from casestrata.core.parsers.registry_artifacts import SCOPES, SINGLE_KEYS, SYSTEM_AT_ROOT, Interpreter

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

MAGIC = b"regf"
LOG_ENDINGS = (".log", ".log1", ".log2")
LOGS = ("LOG1", "LOG2")
DEPTH_MAX = 512          # the deepest a key can be in Windows
VALUES_MAX = 256
DATA_MAX = 2048
REF_PATH_MAX = 480       # characters of a path kept as it is in record_ref (frames.REF_MAX is 512)
HIVES = {"system": "system", "software": "software", "sam": "sam", "security": "security",
         "ntuser.dat": "ntuser", "usrclass.dat": "usrclass", "amcache.hve": "amcache", "default": "default",
         "components": "components", "bcd": "bcd"}
COUNT_MAX = 2**63 - 1
RAW_VALUES_MAX = 65536   # values of one key handed to the interpreter whole (a key holds far fewer)
FULL = "CASESTRATA_REGISTRY_FULL"   # set to 1 where the engine runs: every key of every hive is a record


def is_log(name: str) -> bool:
    return name.lower().endswith(LOG_ENDINGS)


def hive_kind(name: str) -> str:
    return HIVES.get(name.lower(), "other")


def _data(value: Any) -> Any:
    """A value's data in JSON terms, cut to DATA_MAX characters."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if -COUNT_MAX - 1 <= value <= COUNT_MAX else str(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:DATA_MAX // 2]).hex()
    if isinstance(value, list):
        return [_data(x) for x in value[:VALUES_MAX]]
    if value is None:
        return None
    return str(value)[:DATA_MAX]


def _ref(path: str, seen: dict[str, int]) -> str:
    return _claim(f"key:{path}" if len(path) <= REF_PATH_MAX else f"key#{hashlib.sha1(path.encode('utf-8')).hexdigest()}",
                  seen)


def _claim(base: str, seen: dict[str, int]) -> str:
    """``base``, or ``base:<n>`` when it was given before. Key refs and the refs of what a key means
    (``<key ref>#<n>``) share ``seen``: a key named ``Run#1`` beside ``Run`` must not take the ref of Run's
    first meaning, or the hive's records would clash and the stream fail."""
    count = seen.get(base, 0)
    seen[base] = count + 1
    return base if count == 0 else f"{base}:{count}"


class RegistryParser:
    name = "registry"
    path_bound = "name"   # reads the name of its file: the same bytes under another name are other records
    version = "4"   # 2: what the values mean (registry_artifacts: ShimCache, BAM, UserAssist, Amcache, ...);
                    # 3: host identity, remote access, Defender, more persistence and user activity (F10);
                    # 4: a SYSTEM or SOFTWARE hive is read where its meaning is, not key by key
    artifacts = ("registry",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        if head[:4] != MAGIC or len(head) < 512:
            return 0.0
        return 0.9 if is_log(name) else 0.95

    def companions(self, name: str) -> dict[str, str]:
        return {} if is_log(name) else {label: f"{name}.{label}" for label in LOGS}

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        """The fields of a record again: its raw record is their JSON (renormalize)."""
        try:
            value = orjson.loads(raw)
        except orjson.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        if is_log(ctx.name):
            yield ParseIssue("transaction_log", severity="info")
            return
        from regipy.registry import RegistryHive  # the wheel is imported where it is used

        logging.getLogger("regipy").setLevel(logging.CRITICAL)  # it logs every odd cell; issues say what matters
        folder = tempfile.mkdtemp(prefix="cs-hive-")
        try:
            path = _on_disk(src, folder, "hive")
            hive = RegistryHive(path)
            if hive.header.primary_sequence_num != hive.header.secondary_sequence_num:
                restored, issues = _apply_logs(path, ctx, folder)
                yield from issues
                if restored is not None:
                    hive = RegistryHive(restored)
            yield from _walk(hive, hive_kind(ctx.name), whole=os.environ.get(FULL) == "1")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


def _on_disk(src: SpooledSource, folder: str, name: str) -> str:
    """A path to the content: the spool file, or a copy of what is in memory (regipy opens paths)."""
    if src.path is not None:
        return src.path
    path = os.path.join(folder, name)
    with open(path, "wb") as out:
        out.write(src.data or b"")
    return path


def _apply_logs(path: str, ctx: ParseContext, folder: str) -> tuple[str | None, list[ParseIssue]]:
    logs = [ctx.companions[label] for label in LOGS if label in ctx.companions]
    if not logs:
        return None, [ParseIssue("dirty_hive", severity="degraded")]
    from regipy.recovery import apply_transaction_logs

    paths = [_on_disk(log, folder, f"log{i}") for i, log in enumerate(logs)]
    restored = os.path.join(folder, "restored")
    try:
        _, pages = apply_transaction_logs(path, paths[0], paths[1] if len(paths) > 1 else None, restored)
    except Exception as exc:  # bytes an attacker may have written: any failure is a log that did not apply
        return None, [ParseIssue("transaction_log_unreadable", severity="degraded", sample=str(exc)[:200])]
    return restored, [ParseIssue("transaction_logs_applied", severity="info", sample=f"{pages} pages")]


def _value_of(hive: Any, path: str, name: str) -> Any:
    try:
        key = hive.get_key(path)
        for value in key.iter_values(as_json=True):
            if value.name.lower() == name.lower():
                return value.value
    except Exception:
        return None
    return None


def _system(hive: Any) -> tuple[str | None, str | None]:
    """The current control set's path and the computer name, in a SYSTEM hive."""
    current = _value_of(hive, "\\Select", "Current")
    if not isinstance(current, int) or not 0 < current < 1000:
        return None, None
    control = f"\\ControlSet{current:03d}"
    name = _value_of(hive, f"{control}\\Control\\ComputerName\\ComputerName", "ComputerName")
    name = name.strip("\x00 ").strip() if isinstance(name, str) else None
    return control, name or None


def _child(nk: Any, name: str, unread: list[Exception] | None = None) -> Any:
    """The subkey of ``nk`` with this name (lower case), or None. A subkey list that does not read is no proof
    that there is no such key: what went wrong is put in ``unread`` (patch 9), and None is still given."""
    if not nk.subkey_count:
        return None
    try:
        for child in nk.iter_subkeys():
            if hasattr(child, "header") and child.name.lower() == name:
                return child
    except Exception as exc:   # a subkey list that does not read: what is below is not reached
        if unread is not None:
            unread.append(exc)
        return None
    return None


def _starts(hive: Any, kind: str, control: str | None,
            unread: dict[str, tuple[Any, Exception]] | None = None) -> list[tuple[Any, str, int, bool]] | None:
    """Where a SYSTEM or SOFTWARE hive is read: (key, its path, its depth, whether what is below it is
    read too) for each scope the hive has. None for a hive that is read whole. ``unread``: the keys on the way
    whose subkey list did not read, by their path, with the key and what went wrong (each said once)."""
    if kind not in SCOPES or (kind == "system" and not control):
        return None
    base = control.lower() if kind == "system" else ""
    wanted = [(base + scope, True) for scope in SCOPES[kind]]
    wanted += [(key, False) for key in SINGLE_KEYS.get(kind, ())]
    wanted += [(key, True) for key in (SYSTEM_AT_ROOT if kind == "system" else ())]
    found: dict[str, tuple[Any, str]] = {"": (hive.root, "")}     # lower-case path -> (key, the path as the hive spells it)

    def reach(low: str) -> tuple[Any, str] | None:
        if low in found:
            return found[low]
        parent, _, name = low.rpartition("\\")
        above = reach(parent)
        failed: list[Exception] = []
        child = _child(above[0], name, failed) if above else None
        if failed and unread is not None and above is not None:
            unread.setdefault(above[1] or "\\", (above[0], failed[0]))
        found[low] = (child, f"{above[1]}\\{child.name}") if child is not None else None   # type: ignore[assignment]
        return found[low]

    starts = []
    for low, below in sorted(wanted, reverse=True):          # the stack gives them back in path order
        got = reach(low)
        if got is not None:
            starts.append((got[0], got[1], got[1].count("\\"), below))
    return starts


def _walk(hive: Any, kind: str, whole: bool = False) -> Iterator[RawRecord | ParseIssue]:
    control, host = _system(hive) if kind == "system" else (None, None)
    zone_key = f"{control}\\Control\\TimeZoneInformation".lower() if control else None
    seen_refs: dict[str, int] = {}
    seen_keys: set[tuple[int, str, int]] = set()
    meaning = Interpreter(kind, control)
    unread: dict[str, tuple[Any, Exception]] = {}
    starts = None if whole else _starts(hive, kind, control, unread)
    if starts is None:
        stack: list[tuple[Any, str, int, bool]] = [(hive.root, "\\", 0, True)]
    else:
        # Said once, so that a search that finds nothing in this hive is not read as "it is not there".
        yield ParseIssue("registry_scope", severity="info",
                         sample=f"{len(starts)} subtrees read; the keys outside them are not (set {FULL}=1 for every key)")
        # A key on the way to a subtree whose subkey list did not read: the subtree may be there, unread. Said as
        # a list that does not read is said when walking (patch 9: it was taken for a key that is not there).
        for path, (nk, exc) in sorted(unread.items()):
            yield ParseIssue("subkeys_unreadable", path, lost=max(1, int(nk.subkey_count or 0)),
                             sample=str(exc)[:200])
        stack = starts
    while stack:
        nk, path, depth, below = stack.pop()
        ref = _ref(path, seen_refs)
        values: list[dict[str, Any]] = []
        whole: list[tuple[str, str, Any]] = []   # what the interpreter reads: every value, not cut
        cut = False
        if nk.values_count:
            try:
                # Not trimmed by regipy, which would cut text at 256 characters without a word: cut here
                # to DATA_MAX, and say so.
                for value in nk.iter_values(as_json=True, trim_values=False):
                    if len(whole) < RAW_VALUES_MAX:
                        whole.append((str(value.name), str(value.value_type), value.value))
                    if len(values) == VALUES_MAX:
                        cut = True
                        continue
                    data = value.value
                    cut = cut or (isinstance(data, str) and len(data) > DATA_MAX) \
                        or (isinstance(data, (bytes, bytearray)) and len(data) > DATA_MAX // 2) \
                        or (isinstance(data, list) and len(data) > VALUES_MAX)
                    values.append({"name": str(value.name), "type": str(value.value_type), "data": _data(data)})
            except Exception as exc:
                yield ParseIssue("values_unreadable", ref, sample=str(exc)[:200])
        fields: dict[str, Any] = {"hive": kind, "key": path, "last_write": int(nk.header.last_modified),
                                  "values": values, "value_count": int(nk.values_count),
                                  "subkey_count": int(nk.subkey_count), "kind": "key"}
        if cut:
            fields["values_cut"] = True
        if host:
            fields["host"] = host
        if zone_key is not None and path.lower() == zone_key:
            zone = next((v["data"] for v in values if v["name"].lower() == "timezonekeyname"
                         and isinstance(v["data"], str)), None)
            if zone and zone.strip("\x00 "):
                fields["kind"] = "time_zone"
                fields["time_zone"] = zone.strip("\x00 ")
        yield RawRecord(ref, fields, orjson.dumps(fields))
        made = 0
        for out in meaning.key(path, fields["last_write"], whole):
            if isinstance(out, ParseIssue):
                yield out
                continue
            what, found = out
            made += 1
            found = {"hive": kind, "key": path, "kind": what, "last_write": fields["last_write"], **found}
            if host:
                found["host"] = host
            yield RawRecord(_claim(f"{ref}#{made}", seen_refs), found, orjson.dumps(found))
        if not nk.subkey_count or not below:
            continue
        if depth + 1 > DEPTH_MAX:
            yield ParseIssue("too_deep", ref, lost=1)
            continue
        children = []
        try:
            for child in nk.iter_subkeys():
                if not hasattr(child, "header"):  # a leaf index record, not a key
                    continue
                children.append(child)
        except Exception as exc:
            yield ParseIssue("subkeys_unreadable", ref, lost=max(1, nk.subkey_count - len(children)),
                             sample=str(exc)[:200])
        else:
            # regipy passes over a list of an unknown kind without a word: the count tells
            if len(children) < nk.subkey_count:
                yield ParseIssue("subkeys_unreadable", ref, lost=nk.subkey_count - len(children),
                                 sample=f"{len(children)} of {nk.subkey_count} subkeys")
        prefix = "" if path == "\\" else path
        for child in reversed(children):
            identity = (int(child.header.parent_key_offset), child.name.lower(), int(child.header.last_modified))
            # The same name under the same parent cell with the same time: in a sound hive that is one
            # key met twice, which is a subkey list that loops.
            if identity in seen_keys:
                yield ParseIssue("key_loop", ref)
                continue
            seen_keys.add(identity)
            stack.append((child, f"{prefix}\\{child.name}", depth + 1, True))
