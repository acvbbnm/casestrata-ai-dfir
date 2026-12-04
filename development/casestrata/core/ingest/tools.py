"""External tools, run on a copy of the evidence when a person asks for it (decision record 006; hardening
Phase 3-2, track B).

CaseStrata reads evidence itself and ships no other project's program. Where a person has such a
program (Hayabusa, Eric Zimmerman's tools, Plaso) and names where it is, an adapter here runs it on
a copy of one stream and what it writes is ingested as a stream of its own:

    * the program is the one a person named: ``CASESTRATA_TOOL_<NAME>`` holds its path. No path comes
      from a job, from the AI or from the evidence, and none is searched for
    * it is started without a shell, with the arguments of its adapter and nothing from the evidence
      in them but two paths this module made
    * it reads a copy in a work folder of the case, never the original, and writes there
    * its output is a stream whose parent is the stream it read and whose origin is ``tool_output``:
      it gives leads and "present", and never "absent" (the triggers of ``unit_streams``)
    * every run is a row of ``external_tool_runs``: the program's hash and what it says its version
      is, the arguments, the hashes of what went in and what came out, the exit code
    * it is given little of the engine's environment (``environment``): what a program needs to start,
      and none of what the engine was told in confidence (the MCP token, a person's cloud keys)
    * it runs under a memory limit, as a worker does; what it prints is read as it comes and only
      the end of it is kept; and while it runs the engine is heard from and can be asked to stop
      (``tick``), which ends the program and whatever it started
    * what is taken as its output is a regular file with one name in the run's work folder
      (``open_output``): a link there, or a second name of another file (a hard link), would have
      the engine read a file of the PC into the case as evidence

The argument lists are those the tools' own documentation gives for one file in, one file out. A
tool of another version may want others: ``CASESTRATA_TOOL_<NAME>_ARGS`` (a JSON list with the same
placeholders) replaces the list of a one-step adapter. None of the tools was run when this was
written (none is shipped, and none was on the machine): the tests run a stand-in.

Isolation (Sprint 2A). A run is ``process_only`` by default: the program runs as a process of the PC
under a memory limit, with the little environment above, and nothing more keeps it from the network
or the disk. A person who has Docker may ask for ``docker`` (``casestrata tool --sandbox docker``, or
``CASESTRATA_TOOL_SANDBOX=docker`` for every run): the program is then the one in the image the person
named (``CASESTRATA_TOOL_<ADAPTER>_IMAGE``), started by the Docker client the person named
(``CASESTRATA_TOOL_DOCKER``, a whole path as for any program) as::

    docker run --rm --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges
               --pids-limit=256 --memory=2g --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m
               --name casestrata-<run>-<n> -v <work>/in:/in:ro -v <work>/out:/out
               --entrypoint <program> <image> <arguments>

(the container that asks the program its version has a name too, and is removed when it does not end).

It sees the copy read-only and writes only into the run's own folder, with no network. Docker that is
not set, or an image Docker does not have, is an error said before anything is read: never a run
without the isolation that was asked for. The run's row says which it was (``args_json`` ``sandbox``:
``process_only`` or ``container_ro_netnone``, and the image with its ID).

Sprint 2B adds two adapters and what they need:

    * ``vol3`` (Volatility 3) on a memory image: a stream no parser reads (``unsupported``) that the
      artifact table holds as a memory image. One run is a run of each plugin (``PLUGINS``, or the
      person's ``CASESTRATA_TOOL_VOL3_PLUGINS``), each printing its JSON; a plugin that fails (another OS,
      a damaged image) is said in the log and the others are kept. What they printed is put together as
      one file of JSON lines, each row with its plugin (``__plugin``), which ``VolatilityParser`` reads
    * ``yara`` on any original stream, with the rules a person named (``CASESTRATA_YARA_RULES``: a rule
      file, or a folder whose ``.yar``/``.yara`` files are all given), held to the same rules as a
      program's path. In a container they are mounted read-only at ``/rules``. No match is a run that
      found nothing (``empty_ok``), not a failure

Sprint 3 adds four, three of them programs that write files rather than one output:

    * ``tshark_objects`` (tshark again) on a capture: the files it carried over HTTP, SMB and IMF
      (``--export-objects``), a run of each protocol
    * ``7z`` (7-Zip) on a .7z or .rar the engine does not open itself (blocked, ``unsupported_archive``),
      extracted with an empty password: an encrypted archive fails and is said, never asked for
    * ``readpst`` (libpst) on an Outlook PST or OST: each folder an mbox file, read as mail
    * ``capa`` on any original stream: the capabilities its rules find, as its JSON document

What the three write is looked at while they run (``EXTRACT_BYTES`` and the engine's spool budget, at most
``WATCH_ENTRIES`` entries: past either, they are stopped) and, once they ended, described by the engine
(``COLLECTORS``): each file's name, size, SHA-256 and kind by its first bytes, never by its name. A link, a
junction or a second name of another file among them is refused and said, never opened. The files 7-Zip and
tshark cut out are not taken as evidence and go with the run's folder: the description is the output, ingested
as a tool's output. The mailboxes readpst wrote are put one after the other as its output (``_mailboxes``).

A path a person names (a program, the rules, Docker) is a whole local path on no network drive, and is itself
no link or junction; a junction above it is followed to where it is (``local_path.checked``). Which streams an adapter may be run on is one rule
(``fits``), asked by the command line, the viewer and the MCP server when a run is asked for, and by the
engine again before it runs.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

import orjson

from casestrata.core import local_path
from casestrata.core.errors import CaseStrataError
from casestrata.core.ingest import supervisor

ENV = "CASESTRATA_TOOL_"
RULES_ENV = "CASESTRATA_YARA_RULES"   # the YARA rules a person named: a file, or a folder of them
RULE_SUFFIXES = (".yar", ".yara")
RULES_MAX = 2000                      # rule files of a folder: more is an error, not a cut
PLUGIN_NAME = re.compile(r"[a-z0-9]+(?:\.[A-Za-z0-9_]+){1,4}")
PLUGINS_MAX = 20
PLUGIN_OUTPUT_MAX = 256 * 2**20       # what one plugin may print (VolatilityParser reads as much of a file)
TIMEOUT_S = 3600.0
OUTPUT_TAIL = 2000          # characters of what the program printed that are kept for the job's log
PLACEHOLDERS = ("{input}", "{output}", "{outdir}", "{work}")
MEMORY = 4 * 2**30          # bytes one process of a tool may take (twice a worker's: these read whole files)
POLL = 0.25                 # seconds between two looks at a running program (and two calls of ``tick``)
VERSION_SECONDS = 30.0
VERSION_HEAD = 64 * 1024     # bytes of what a program prints for its version that are read: its first line is in them
EXIT_WAIT = 10.0
# Why what is at the place of the output is not taken (``Refused.reason``, said in the job's log)
LINK = "tool_output_link"              # a symbolic link, a junction, another reparse point
HARD_LINK = "tool_output_hard_link"    # the file has another name: it need not be one the program wrote
OUTSIDE = "tool_output_outside"        # the path leads out of the run's work folder
SPECIAL = "tool_output_special"        # no regular file
CHANGED = "tool_output_changed"        # another file was there when it was opened
# What a program is given of the engine's environment, by name (in any case): where the system and
# the person's own folders are, and what a .NET or Python program reads to find its runtime. Nothing
# else: not what CaseStrata itself was told (CASESTRATA_*), and not a key that happens to be set.
PASSED = frozenset({
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432", "ALLUSERSPROFILE", "PUBLIC",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "OS", "USERNAME", "USERDOMAIN",
    "COMPUTERNAME", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "LD_LIBRARY_PATH",
    "DOTNET_ROOT", "DOTNET_ROOT(X86)"})
# What the Docker client is given besides (where its daemon and settings are). None of it reaches the container.
DOCKER_PASSED = frozenset({"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"})

SANDBOX_ENV = ENV + "SANDBOX"         # process_only (the default) or docker, for every run
PROCESS_ONLY = "process_only"
DOCKER = "docker"
SANDBOXES = (PROCESS_ONLY, DOCKER)
CONTAINER = "container_ro_netnone"    # how a docker run is written down: read-only copy, no network
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}")
_IMAGE_ID = re.compile(r"sha256:([0-9a-f]{64})")
# /tmp is the one place the container writes besides /out: small, and nothing written there is run
DOCKER_RUN = ("run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
              "--pids-limit=256", "--memory=2g", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m")

# tshark: the frames that say something of their own, each a row of fields. -n: no name is looked up (no
# DNS query leaves the PC while evidence is read). DNS queries and answers, HTTP requests and responses,
# the TLS client hello and the server's certificate, SMB file names, and the first frame of a TCP
# conversation, which stands for it: no byte counts or durations of a conversation (``-z conv`` is a
# report, not rows). With ``occurrence=f`` a field that repeats in a frame gives its first value (one
# answer of a DNS reply).
TSHARK_FIELDS = (
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "udp.srcport", "tcp.dstport",
    "udp.dstport", "tcp.stream", "frame.len", "dns.qry.name", "dns.flags.response", "dns.a", "dns.aaaa",
    "dns.cname", "http.request.method", "http.host", "http.request.uri", "http.response.code", "http.user_agent",
    "tls.handshake.type", "tls.handshake.extensions_server_name", "x509ce.dNSName", "smb2.cmd", "smb2.filename",
    "smb.file")
TSHARK_FILTER = ("dns || http.request || http.response || tls.handshake.type == 1 || "
                 "tls.handshake.type == 11 || smb2.filename || smb.file || (tcp.flags.syn == 1 && tcp.flags.ack == 0)")

# Sprint 3: what programs that write files (tshark --export-objects, 7z x, readpst) may leave, and what is kept of it.
# The files are the evidence's bytes as another program cut them out: never run, never taken as evidence of their
# own (a member of an archive would be an original), and gone with the run's folder. What is kept is what each was.
EXTRACT_BYTES = 8 * 2**30     # what they may write in all (and at most what the engine's budget leaves, ``run``)
OBJECTS_MAX = 500             # files of a capture described (tshark_objects)
MEMBERS_MAX = 10_000          # files of an archive described (7z)
WATCH_ENTRIES = 100_000       # files and folders written while a program runs: past it, it is stopped
WATCH_EVERY = 2.0             # seconds between two looks at what it wrote
WATCH_ERRORS_MAX = 100        # of what a look could not see, the entries kept and said with the run (patch 9-3)
WATCH_UNLISTABLE_MAX = 2      # looks in a row with a folder it could not list: the programs are stopped
PREVIEW = 256                 # bytes of a file that looks like text, kept as text
STOPPED = -2                  # the exit code written down when a program was stopped for what it wrote
MAGIC = ((b"MZ", "application/x-dosexec"), (b"\x7fELF", "application/x-elf"), (b"%PDF-", "application/pdf"),
         (b"PK\x03\x04", "application/zip"), (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
         (b"Rar!\x1a\x07", "application/vnd.rar"), (b"\x1f\x8b", "application/gzip"),
         (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"), (b"\x89PNG\r\n\x1a\n", "image/png"),
         (b"\xff\xd8\xff", "image/jpeg"), (b"GIF8", "image/gif"), (b"{\\rtf", "text/rtf"),
         (b"\xca\xfe\xba\xbe", "application/x-mach-binary"), (b"\xcf\xfa\xed\xfe", "application/x-mach-binary"))
PASSWORD = re.compile(r"wrong password|encrypted|password", re.I)
OBJECT_PROTOCOLS = ("http", "smb", "imf")   # tshark_objects: one step each, in this order


@dataclass(frozen=True)
class Adapter:
    name: str
    takes: frozenset[str] | None          # the parsers of the streams it reads; None: any original stream
    steps: tuple[tuple[str, tuple[str, ...]], ...]   # (program, its arguments), one after the other
    output: str                           # the file the last step leaves in the work folder
    parser: str                           # the parser that reads it: one whose origin is tool_output
    version: tuple[str, ...] = ("--version",)
    stdout: bool = False                  # the last program prints its output: that is the file
    # Sprint 2B
    entries: frozenset[str] = frozenset()  # or a stream the artifact table holds as one of these (memory_images)
    unread: bool = False                  # also a stream no parser read (unsupported, parser_missing): its bytes are kept
    plugins: tuple[str, ...] = ()         # the one step is run once per plugin ({plugin}); the outputs are put together
    inside: str | None = None             # the program's name in a container, when not the step's
    rules: bool = False                   # it is given the YARA rules a person named ({rules})
    empty_ok: bool = False                # an output with nothing in it is a run that found nothing, not a failure
    # Sprint 3
    blocked: frozenset[str] = frozenset()  # or a stream left blocked for one of these reasons (unsupported_archive)
    folders: tuple[str, ...] = ()         # made in the output folder before the run: where the programs write files
    collect: str | None = None            # what the engine makes of those files once the programs ended (COLLECTORS)
    collect_codes: frozenset[int] = frozenset({0})   # the exit codes after which it does
    # Patch 8-1: the steps stand apart, one name each (the protocols of tshark_objects): every step is run whatever
    # the others did, a step that failed is said (``failed_steps``) and the run ended well when one step did
    each: tuple[str, ...] = ()

    @property
    def programs(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(program for program, _ in self.steps))


ADAPTERS: dict[str, Adapter] = {a.name: a for a in (
    # Hayabusa: csv-timeline of one .evtx file, UTC, no wizard (its README, "csv-timeline")
    Adapter("hayabusa", frozenset({"evtx"}),
            (("hayabusa", ("csv-timeline", "-f", "{input}", "-o", "{output}", "-w", "-q", "-U")),),
            "hayabusa.csv", "hayabusa_csv"),
    # Eric Zimmerman's tools: one file in, a CSV of a given name in a given folder
    Adapter("evtxecmd", frozenset({"evtx"}),
            (("evtxecmd", ("-f", "{input}", "--csv", "{outdir}", "--csvf", "evtxecmd.csv")),),
            "evtxecmd.csv", "ezt_csv"),
    Adapter("mftecmd", frozenset({"mft"}),
            (("mftecmd", ("-f", "{input}", "--csv", "{outdir}", "--csvf", "mftecmd.csv")),),
            "mftecmd.csv", "ezt_csv"),
    # Plaso: a storage file of the one source, then its events a line each
    Adapter("plaso", None,
            (("log2timeline", ("--storage-file", "{work}/timeline.plaso", "{input}")),
             ("psort", ("-o", "json_line", "-w", "{output}", "{work}/timeline.plaso"))),
            "plaso.jsonl", "plaso_json"),
    # tshark (Wireshark): the fields of the frames that matter, a CSV with a header row (tshark(1), -T fields)
    Adapter("tshark", frozenset({"pcap"}),
            (("tshark", ("-r", "{input}", "-n", "-T", "fields", "-E", "header=y", "-E", "separator=,",
                         "-E", "quote=d", "-E", "occurrence=f",
                         *(part for name in TSHARK_FIELDS for part in ("-e", name)), "-Y", TSHARK_FILTER)),),
            "tshark.csv", "tshark_csv", stdout=True),
    # Volatility 3 (its CLI, vol): quiet, the JSON renderer, the image, a plugin; once per plugin. Its banner
    # comes first in its help, which is how it says its version. In a container the program is ``vol``.
    Adapter("vol3", frozenset(), (("vol3", ("-q", "-r", "json", "-f", "{input}", "{plugin}")),),
            "vol3.jsonl", "volatility", version=("-h",), stdout=True, entries=frozenset({"memory_images"}),
            unread=True, inside="vol",
            plugins=("windows.pslist", "windows.cmdline", "windows.netscan", "windows.malfind", "windows.svcscan",
                     "windows.dlllist")),
    # YARA (yara(1)): no warnings, the rule's metadata (-m), tags (-g), namespace (-e) and the strings that
    # matched with their offsets (-s), every rule file of the person's rules, then the file
    Adapter("yara", None, (("yara", ("-w", "-m", "-g", "-e", "-s", "{rules}", "{input}")),),
            "yara.txt", "yara_output", stdout=True, unread=True, rules=True, empty_ok=True),
    # Sprint 3. tshark again (the same program, CASESTRATA_TOOL_TSHARK): the files the capture carried over HTTP,
    # SMB and IMF (mail), each protocol a run of its own (tshark(1), --export-objects <protocol>,<destdir>). The
    # files are never the output: the engine writes what each is (``_objects``) and the files go with the run. A
    # protocol that fails (a tshark that does not know it) is said; the others are run and their files written.
    Adapter("tshark_objects", frozenset({"pcap"}),
            tuple(("tshark", ("-r", "{input}", "-n", "-q", "--export-objects", f"{protocol},{{outdir}}/objects/{protocol}"))
                  for protocol in OBJECT_PROTOCOLS),
            "tshark_objects.jsonl", "tshark_objects", folders=tuple(f"objects/{p}" for p in OBJECT_PROTOCOLS),
            collect="objects", empty_ok=True, each=OBJECT_PROTOCOLS),
    # capa (Mandiant): the capabilities its rules find in one file, as its JSON document (capa -j)
    Adapter("capa", None, (("capa", ("-j", "{input}")),), "capa.json", "capa_json", stdout=True, unread=True),
    # 7-Zip: a .7z or .rar the engine does not open itself (blocked, unsupported_archive), extracted into the run's
    # folder (7z x, -y no question, -bd no progress, -p an empty password: an encrypted archive fails, it is never
    # asked for). The members are not taken as evidence: the engine writes what each is (``_members``). Exit code 1
    # (a warning) and 2 (an error: a wrong password, a damaged archive) leave what was extracted, which is written
    # down with how the run ended.
    Adapter("7z", frozenset(), (("7z", ("x", "-y", "-bd", "-p", "-o{outdir}/extracted", "{input}")),),
            "7z_manifest.jsonl", "archive_manifest", version=("--help",), blocked=frozenset({"unsupported_archive"}),
            folders=("extracted",), collect="members", collect_codes=frozenset({0, 1, 2})),
    # readpst (libpst): an Outlook PST or OST no parser reads, each folder an mbox file (readpst(1): -q quiet, -D the
    # deleted items too, -o the folder). The engine puts the mbox files one after the other (``_mailboxes``).
    Adapter("readpst", frozenset(), (("readpst", ("-q", "-D", "-o", "{outdir}/pst", "{input}")),),
            "readpst.mbox", "readpst_mbox", version=("-V",), entries=frozenset({"mail_pst"}), unread=True,
            folders=("pst",), collect="mailboxes"),
)}


@dataclass(frozen=True)
class Ran:
    """One run of an adapter."""
    tool: str
    version: str | None
    tool_sha256: bytes
    args: tuple[tuple[str, ...], ...]     # per step, with the paths as their placeholders
    exit_code: int
    output: Path | None                   # None when the run failed or left no output
    said: str                             # the end of what the last program printed
    started_at: str
    finished_at: str
    refused: str | None = None            # why what it left at the place of the output is not taken
    sandbox: str = PROCESS_ONLY           # process_only, or container_ro_netnone
    image: str | None = None              # a docker run: the image as named, and its ID
    more: tuple[tuple[str, Any], ...] = ()   # what else the run's row says: the plugins and how each ended, the rules

    def record(self) -> str:
        """``external_tool_runs.args_json``: the arguments per step, and how the program was kept apart."""
        out: dict[str, Any] = {"sandbox": self.sandbox, "steps": [list(a) for a in self.args]}
        if self.image is not None:
            out["image"] = self.image
        out.update(dict(self.more))
        return json.dumps(out)


class Refused(Exception):
    """What a program left as its output is not taken. ``reason`` is one of the reasons above."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _invalid(message: str, **detail: object) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def adapter(name: object) -> Adapter:
    found = ADAPTERS.get(name) if isinstance(name, str) else None
    if found is None:
        raise _invalid("그런 외부 도구 어댑터가 없습니다", tool=str(name)[:40], known=sorted(ADAPTERS))
    return found


def default_sandbox(environ: Mapping[str, str] | None = None, *, strict: bool = True) -> str:
    """The isolation a run gets when its job names none (``CASESTRATA_TOOL_SANDBOX``). A value that is no
    known one raises, so that a misspelt ``docker`` is never a run without a container; ``strict=False``
    (for a screen that only shows it) answers ``invalid`` instead."""
    environ = os.environ if environ is None else environ
    text = environ.get(SANDBOX_ENV, "").strip().lower() or PROCESS_ONLY
    if text in SANDBOXES:
        return text
    if not strict:
        return "invalid"
    raise _invalid("격리 설정은 process_only나 docker입니다", setting=SANDBOX_ENV)


def sandbox_mode(value: object, environ: Mapping[str, str] | None = None) -> str:
    """The isolation a job asks for (``params.sandbox``), or the default when it names none."""
    if value is None:
        return default_sandbox(environ)
    if value not in SANDBOXES:
        raise _invalid("격리는 process_only나 docker입니다", sandbox=str(value)[:40])
    return value  # type: ignore[return-value]


def isolation_of(args_json: object) -> str:
    """How a run that was written down was kept apart (``Ran.record``); a row from before Sprint 2A holds
    only its arguments and ran as a process."""
    try:
        value = json.loads(args_json) if isinstance(args_json, (str, bytes)) else args_json
    except ValueError:
        value = None
    if isinstance(value, dict) and value.get("sandbox") == CONTAINER:
        return CONTAINER
    return PROCESS_ONLY


def image_of(found: Adapter, environ: Mapping[str, str] | None = None) -> str:
    """The image a person named for the adapter (``CASESTRATA_TOOL_<ADAPTER>_IMAGE``). Nothing is pulled:
    Docker must have it already (``run`` asks)."""
    environ = os.environ if environ is None else environ
    setting = ENV + found.name.upper() + "_IMAGE"
    text = environ.get(setting, "").strip()
    if not text:
        raise CaseStrataError("E_NOT_FOUND", f"도구 이미지가 설정되지 않았습니다({setting})",
                              {"tool": found.name, "setting": setting})
    if not _IMAGE.fullmatch(text):
        raise _invalid("도구 이미지 이름이 올바르지 않습니다", setting=setting)
    return text


def docker_argv(docker: Path, image: str, program: str, arguments: Sequence[str], inside: Path, outside: Path,
                name: str, rules: tuple[str, str] | None = None) -> list[str]:
    """The Docker client's arguments for one step: the copy read-only at /in, the run's folder at /out, no
    network, no capabilities, a file system that is read-only but for those two and /tmp. ``rules``: (the
    rules on this PC, where the container sees them), mounted read-only."""
    mounts = ["-v", f"{inside}:/in:ro", "-v", f"{outside}:/out"]
    if rules is not None:
        mounts += ["-v", f"{rules[0]}:{rules[1]}:ro"]
    return [str(docker), *DOCKER_RUN, "--name", name, *mounts, "--entrypoint", program, image, *arguments]


def adapters_view(environ: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """What a screen shows of the adapters: which settings are there (not their paths)."""
    environ = os.environ if environ is None else environ
    out = []
    for found in ADAPTERS.values():
        shown = {
            "name": found.name, "takes": sorted(found.takes) if found.takes is not None else None,
            "entries": sorted(found.entries), "unread": found.unread,
            "programs": [{"program": p, "setting": ENV + p.upper(), "configured": bool(environ.get(ENV + p.upper(), "").strip())}
                         for p in found.programs],
            "image_setting": ENV + found.name.upper() + "_IMAGE",
            "image_configured": bool(environ.get(ENV + found.name.upper() + "_IMAGE", "").strip())}
        if found.rules:
            shown["rules_setting"] = RULES_ENV
            shown["rules_configured"] = bool(environ.get(RULES_ENV, "").strip())
        out.append(shown)
    return out


def executable(program: str, environ: Mapping[str, str] | None = None) -> Path:
    """The program a person named for ``program`` (``CASESTRATA_TOOL_<PROGRAM>``). It must be a file
    that is there, given by its whole path: nothing is looked up on the search path, a program that is itself a
    link and a network drive are refused, and a junction above it is followed to where it is
    (``local_path.checked``)."""
    environ = os.environ if environ is None else environ
    setting = ENV + program.upper()
    text = environ.get(setting, "").strip()
    if not text:
        raise CaseStrataError("E_NOT_FOUND", f"외부 도구의 경로가 설정되지 않았습니다({setting})",
                              {"program": program, "setting": setting})
    try:
        return local_path.checked(text, setting=setting, kind="file")
    except CaseStrataError as exc:
        raise _invalid("외부 도구의 경로는 링크 없는 로컬 파일의 전체 경로입니다", program=program, setting=setting,
                       reason=exc.detail.get("reason")) from None


@dataclass(frozen=True)
class Rules:
    """The YARA rules a person named: the files given to the program, and what is mounted in a container."""
    root: Path                     # the file, or the folder
    files: tuple[Path, ...]        # sorted
    digest: str                    # SHA-256 over the names (as under the root) and contents of the files

    def inside(self, at: str = "/rules") -> list[str]:
        """The files as a container sees them, mounted at ``at``."""
        if self.root.is_file():
            return [f"{at}/{self.root.name}"]
        return [f"{at}/{path.relative_to(self.root).as_posix()}" for path in self.files]

    def mount(self, at: str = "/rules") -> tuple[str, str]:
        return (str(self.root), f"{at}/{self.root.name}" if self.root.is_file() else at)


def rules_of(environ: Mapping[str, str] | None = None) -> Rules:
    """The rules ``CASESTRATA_YARA_RULES`` names: a rule file, or a folder whose ``.yar``/``.yara`` files (in
    it and its folders) are all of them. Unset is an error (never a run with no rules or rules looked for);
    so is a file or folder that is itself a link or a junction, a link inside the folder, and a network drive.
    A junction above them is followed to where it is (``local_path.checked``)."""
    environ = os.environ if environ is None else environ
    text = environ.get(RULES_ENV, "").strip()
    if not text:
        raise CaseStrataError("E_NOT_FOUND", f"YARA 규칙 경로가 설정되지 않았습니다({RULES_ENV})", {"setting": RULES_ENV})
    root = local_path.checked(text, setting=RULES_ENV, kind="any")
    if root.is_file():
        files = [root]
    else:
        files = []
        for folder, dirs, names in os.walk(root, followlinks=False):
            for name in sorted(dirs + names):
                entry = os.lstat(os.path.join(folder, name))
                if local_path.linked(entry):
                    raise _invalid("규칙 폴더 안에 링크나 정션이 있습니다", setting=RULES_ENV,
                                   reason=local_path.LINKED)
                if name in names and name.lower().endswith(RULE_SUFFIXES) and not stat.S_ISREG(entry.st_mode):
                    raise _invalid("규칙 파일이 보통 파일이 아닙니다", setting=RULES_ENV, reason=local_path.NOT_FILE)
            dirs.sort()
            files += [Path(folder) / name for name in sorted(names) if name.lower().endswith(RULE_SUFFIXES)]
            if len(files) > RULES_MAX:
                raise _invalid(f"규칙 파일이 {RULES_MAX}개를 넘습니다", setting=RULES_ENV)
        if not files:
            raise _invalid("규칙 폴더에 .yar·.yara 파일이 없습니다", setting=RULES_ENV)
    digest = hashlib.sha256()
    for path in files:
        digest.update((path.name if path == root else path.relative_to(root).as_posix()).encode("utf-8") + b"\x00")
        digest.update(sha256_of(path))
    return Rules(root, tuple(files), digest.hexdigest())


def plugins_of(found: Adapter, environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """The plugins a run of ``found`` runs: its own, or the person's ``CASESTRATA_TOOL_<ADAPTER>_PLUGINS`` (a JSON
    list of names such as ``linux.pslist``)."""
    environ = os.environ if environ is None else environ
    setting = ENV + found.name.upper() + "_PLUGINS"
    text = environ.get(setting, "").strip()
    if not text:
        return found.plugins
    try:
        own = json.loads(text)
    except ValueError:
        own = None
    if not isinstance(own, list) or not 0 < len(own) <= PLUGINS_MAX or \
            not all(isinstance(p, str) and PLUGIN_NAME.fullmatch(p) for p in own):
        raise _invalid("플러그인 설정은 플러그인 이름(windows.pslist 꼴)의 JSON 목록입니다", setting=setting)
    return tuple(dict.fromkeys(own))


# What ``fits`` says when a stream is not one an adapter runs on (the error's ``reason``)
NOT_ORIGINAL = "not_original"
IN_CONTAINER = "inside_archive_or_image"
NOT_IDENTIFIED = "not_identified"
NOT_READ = "not_read_yet"
NOT_TAKEN = "not_its_kind"
READ_STATES = ("completed", "partial")
UNREAD_STATES = ("unsupported", "parser_missing")


def fits(found: Adapter, *, origin: str, parent: int | None, uid: Any, sha256: Any, sealed: Any, state: str,
         parser: str | None, lineage: str, reason: str | None = None) -> str | None:
    """Why ``found`` is not run on a stream with these values of its row, or None when it may be. One rule for
    every place a run is asked for (the command line, the viewer, the MCP server) and for the engine before it
    runs: an original stream, not a member of an archive or an image, whose bytes the ledger knows (its key and
    hash), and either read to its end by a parser the adapter reads, or (``unread``) one no parser read; of
    the kinds the adapter takes (its parsers, or the entries of the artifact table that hold the stream).
    ``blocked`` (Sprint 3): also a stream left blocked for one of those reasons (``reason``, its state_reason),
    which is then its kind."""
    if origin != "original":
        return NOT_ORIGINAL
    if parent is not None:
        return IN_CONTAINER
    if uid is None or sha256 is None:
        return NOT_IDENTIFIED
    if sealed and state in READ_STATES:
        read_by = parser
    elif found.unread and state in UNREAD_STATES:
        read_by = None
    elif found.blocked and state == "blocked" and reason in found.blocked:
        return None
    else:
        return NOT_READ
    if found.takes is None:
        return None
    if read_by is not None and read_by in found.takes:
        return None
    if found.entries:
        from casestrata.core.normalize import artifacts
        held, _ = artifacts.table().held_by(artifacts.path_of(lineage), parser)
        if any(entry.id in found.entries for entry in held):
            return None
    return NOT_TAKEN


TARGET_COLUMNS = ("stream_id, root_id, lineage, parser, origin, sha256, sealed, parent_stream_id, stream_uid, state, "
                  "state_reason")


def target(evidence: Any, found: Adapter, named: str) -> tuple:
    """The row of the stream a run of ``found`` is asked for, by its key (``st:...``) or its lineage (the newest
    original of that lineage), as ``TARGET_COLUMNS``. Raises when there is none or ``fits`` refuses it."""
    from casestrata.core import ids
    named = named.strip() if isinstance(named, str) else ""
    row = None
    if named.startswith("root:"):
        row = evidence.execute(f"SELECT {TARGET_COLUMNS} FROM streams WHERE lineage = ? AND origin = 'original' "
                               "AND stream_uid IS NOT NULL ORDER BY stream_id DESC LIMIT 1", (named,)).fetchone()
    elif named:
        try:
            cite = ids.parse_cite(named)
        except (CaseStrataError, ValueError):
            cite = None
        if cite is not None and cite.kind == "st":
            row = evidence.execute(f"SELECT {TARGET_COLUMNS} FROM streams WHERE stream_uid = ?", (cite.uid,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 스트림이 없습니다", {"stream": named[:200]})
    stream_id, root_id, lineage, parser, origin, sha256, sealed, parent, uid, state, reason = row
    why = fits(found, origin=origin, parent=parent, uid=uid, sha256=sha256, sealed=sealed, state=state,
               parser=parser, lineage=lineage, reason=reason)
    if why is not None:
        raise _invalid(REFUSALS[why], tool=found.name, reason=why, parser=parser, state=state,
                       takes=sorted(found.takes) if found.takes is not None else None, entries=sorted(found.entries))
    return row


REFUSALS = {NOT_ORIGINAL: "외부 도구는 원본 스트림에만 돌립니다",
            IN_CONTAINER: "아카이브나 디스크 이미지 안의 파일에는 아직 돌리지 못합니다",
            NOT_IDENTIFIED: "원장에 해시가 없는 스트림입니다(아직 읽지 않았습니다)",
            NOT_READ: "외부 도구는 읽기를 마친 원본 스트림에만 돌립니다",
            NOT_TAKEN: "이 도구가 읽는 종류의 스트림이 아닙니다"}


def _arguments(found: Adapter, environ: Mapping[str, str]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """The steps of the adapter, with a person's own argument list in place of a one-step adapter's."""
    text = environ.get(ENV + found.name.upper() + "_ARGS", "").strip()
    if not text:
        return found.steps
    if len(found.steps) != 1:
        raise _invalid("여러 단계를 도는 어댑터의 인자는 바꿀 수 없습니다", tool=found.name)
    try:
        own = json.loads(text)
    except ValueError:
        own = None
    if not isinstance(own, list) or not own or not all(isinstance(a, str) and "\x00" not in a for a in own):
        raise _invalid("인자 설정은 문자열의 JSON 목록입니다", setting=ENV + found.name.upper() + "_ARGS")
    if not any("{input}" in a for a in own) or \
            not (found.stdout or any("{output}" in a or "{outdir}" in a for a in own)):
        raise _invalid("인자 설정에는 {input}과 {output}(또는 {outdir})이 있어야 합니다",
                       setting=ENV + found.name.upper() + "_ARGS")
    if found.plugins and not any("{plugin}" in a for a in own):
        raise _invalid("이 도구의 인자 설정에는 {plugin}이 있어야 합니다", setting=ENV + found.name.upper() + "_ARGS")
    if found.rules and "{rules}" not in own:
        raise _invalid("이 도구의 인자 설정에는 {rules}가 따로 한 칸으로 있어야 합니다",
                       setting=ENV + found.name.upper() + "_ARGS")
    return ((found.steps[0][0], tuple(own)),)


def sha256_of(path: Path) -> bytes:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


EXTENDED = "\\\\?\\"                 # Windows: a whole path past 260 characters is read with this prefix alone
EXTENDED_UNC = "\\\\?\\UNC\\"


def extended(path: str | os.PathLike[str]) -> Path:
    """``path`` as Windows reads it past 260 characters (MAX_PATH): whole, with the ``\\\\?\\`` prefix (patch 8-2).
    Elsewhere, and for a path that has it already, ``path`` as it is. Only for paths the engine made (its run
    folders): what a program left there is then found, looked at and opened whatever the length of its name."""
    text = os.fspath(path)
    if os.name != "nt" or text.startswith(EXTENDED):
        return Path(text)
    text = os.path.abspath(text)
    return Path(EXTENDED_UNC + text[2:] if text.startswith("\\\\") else EXTENDED + text)


def _plain(text: str) -> str:
    """``text`` without the ``\\\\?\\`` prefix, so that a path read with it and one read without compare."""
    if text.startswith(EXTENDED_UNC):
        return "\\\\" + text[len(EXTENDED_UNC):]
    return text[len(EXTENDED):] if text.startswith(EXTENDED) else text


def remove_tree(path: str | os.PathLike[str]) -> bool:
    """``path`` and everything below it removed, a path past 260 characters as well (``extended``: without it a
    member with a long name left the folders above it, WinError 145). A link or a junction below is removed, never
    followed. True when nothing is left there."""
    whole = extended(path)
    shutil.rmtree(whole, ignore_errors=True)
    return not os.path.lexists(whole)


def _real(path: str | os.PathLike[str]) -> str:
    # realpath keeps the prefix of a path past 260 characters: taken off, the run's folder and a file in it compare
    # (a junction or a link that leads elsewhere is refused before this is asked, and still leads elsewhere)
    return os.path.normcase(_plain(os.path.realpath(extended(path))))


def _why_not(found: os.stat_result, path: Path, work: Path) -> str | None:
    """Why what ``os.lstat`` found at ``path`` is not an output of a run in ``work``; None when it is."""
    if stat.S_ISLNK(found.st_mode) or getattr(found, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return LINK
    if not stat.S_ISREG(found.st_mode):
        return SPECIAL
    if found.st_nlink != 1:
        return HARD_LINK
    try:
        top = _real(work)
        inside = os.path.commonpath([_real(path), top]) == top
    except ValueError:                    # on another drive
        inside = False
    return None if inside else OUTSIDE


def open_output(path: Path, work: Path) -> BinaryIO:
    """Open what a program left at ``path`` for reading. It is taken when it is a regular file with
    one name in ``work`` (the run's own folder), and the file that is opened is the one that was
    looked at. Raises ``Refused`` with the reason otherwise, and ``OSError`` when nothing is there
    or it cannot be opened. A path past 260 characters is read whole (``extended``)."""
    path = extended(path)
    before = os.lstat(path)
    why = _why_not(before, path, work)
    if why is not None:
        raise Refused(why)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode):
            raise Refused(SPECIAL)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise Refused(CHANGED)
        if after.st_nlink != 1:
            raise Refused(HARD_LINK)
        return open(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def environment(work: Path, environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """What a program is started with: the names in ``PASSED`` and the locale (``LC_*``), with the
    run's own folder for its temporary files, so that what it leaves there goes with the run."""
    environ = os.environ if environ is None else environ
    kept = {name: value for name, value in environ.items()
            if name.upper() in PASSED or name.upper().startswith("LC_")}
    for name in ("TEMP", "TMP", "TMPDIR"):
        kept[name] = str(work)
    return kept


class _Tail(threading.Thread):
    """Reads what a program prints as it comes, so that the program never waits on a full pipe,
    and keeps the end of it (``head``: its first ``keep`` bytes): a program that prints without end takes no
    memory of the engine's."""

    def __init__(self, pipe: BinaryIO, keep: int, head: bool = False) -> None:
        super().__init__(daemon=True)
        self._pipe = pipe
        self._keep = keep
        self._head = head
        self.data = b""

    def run(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            for chunk in iter(lambda: self._pipe.read(65536), b""):
                if not self._head:
                    self.data = (self.data + chunk)[-self._keep:]
                elif len(self.data) < self._keep:
                    self.data = (self.data + chunk)[:self._keep]

    def text(self) -> str:
        return self.data.decode("utf-8", "replace")


COMMAND_LINE_MAX = 32_766        # characters of a command line CreateProcess takes, without its NUL
RULES_LINE_MAX = 30_000          # of them for the rule files: room for the program, its options and the copy
TOO_LONG = "command_line_too_long"


def _fits(argv: Sequence[str]) -> None:
    """A program that cannot be started for its command line is said so (Windows says only WinError 206)."""
    if os.name == "nt":
        length = len(subprocess.list2cmdline(list(argv)))
        if length > COMMAND_LINE_MAX:
            raise _invalid(f"명령줄이 Windows 한도({COMMAND_LINE_MAX:,}자)를 넘습니다", reason=TOO_LONG,
                           length=length)


def _rules_fit(rules: Rules, sandbox: str) -> None:
    """The rule files as one run gives them (each a word of the command line) fit in it: said before a run.
    Rules in fewer files (one that ``include``s the others is one) are the way out."""
    words = rules.inside() if sandbox == DOCKER else [str(path) for path in rules.files]
    length = len(subprocess.list2cmdline(words))
    if os.name == "nt" and length > RULES_LINE_MAX:
        raise _invalid(f"규칙 파일 {len(rules.files)}개의 경로가 한 명령줄에 들어가지 않습니다"
                       f"(Windows 한도 {COMMAND_LINE_MAX:,}자). 규칙을 더 적은 파일로 묶어 주십시오",
                       setting=RULES_ENV, reason=TOO_LONG, files=len(rules.files), length=length)


def _step(argv: Sequence[str], work: Path, env: Mapping[str, str], *, timeout: float, tick: Callable[[], None],
          memory: int, stdout_to: Path | None = None) -> tuple[int | None, str]:
    """Run one program to its end: (its exit code, the end of what it printed). The code is None when
    it did not end within ``timeout`` and was ended. ``tick`` is called every ``POLL`` seconds while
    it runs; when it raises, the program and whatever it started are ended and the exception goes up.
    ``stdout_to``: what it prints on its standard output is that file (a new one), and only its errors
    are read. Raises ``OSError`` when the program cannot be started, and ``CaseStrataError``
    (``command_line_too_long``) when its command line is more than Windows takes."""
    _fits(argv)
    if stdout_to is not None:
        with open(stdout_to, "xb") as out:   # a file of its own: never one that is there already
            return _step_into(argv, work, env, timeout=timeout, tick=tick, memory=memory, out=out)
    return _step_into(argv, work, env, timeout=timeout, tick=tick, memory=memory, out=None)


def _step_into(argv: Sequence[str], work: Path, env: Mapping[str, str], *, timeout: float, tick: Callable[[], None],
               memory: int, out: BinaryIO | None) -> tuple[int | None, str]:
    code, (said,) = _run(argv, work, env, timeout=timeout, tick=tick, memory=memory,
                         stdout=subprocess.PIPE if out is None else out,
                         stderr=subprocess.STDOUT if out is None else subprocess.PIPE,
                         read=("stdout",) if out is None else ("stderr",), keep=OUTPUT_TAIL * 4, head=False)
    return code, said


def _run(argv: Sequence[str], work: Path, env: Mapping[str, str], *, timeout: float, tick: Callable[[], None],
         memory: int, stdout: Any, stderr: Any, read: Sequence[str], keep: int,
         head: bool) -> tuple[int | None, list[str]]:
    """Run one program to its end: (its exit code, what is kept of each of its pipes named in ``read``)."""
    options: dict[str, Any] = {}
    if os.name == "nt":
        # A group of its own, no window, and suspended until it is in its job: as a worker (supervisor.py).
        options["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
                                    | supervisor.CREATE_SUSPENDED)
    else:
        options["start_new_session"] = True
    # no shell, and nothing of the evidence in the arguments but the two paths made by ``run``
    process = subprocess.Popen(list(argv), shell=False, cwd=str(work), env=dict(env),   # noqa: S603
                               stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, **options)
    held = type("Run", (), {"job": None, "process": process})     # as ``supervisor._kill`` reads a run
    tails = [_Tail(getattr(process, name), keep, head) for name in read]
    code: int | None = None
    try:
        _, held.job = supervisor._confine(process, memory)
        if os.name == "nt":
            supervisor._resume(process)
        for tail in tails:
            tail.start()
        deadline = time.monotonic() + timeout
        while True:
            try:
                code = process.wait(POLL)
                break
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() >= deadline:
                supervisor._kill(held)
                break
            tick()
    except BaseException:
        supervisor._kill(held)           # a stop that was asked for, or the engine going down: not left running
        raise
    finally:
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            supervisor._gone(process, EXIT_WAIT)
        if held.job is not None:
            # what the program started and left behind holds its pipe: it ends with the run
            supervisor._kernel32().TerminateJobObject(held.job, 1)
        for tail, name in zip(tails, read):
            if tail.is_alive():
                tail.join(EXIT_WAIT)
            if not tail.is_alive():
                with contextlib.suppress(OSError, ValueError):
                    getattr(process, name).close()
        if held.job is not None:
            supervisor._kernel32().CloseHandle(held.job)
    return code, [tail.text() for tail in tails]


def _version(argv: Sequence[str], work: Path, env: Mapping[str, str], memory: int,
             ended_by: Callable[[], None] = lambda: None) -> str | None:
    """What the program says its version is: the first line that is not blank of what it prints on its standard
    output, or of its standard error when it prints nothing there (patch 8-2: a long help such as ``vol -h`` once
    gave its last lines, and a warning on standard error took the place of tshark's version). ``ended_by`` is called
    when it did not end by itself (a container whose client was ended goes on running: it is removed by its name).
    Each of the two is read from a pipe and only its first ``VERSION_HEAD`` bytes are kept."""
    try:
        _fits(argv)
        code, (printed, errors) = _run(list(argv), work, env, timeout=VERSION_SECONDS, tick=lambda: None,
                                       memory=memory, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       read=("stdout", "stderr"), keep=VERSION_HEAD, head=True)
    except (OSError, subprocess.SubprocessError):
        ended_by()
        return None
    except BaseException:
        ended_by()
        raise
    if code is None:
        ended_by()
    for text in (printed, errors):
        line = next((line.strip() for line in text.splitlines() if line.strip()), None)
        if line is not None:
            return line[:200]
    return None


def _image_id(docker: Path, image: str, work: Path, env: Mapping[str, str], memory: int) -> bytes:
    """The ID of the image as Docker has it (the SHA-256 of its configuration): what the run is written down
    with in place of the program's hash. Raises when Docker cannot be asked or has no such image."""
    try:
        code, said = _step([str(docker), "image", "inspect", "--format", "{{.Id}}", image], work, env,
                           timeout=VERSION_SECONDS, tick=lambda: None, memory=memory)
    except OSError as exc:
        raise _invalid("Docker를 시작할 수 없습니다", error=type(exc).__name__) from None
    found = _IMAGE_ID.search(said or "") if code == 0 else None
    if found is None:
        raise CaseStrataError("E_NOT_FOUND", "Docker에 그 도구 이미지가 없거나 Docker가 응답하지 않습니다",
                              {"image": image, "exit_code": code, "said": (said or "").strip()[-200:]})
    return bytes.fromhex(found[1])


def _remove(docker: Path, name: str, env: Mapping[str, str]) -> None:
    """A container whose client was ended goes on running: it is removed by its name."""
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run([str(docker), "rm", "-f", name], cwd=None, env=dict(env), shell=False,   # noqa: S603
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=VERSION_SECONDS, check=False)


def check(found: Adapter, sandbox: str, environ: Mapping[str, str] | None = None) -> None:
    """What a run needs is set: said before anything is read. Raises ``CaseStrataError``."""
    if sandbox == DOCKER:
        executable("docker", environ)
        image_of(found, environ)
    else:
        for program in found.programs:
            executable(program, environ)
    environ = os.environ if environ is None else environ
    _arguments(found, environ)            # a person's argument list that cannot be used: said now, not halfway
    if found.rules:
        _rules_fit(rules_of(environ), sandbox)
    if found.plugins:
        plugins_of(found, environ)


def run(found: Adapter, copy: Path, work: Path, *, environ: Mapping[str, str] | None = None,
        timeout: float = TIMEOUT_S, tick: Callable[[], None] = lambda: None, memory: int = MEMORY,
        sandbox: str = PROCESS_ONLY, budget: int | None = None) -> Ran:
    """Run the adapter's programs on ``copy`` (a file in ``work``, which is this run's own folder).
    Raises ``CaseStrataError`` when a program is not set or cannot be started; a program that ran
    and failed is a ``Ran`` with its exit code and no output. ``tick`` is the engine's between two
    looks at the program: a sign of life, and a stop that was asked for (it raises, and that goes up
    once the program is ended). ``sandbox``: ``process_only`` or ``docker`` (the module's docstring).
    ``budget``: the bytes a program that writes files (``collect``) may write, besides ``EXTRACT_BYTES``."""
    environ = os.environ if environ is None else environ
    if sandbox not in SANDBOXES:
        raise _invalid("격리는 process_only나 docker입니다", sandbox=str(sandbox)[:40])
    budget = EXTRACT_BYTES if budget is None else max(0, min(budget, EXTRACT_BYTES))
    steps = _arguments(found, environ)
    env = environment(work, environ)
    rules = rules_of(environ) if found.rules else None
    if rules is not None:
        _rules_fit(rules, sandbox)
    plugins = plugins_of(found, environ) if found.plugins else ()
    more: list[tuple[str, Any]] = []
    if rules is not None:
        more.append(("rules", {"files": len(rules.files), "sha256": rules.digest}))
    names = {"{input}": "{input}", "{output}": "{output}", "{outdir}": "{outdir}", "{work}": "{work}"}
    if sandbox == DOCKER:
        return _run_docker(found, steps, copy, work, environ, env, timeout, tick, memory, names, rules, plugins, more,
                           budget)
    programs = {name: executable(name, environ) for name in found.programs}
    output = work / found.output
    places = {"{input}": str(copy), "{output}": str(output), "{outdir}": str(work), "{work}": str(work)}
    lists = {"{rules}": [str(path) for path in rules.files]} if rules is not None else {}

    first = programs[steps[0][0]]
    version = _version([str(first), *found.version], work, env, memory)
    digest = hashlib.sha256(b"".join(sha256_of(programs[name]) for name in found.programs)).digest() \
        if len(programs) > 1 else sha256_of(first)
    started = _now()

    def argv(n: int, program: str, arguments: Sequence[str]) -> list[str]:
        return [str(programs[program]), *_filled(arguments, places, lists)]
    if plugins:
        code, said, ended = _plugin_runs(steps, plugins, argv, work, env, timeout, tick, memory, output, work)
        more.append(("plugins", ended))
    else:
        code, said = _collected(found, steps, argv, work, env, timeout, tick, memory, output, work, budget, more)
    whole, refused = _taken(code, output, work, _taking(found))
    return Ran(found.name, version, digest, tuple(tuple(_filled(a, names)) for _, a in steps), code,
               output if whole else None, said, started, _now(), refused, more=tuple(more))


def _filled(arguments: Sequence[str], with_what: Mapping[str, str],
            lists: Mapping[str, Sequence[str]] | None = None) -> list[str]:
    """The arguments with the places filled. An argument that is a place of ``lists`` alone (``{rules}``)
    stands for as many arguments as its list has."""
    made = []
    for argument in arguments:
        if lists and argument in lists:
            made.extend(lists[argument])
            continue
        for place, value in with_what.items():
            argument = argument.replace(place, value)
        made.append(argument)
    return made


def _steps(found: Adapter, steps: Sequence[tuple[str, Sequence[str]]],
           argv: Callable[[int, str, Sequence[str]], list[str]],
           work: Path, env: Mapping[str, str], timeout: float, tick: Callable[[], None], memory: int,
           output: Path, ended_by: Callable[[int], None] = lambda n: None,
           failed: list[dict[str, Any]] | None = None) -> tuple[int, str]:
    """Run the steps one after the other until one fails: (the last exit code, the end of what it printed).
    ``ended_by(n)`` is called when step ``n`` did not end by itself (it ran too long, or was stopped).

    Steps that stand apart (``found.each``) are all run: each that failed is put in ``failed`` (its name, its exit
    code, None when it ran too long, the end of what it printed), and the run's code is 0 when one step ended
    well, else the first failure's."""
    if found.each:
        return _apart(found, steps, argv, work, env, timeout, tick, memory, output, ended_by,
                      failed if failed is not None else [])
    code, said = 0, ""
    for n, (program, arguments) in enumerate(steps):
        last = n == len(steps) - 1
        try:
            ended, printed = _step(argv(n, program, arguments), work, env, timeout=timeout, tick=tick, memory=memory,
                                   stdout_to=output if found.stdout and last else None)
        except OSError as exc:
            raise _invalid("외부 도구를 시작할 수 없습니다", program=program, error=type(exc).__name__) from None
        except BaseException:
            ended_by(n)
            raise
        if ended is None:
            ended_by(n)
            code, said = -1, f"{program}: no end after {int(timeout)} seconds"
            break
        code, said = ended, printed[-OUTPUT_TAIL:]
        if code != 0:
            break
    return code, said


def _apart(found: Adapter, steps: Sequence[tuple[str, Sequence[str]]],
           argv: Callable[[int, str, Sequence[str]], list[str]], work: Path, env: Mapping[str, str], timeout: float,
           tick: Callable[[], None], memory: int, output: Path, ended_by: Callable[[int], None],
           failed: list[dict[str, Any]]) -> tuple[int, str]:
    """``_steps`` for steps that stand apart: every one is run. A stop for what the programs wrote (``_TooMuch``)
    still ends them all: the budget is the run's."""
    good = False
    said: list[str] = []
    for n, (program, arguments) in enumerate(steps):
        name = found.each[n] if n < len(found.each) else str(n)
        try:
            ended, printed = _step(argv(n, program, arguments), work, env, timeout=timeout, tick=tick, memory=memory,
                                   stdout_to=output if found.stdout and n == len(steps) - 1 else None)
        except OSError as exc:
            raise _invalid("외부 도구를 시작할 수 없습니다", program=program, error=type(exc).__name__) from None
        except BaseException:
            ended_by(n)
            raise
        if ended is None:
            ended_by(n)
            failed.append({"step": name, "exit_code": None,
                           "said": f"{program}: no end after {int(timeout)} seconds"})
        elif ended != 0:
            failed.append({"step": name, "exit_code": ended, "said": printed[-OUTPUT_TAIL:]})
        else:
            good = True
            continue
        said.append(f"{name}: exit {failed[-1]['exit_code']}: {failed[-1]['said'].strip()[-300:]}")
    first = next((f["exit_code"] for f in failed if f["exit_code"] is not None), -1)
    return (0 if good else first), "\n".join(said)[-OUTPUT_TAIL:]


def _plugin_rows(path: Path) -> list[dict[str, Any]] | None:
    """The rows one plugin printed as Volatility 3's JSON renderer prints them (a list, a tree plugin's children
    under ``__children``), flattened; None when it printed no such list or more than ``PLUGIN_OUTPUT_MAX``."""
    from casestrata.core.parsers.memory_tools import _flatten
    try:
        if os.path.getsize(path) > PLUGIN_OUTPUT_MAX:
            return None
        value = orjson.loads(path.read_bytes())
    except (OSError, orjson.JSONDecodeError):
        return None
    if not isinstance(value, list):
        return None
    return list(_flatten(value))


def _plugin_runs(steps: Sequence[tuple[str, Sequence[str]]], plugins: Sequence[str],
                 argv: Callable[[int, str, Sequence[str]], list[str]], work: Path, env: Mapping[str, str],
                 timeout: float, tick: Callable[[], None], memory: int, output: Path, folder: Path,
                 ended_by: Callable[[int], None] = lambda n: None) -> tuple[int, str, list[dict[str, Any]]]:
    """The one step once for each plugin, each printing into a file of its own in ``folder``; what each printed
    is then written into ``output`` a row a line, with its plugin (``__plugin``). A plugin that fails, runs too
    long or prints no rows is said and left out: the others are kept. (The exit code, what the failed ones
    printed, how each ended.) The code is 0 when one plugin gave rows.

    ``timeout`` is the whole run's, shared by the plugins: each gets what is left of it, and those that would
    start with none left are said and not started. A plugin's own file is gone as soon as the plugin ends,
    however it ended (a plugin ended halfway leaves half a file, which is never read)."""
    program, arguments = steps[0]
    ended: list[dict[str, Any]] = []
    said: list[str] = []
    kept = 0
    deadline = time.monotonic() + timeout
    with open(output, "xb") as merged:      # a file of its own: never one that is there already
        for n, plugin in enumerate(plugins):
            left = deadline - time.monotonic()
            if left <= 0:
                ended.append({"plugin": plugin, "exit_code": None, "rows": None})
                said.append(f"{plugin}: not started, no time left of {int(timeout)} seconds")
                continue
            out = folder / f"plugin-{n}.json"
            given = [a.replace("{plugin}", plugin) for a in arguments]
            try:
                code, printed = _step(argv(n, program, given), work, env, timeout=left, tick=tick, memory=memory,
                                      stdout_to=out)
                rows = _plugin_rows(out) if code == 0 else None
            except OSError as exc:
                raise _invalid("외부 도구를 시작할 수 없습니다", program=program, error=type(exc).__name__) from None
            except BaseException:
                ended_by(n)
                raise
            finally:
                with contextlib.suppress(OSError):
                    out.unlink()
            if code is None:
                ended_by(n)
                ended.append({"plugin": plugin, "exit_code": None, "rows": None})
                said.append(f"{plugin}: no end within the {int(timeout)} seconds of the run")
                continue
            ended.append({"plugin": plugin, "exit_code": code, "rows": None if rows is None else len(rows)})
            if rows is None:
                said.append(f"{plugin}: exit {code}: {printed.strip()[-200:]}")
                continue
            if not rows:
                said.append(f"{plugin}: no rows")
                continue
            kept += 1
            for row in rows:
                merged.write(orjson.dumps({"__plugin": plugin, **row}, default=str) + b"\n")
    if kept:
        return 0, "\n".join(said)[-OUTPUT_TAIL:], ended
    failed = next((e["exit_code"] for e in ended if e["exit_code"] not in (0, None)), None)
    return failed if failed is not None else 1, "\n".join(said)[-OUTPUT_TAIL:], ended


def _taking(found: Adapter) -> frozenset[int]:
    """The exit codes after which what is at the place of the output is taken: 0, or those after which the engine
    wrote it (``collect``), a stop for what the program wrote among them."""
    return found.collect_codes | {STOPPED} if found.collect is not None else frozenset({0})


def _taken(code: int, output: Path, work: Path, codes: frozenset[int] = frozenset({0})) -> tuple[bool, str | None]:
    """Whether what is at the place of the output is taken, and why not when something is there."""
    if code not in codes:
        return False, None
    try:
        left = os.lstat(output)
    except OSError:
        return False, None                # it left nothing
    refused = _why_not(left, output, work)
    return refused is None and left.st_size > 0, refused


def _run_docker(found: Adapter, steps: Sequence[tuple[str, Sequence[str]]], copy: Path, work: Path,
                environ: Mapping[str, str], env: dict[str, str], timeout: float, tick: Callable[[], None],
                memory: int, names: Mapping[str, str], rules: Rules | None = None, plugins: Sequence[str] = (),
                more: list[tuple[str, Any]] | None = None, budget: int = EXTRACT_BYTES) -> Ran:
    """``run`` with each program in a container of the image the person named (the module's docstring)."""
    more = list(more or ())
    docker = executable("docker", environ)
    image = image_of(found, environ)
    denv = {**env, **{k: v for k, v in environ.items() if k.upper() in DOCKER_PASSED}}
    inside, outside = work / "in", work / "out"
    inside.mkdir()
    outside.mkdir()
    os.replace(copy, inside / copy.name)  # the copy is the only file the container sees, and only to read it
    output = outside / found.output
    places = {"{input}": f"/in/{copy.name}", "{output}": f"/out/{found.output}", "{outdir}": "/out", "{work}": "/out"}
    lists = {"{rules}": rules.inside()} if rules is not None else {}
    mounted = rules.mount() if rules is not None else None
    image_id = _image_id(docker, image, work, denv, memory)
    # Every run names the image by the ID written down, never by its tag again: a tag moved to another image
    # meanwhile would give output of that image under this ID (patch 9)
    pinned = f"sha256:{image_id.hex()}"
    program = found.inside or steps[0][0]
    base = re.sub(r"[^a-zA-Z0-9_.-]", "-", work.name)[:60]
    named = f"casestrata-{base}-version"
    version = _version([str(docker), *DOCKER_RUN, "--name", named, "--entrypoint", program, pinned, *found.version],
                       work, denv, memory, ended_by=lambda: _remove(docker, named, denv))
    started = _now()

    def argv(n: int, prog: str, arguments: Sequence[str]) -> list[str]:
        return docker_argv(docker, pinned, found.inside or prog, _filled(arguments, places, lists), inside, outside,
                           f"casestrata-{base}-{n}", rules=mounted)

    def ended_by(n: int) -> None:
        _remove(docker, f"casestrata-{base}-{n}", denv)
    if plugins:
        code, said, ended = _plugin_runs(steps, plugins, argv, work, denv, timeout, tick, memory, output, outside,
                                         ended_by=ended_by)
        more.append(("plugins", ended))
    else:
        code, said = _collected(found, steps, argv, work, denv, timeout, tick, memory, output, outside, budget, more,
                                ended_by=ended_by)
    whole, refused = _taken(code, output, work, _taking(found))
    return Ran(found.name, version, image_id, tuple(tuple(_filled(a, names)) for _, a in steps), code,
               output if whole else None, said, started, _now(), refused, sandbox=CONTAINER,
               image=f"{image}@sha256:{image_id.hex()}", more=tuple(more))


# ---- Sprint 3: programs that write files ----

class _TooMuch(Exception):
    """What the programs wrote went past what they may write: they are stopped."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _entries(top: Path, errors: list[tuple[str, str]] | None = None) -> Iterator[tuple[str, Path, os.stat_result]]:
    """Every file and folder under ``top``, never through a link or a junction: (its name under ``top``, its path,
    what ``os.lstat`` says of it). Paths are whole (``extended``): a file whose path is past 260 characters is found
    and looked at, not passed over as one that is not there. A folder that cannot be listed and an entry that cannot
    be looked at are passed over; ``errors``, when given, gets (its name under ``top``, ``.`` for ``top`` itself, and
    why) for each, so that what was not seen is said (patch 9)."""
    top = extended(top)
    pending = [top]
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as listing:
                found = sorted(listing, key=lambda entry: entry.name, reverse=True)
        except OSError as exc:
            if errors is not None:
                errors.append((folder.relative_to(top).as_posix(), f"unlistable: {type(exc).__name__}"))
            continue
        for entry in found:
            path = Path(entry.path)
            try:
                seen = os.lstat(path)
            except OSError as exc:
                if errors is not None:
                    errors.append((path.relative_to(top).as_posix(), f"unreadable: {type(exc).__name__}"))
                continue
            yield path.relative_to(top).as_posix(), path, seen
            if stat.S_ISDIR(seen.st_mode) and not local_path.linked(seen):
                pending.append(path)


class _Watch:
    """Looks now and then (``WATCH_EVERY``) at what the programs wrote while they run: past ``budget`` bytes or
    ``WATCH_ENTRIES`` entries they are stopped, before the disk the case is on is full.

    A folder or an entry it could not look at is kept (``errors``, the first ``WATCH_ERRORS_MAX``) and said with the
    run (patch 9-3: its bytes were left out of the count in silence). A folder that cannot be listed at
    ``WATCH_UNLISTABLE_MAX`` looks in a row stops the programs: a folder shut to the watch is no way around the
    budget."""

    def __init__(self, tops: Sequence[Path], budget: int) -> None:
        self.tops = tops
        self.budget = budget
        self.last = time.monotonic()
        self.errors: list[tuple[str, str]] = []
        self.unlistable_streak = 0

    def look(self) -> None:
        now = time.monotonic()
        if now - self.last < WATCH_EVERY:
            return
        self.last = now
        seen = size = 0
        tick_errors: list[tuple[str, str]] = []
        for top in self.tops:
            errors: list[tuple[str, str]] = []
            for _, _, found in _entries(top, errors):
                seen += 1
                if stat.S_ISREG(found.st_mode):
                    size += found.st_size
                if seen > WATCH_ENTRIES:
                    raise _TooMuch("entries_max")
                if size > self.budget:
                    raise _TooMuch("bytes_max")
            tick_errors += [(top.name if name == "." else f"{top.name}/{name}", why) for name, why in errors]
        for error in dict.fromkeys(tick_errors):
            if error not in self.errors and len(self.errors) < WATCH_ERRORS_MAX:
                self.errors.append(error)
        if any(why.startswith("unlistable:") for _, why in tick_errors):
            self.unlistable_streak += 1
        else:
            self.unlistable_streak = 0
        if self.unlistable_streak >= WATCH_UNLISTABLE_MAX:
            raise _TooMuch("output_unlistable")


def _collected(found: Adapter, steps: Sequence[tuple[str, Sequence[str]]],
               argv: Callable[[int, str, Sequence[str]], list[str]], work: Path, env: Mapping[str, str],
               timeout: float, tick: Callable[[], None], memory: int, output: Path, outdir: Path, budget: int,
               more: list[tuple[str, Any]], ended_by: Callable[[int], None] = lambda n: None) -> tuple[int, str]:
    """``_steps``, and for an adapter that collects (``collect``): its folders made in ``outdir`` first, what the
    programs write there looked at while they run (stopped past ``budget``: exit code ``STOPPED``), and the
    output written by the engine from what they left, after the exit codes it is written for."""
    if found.collect is None:
        return _steps(found, steps, argv, work, env, timeout, tick, memory, output, ended_by=ended_by)
    tops = [outdir / folder for folder in found.folders]
    for top in tops:
        top.mkdir(parents=True, exist_ok=True)
    watch = _Watch(tops, budget)

    def looked() -> None:
        watch.look()
        tick()
    stopped: str | None = None
    failed: list[dict[str, Any]] = []
    try:
        code, said = _steps(found, steps, argv, work, env, timeout, looked, memory, output, ended_by=ended_by,
                            failed=failed)
    except _TooMuch as exc:
        stopped = exc.reason
        code, said = STOPPED, f"stopped: what the program wrote went past {exc.reason}"
    if watch.errors:                     # what the watch could not look at while they ran (patch 9-3)
        more.append(("watch_errors", [{"path": p, "why": w} for p, w in watch.errors]))
    if found.each:
        more.append(("failed_steps", [{"step": f["step"], "exit_code": f["exit_code"]} for f in failed]))
    if code in found.collect_codes or stopped is not None:
        more.extend(COLLECTORS[found.collect](tops, output, work, budget=budget, code=code, said=said,
                                              stopped=stopped, failed=failed))
    return code, said


def _shown(text: str) -> str:
    """A name or text of the evidence as it can be written down: what is not UTF-8 (a lone surrogate of a
    Windows name, a byte of a POSIX one) is U+FFFD, and a control character is a space."""
    text = text.encode("utf-8", "surrogatepass").decode("utf-8", "replace")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)


def _magic(head: bytes) -> str:
    """What a file is by its first bytes (a MIME type), never by its name."""
    for start, kind in MAGIC:
        if head.startswith(start):
            return kind
    if not head:
        return "application/x-empty"
    sample = head[:512]
    if b"\x00" not in sample:
        plain = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
        if plain >= 0.9 * len(sample):
            return "text/plain"
    return "application/octet-stream"


def _described(path: Path, work: Path) -> dict[str, Any]:
    """What one file a program wrote is: its size, SHA-256, kind by its first bytes, and the first ``PREVIEW``
    bytes as text when it looks like text. A link, a second name of another file, what is no regular file: refused
    with why, never opened (``open_output``). It is read and nothing else: never run or opened by a program."""
    try:
        handle = open_output(path, work)
    except Refused as exc:
        return {"kind": "refused", "reason": exc.reason}
    except OSError as exc:
        return {"kind": "refused", "reason": f"unreadable: {type(exc).__name__}"}
    digest = hashlib.sha256()
    size = 0
    head = b""
    with handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            if len(head) < 4096:
                head += chunk[:4096 - len(head)]
            digest.update(chunk)
            size += len(chunk)
    row: dict[str, Any] = {"kind": "object", "size": size, "sha256": digest.hexdigest(), "magic": _magic(head)}
    if row["magic"].startswith("text/"):
        row["preview"] = _shown(head[:PREVIEW].decode("utf-8", "replace"))
    return row


def _manifest(tops: Sequence[Path], output: Path, work: Path, *, tool: str, key: str, most: int, budget: int,
              stopped: str | None, first: Sequence[dict[str, Any]] = (), by_folder: bool = False,
              failed: Mapping[str, str] | None = None, marked: Mapping[str, Any] | None = None) -> list[tuple[str, Any]]:
    """The output of a run whose program wrote files: a JSON line per file (``_described``), with its name under
    its folder (and that folder, ``protocol``, when ``by_folder``); past ``most`` files or ``budget`` bytes the
    others are counted and said in a last line (``limit``), as is a stop. A file described is removed at once.

    ``failed``: the folders whose step failed or ran too long, with why. What such a step left may be cut halfway:
    each of its files is said (``refused``, that reason) and removed, never read or hashed.

    A folder that could not be listed or an entry that could not be looked at is said as well (``refused``,
    ``unlistable: <error>`` or ``unreadable: <error>``) and counted: what was not seen is never taken for nothing.

    ``marked``: what goes on the line of each file kept, when the whole run is in doubt (a 7-Zip that ended with an
    error, ``partial_after_error``)."""
    failed = failed or {}
    kept = refused = left = total = 0
    over: str | None = None
    with open(output, "xb") as out:     # a file of its own: never one that is there already
        for row in first:
            out.write(orjson.dumps(row) + b"\n")
        for top in tops:
            errors: list[tuple[str, str]] = []
            for name, path, found in _entries(top, errors):
                if stat.S_ISDIR(found.st_mode) and not local_path.linked(found):
                    continue
                if kept + refused >= most:
                    over, left = over or "files_max", left + 1
                    continue
                if top.name in failed:
                    refused += 1
                    head = {"kind": "refused", "tool": tool, "name": _shown(name)[:1000], "reason": failed[top.name]}
                    if by_folder:
                        head["protocol"] = top.name
                    out.write(orjson.dumps(head) + b"\n")
                    if stat.S_ISREG(found.st_mode) and not local_path.linked(found):
                        with contextlib.suppress(OSError):
                            path.unlink()
                    continue
                if stat.S_ISREG(found.st_mode) and not local_path.linked(found) and total + found.st_size > budget:
                    over, left = "bytes_max", left + 1
                    continue
                described = _described(path, work)
                head: dict[str, Any] = {"kind": described.pop("kind"), "tool": tool, "name": _shown(name)[:1000]}
                if by_folder:
                    head["protocol"] = top.name
                if head["kind"] == "object":
                    kept += 1
                    total += described["size"]
                    head.update(marked or {})
                    with contextlib.suppress(OSError):
                        path.unlink()
                else:
                    refused += 1
                out.write(orjson.dumps({**head, **described}) + b"\n")
            for name, why in errors:
                if kept + refused >= most:
                    over, left = over or "files_max", left + 1
                    continue
                refused += 1
                unseen = {"kind": "refused", "tool": tool, "name": _shown(name)[:1000], "reason": why}
                if by_folder:
                    unseen["protocol"] = top.name
                out.write(orjson.dumps(unseen) + b"\n")
        if over is not None or stopped is not None:
            out.write(orjson.dumps({"kind": "limit", "tool": tool, "reason": stopped or over, "kept": kept,
                                    "left": left}) + b"\n")
    return [(key, {"kept": kept, "refused": refused, "left": left, "bytes": total, "limit": stopped or over})]


def _objects(tops: Sequence[Path], output: Path, work: Path, *, budget: int, code: int, said: str,
             stopped: str | None, failed: Sequence[dict[str, Any]] = ()) -> list[tuple[str, Any]]:
    """tshark_objects: a line per file tshark cut out of the capture, with the protocol that carried it. A protocol
    whose run failed says so first (``run_error``), with how it ended and what tshark printed: the files of the
    others are still described."""
    why = {f["step"]: "step_failed" if f["exit_code"] is not None else "time_limit" for f in failed}
    first = [{"kind": "run_error", "tool": "tshark", "protocol": f["step"], "exit_code": f["exit_code"],
              "reason": why[f["step"]], "said": _shown((f["said"] or "")[-300:])} for f in failed]
    # what a failed protocol left may be cut halfway: said, never taken as a file the capture carried
    return _manifest(tops, output, work, tool="tshark", key="objects", most=OBJECTS_MAX, budget=budget,
                     stopped=stopped, first=first, by_folder=True, failed=why)


def _members(tops: Sequence[Path], output: Path, work: Path, *, budget: int, code: int, said: str,
             stopped: str | None, failed: Sequence[dict[str, Any]] = ()) -> list[tuple[str, Any]]:
    """7z: a line per member 7-Zip extracted. A run that ended with an error (a wrong or missing password, a
    damaged archive) says so first, with what 7-Zip printed: the members it did extract are still described, each
    marked ``partial_after_error`` with why (patch 9-1). 7-Zip leaves the member it was writing when the error came
    as far as it got, and does not say which: none of them is taken for whole."""
    first = []
    marked = None
    if code != 0:
        marked = {"partial_after_error": True, "partial_reason": stopped or f"exit_code_{code}"}
    if code != 0 and stopped is None:
        first.append({"kind": "run_error", "tool": "7z", "exit_code": code,
                      "reason": "password" if PASSWORD.search(said or "") else "error",
                      "said": _shown((said or "")[-300:])})
    return _manifest(tops, output, work, tool="7z", key="members", most=MEMBERS_MAX, budget=budget,
                     stopped=stopped, first=first, marked=marked)


def _mailboxes(tops: Sequence[Path], output: Path, work: Path, *, budget: int, code: int, said: str,
               stopped: str | None, failed: Sequence[dict[str, Any]] = ()) -> list[tuple[str, Any]]:
    """readpst: the mbox files it wrote (one per folder of the PST), one after the other, as much of them as the
    mail parser reads (``parsers.mail.FILE_MAX``); which folders were taken is the run's to say (``more``)."""
    from casestrata.core.parsers.mail import FILE_MAX
    most = min(budget, FILE_MAX)
    folders: list[dict[str, Any]] = []
    total = 0
    with open(output, "xb") as out:
        for top in tops:
            errors: list[tuple[str, str]] = []
            for name, path, found in _entries(top, errors):
                if stat.S_ISDIR(found.st_mode) and not local_path.linked(found):
                    continue
                shown: dict[str, Any] = {"name": _shown(name)[:200]}
                try:
                    handle = open_output(path, work)
                except Refused as exc:
                    folders.append({**shown, "taken": False, "reason": exc.reason})
                    continue
                except OSError as exc:
                    folders.append({**shown, "taken": False, "reason": f"unreadable: {type(exc).__name__}"})
                    continue
                with handle:
                    size = os.fstat(handle.fileno()).st_size
                    head = handle.read(5)
                    if head != b"From ":
                        folders.append({**shown, "taken": False, "reason": "not_mbox", "bytes": size})
                    elif total + size + 1 > most:
                        folders.append({**shown, "taken": False, "reason": "bytes_max", "bytes": size})
                    else:
                        out.write(head)
                        written, last = len(head), head[-1:]
                        for chunk in iter(lambda: handle.read(1 << 20), b""):
                            out.write(chunk)
                            written, last = written + len(chunk), chunk[-1:]
                        if last != b"\n":         # the next folder's first From_ line starts a line of its own
                            out.write(b"\n")
                            written += 1
                        total += written
                        folders.append({**shown, "taken": True, "bytes": written})
                with contextlib.suppress(OSError):
                    path.unlink()
            # what could not be listed or looked at: said, never taken for a PST with fewer folders
            folders += [{"name": _shown(name)[:200], "taken": False, "reason": why} for name, why in errors]
    if stopped is not None:
        folders.append({"name": "", "taken": False, "reason": stopped})
    return [("mailboxes", {"folders": folders[:200], "count": len(folders), "bytes": total})]


COLLECTORS: dict[str, Callable[..., list[tuple[str, Any]]]] = {
    "objects": _objects, "members": _members, "mailboxes": _mailboxes}


