"""A first look at a file or a piece of text that may be hostile (Sprint 3, Pillar 2): read, never run.

Nothing here runs, loads or evaluates what it is given: no ``eval``, no ``exec``, no program started, no
module imported from it. A PE is read by ``pefile`` from bytes in memory (``PE(data=...)``), a script as
text. Every input is cut to a size first, and so is everything made from it, so that a file made to be
large, or a script made to decode into itself again and again, ends where the limits say.

    triage(data, name)  the bytes of a file
        kind            pe, text or binary
        pe              sections (entropy; ``high_entropy`` at ``ENTROPY_HIGH`` and above: packed or
                        encrypted, or compressed data), compile time (the header's TimeDateStamp: the
                        linker writes it and anyone can change it), imphash, whether the security
                        directory holds something (Authenticode there, not that it is valid), and the
                        imported functions that fall in ``API_CATEGORIES``
        strings         ASCII and UTF-16LE runs: how many, and the first of them
        iocs            URLs, IP addresses (public and private apart), domains, registry keys and command
                        lines found in the strings or the text
        decoded         the layers ``deobfuscate`` took off a script (or off a command line among the
                        strings of a binary)
    triage_text(text)   a command line or a script given as text: iocs and decoded

``deobfuscate`` takes off what a script hides itself under: PowerShell ``-EncodedCommand`` (Base64 of
UTF-16LE, by any prefix PowerShell takes: ``-e``, ``-enc`` ...), ``FromBase64String``, Base64 and hex runs,
reversed text, and a single-byte XOR over bytes that decode to text with one key. It goes ``DEPTH``
layers down at the most and writes ``OUT_MAX`` characters at the most.

What it says is what the bytes say, read by this code: a lead for a person, marked untrusted where it is
shown (MCP ``static_triage``), never a verdict.
"""
from __future__ import annotations

import base64
import binascii
import collections
import hashlib
import ipaddress
import itertools
import math
import re
from datetime import datetime, timezone
from typing import Any

MAX_BYTES = 64 * 2**20          # bytes of a file looked at; the rest is said to be cut
TEXT_MAX = 2**20                # characters of a text looked at
STRING_MIN = 5
STRING_MAX = 1024               # characters of one string kept
STRINGS_SHOWN = 60              # strings given back as samples
STRINGS_SCANNED = 8 * 2**20     # characters of strings looked at for IOCs
IOC_MAX = 100                   # of each kind
DEPTH = 3                       # layers of deobfuscation
OUT_MAX = 64 * 1024             # characters of decoded text, all layers together
CANDIDATES = 16                 # encoded runs tried at one layer
RUN_MAX = 4 * OUT_MAX           # characters of one encoded run decoded (a multiple of 4)
SCRIPTS_IN_BINARY = 8           # command lines among a binary's strings that are decoded
ENTROPY_HIGH = 7.0
SECTIONS_MAX = 96
IMPORTS_MAX = 8192              # imported functions looked at
PRINTABLE = 0.9                 # share of printable characters for bytes to be text
XOR_PRINTABLE = 0.95
EXCERPT = 120

# Imported functions by what they are used for in malware. A name that ends in ``*`` is a prefix; any
# other also matches its ``A`` and ``W`` forms.
API_CATEGORIES: dict[str, tuple[str, ...]] = {
    "injection": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
                  "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
                  "NtWriteVirtualMemory", "RtlCreateUserThread", "NtCreateThreadEx"),
    "network": ("WinHttp*", "InternetOpen*", "InternetConnect*", "InternetReadFile", "HttpOpenRequest*",
                "HttpSendRequest*", "URLDownloadToFile*", "WSAStartup", "connect", "socket", "send", "recv",
                "gethostbyname", "getaddrinfo", "DnsQuery*"),
    "credentials": ("MiniDumpWriteDump", "LsaEnumerateLogonSessions", "LsaGetLogonSessionData",
                    "LsaRetrievePrivateData", "CryptUnprotectData", "CredEnumerate*", "CredRead*", "SamIConnect"),
    "persistence": ("RegSetValueEx*", "RegCreateKeyEx*", "CreateService*", "ChangeServiceConfig*",
                    "SetWindowsHookEx*"),
    "evasion": ("VirtualProtect", "VirtualProtectEx", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                "AmsiScanBuffer", "NtQueryInformationProcess", "EtwEventWrite", "NtSetInformationThread"),
}

_ASCII = re.compile(rb"[\x20-\x7e]{%d,%d}" % (STRING_MIN, STRING_MAX))
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,%d}" % (STRING_MIN, STRING_MAX))
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>`\x00]{3,2000}")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4}){0,6}(?![\w:])"
                   r"|(?<![\w:])::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}(?![\w:])")
_DOMAIN = re.compile(r"(?i)(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}(?![\w-])")
_REGISTRY = re.compile(r"(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)"
                       r"(?::)?\\[^\s\"'<>\x00]{1,512}"
                       r"|\b(?:SOFTWARE|SYSTEM\\CurrentControlSet)\\[^\s\"'<>\x00]{3,512}")
_COMMAND = re.compile(r"(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s+/[ckr]|rundll32(?:\.exe)?|"
                      r"regsvr32(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|certutil(?:\.exe)?|"
                      r"bitsadmin(?:\.exe)?|schtasks(?:\.exe)?|wmic(?:\.exe)?)\b[^\r\n\x00]{0,500}")
# what a file name ends in, not a top-level domain: "kernel32.dll" is no domain
NOT_TLD = frozenset({"exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "txt", "log", "ini", "cfg", "conf", "config",
                     "dat", "tmp", "bin", "bak", "lnk", "zip", "rar", "gz", "tar", "png", "jpg", "jpeg", "gif", "bmp",
                     "ico", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "htm", "html", "xml", "json",
                     "yaml", "yml", "csv", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
                     "hta", "py", "pyc", "php", "asp", "aspx", "jsp", "pdb", "manifest", "mui", "msi", "cab", "inf",
                     "evtx", "pf", "db", "sqlite", "pst", "ost", "eml", "mbox", "lib", "obj", "pch", "res", "rc",
                     "cpp", "hpp", "c", "h", "cs", "rs", "go", "java", "class", "jar", "net", "length", "value",
                     "name", "text", "data", "item", "count", "string", "object", "type", "get", "set", "invoke"})
# top-level domains taken as such besides every two-letter one (country codes): a dotted name of code
# ("System.Net.WebClient") is not reported as a domain
TLDS = frozenset({"com", "net", "org", "info", "biz", "xyz", "top", "online", "site", "club", "app", "dev", "cloud",
                  "live", "tech", "pro", "onion", "local", "lan", "internal", "corp", "home", "intra", "gov", "edu",
                  "mil", "int", "shop", "store", "space", "website", "icu", "work", "link", "click", "buzz", "fun",
                  "monster", "cyou", "rest", "bond", "sbs", "cfd", "quest", "life", "world", "today", "news",
                  "email", "digital", "network", "services", "support", "host", "page", "blog", "mobi", "name",
                  "asia", "global", "media", "zone", "run", "lol", "win", "bid", "loan", "date", "download",
                  "stream", "trade", "party", "review", "science", "racing", "accountant", "men", "gq", "tk"})
NOT_DOMAIN_HEAD = frozenset({"system", "this", "self"})

# PowerShell takes any prefix of -EncodedCommand from -e on (and -ec)
_ENCODED = re.compile(r"(?i)(?:^|[\s\"'])[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
                      r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})")
_FROM_BASE64 = re.compile(r"(?i)FromBase64String\s*\(\s*[\"']([A-Za-z0-9+/\s]{8,}={0,2})[\"']")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}){12,}(?![0-9a-f])|(?:0x[0-9a-f]{2}[\s,]*){12,}")
_KEYWORDS = ("powershell", "invoke-", "iex", "downloadstring", "downloadfile", "frombase64string", "new-object",
             "http://", "https://", "cmd.exe", "net.webclient", "start-process", "-join", "system.", "hidden")


def entropy(data: bytes) -> float:
    """Shannon entropy in bits a byte (0 to 8)."""
    if not data:
        return 0.0
    counts = collections.Counter(data)
    size = len(data)
    return -sum(n / size * math.log2(n / size) for n in counts.values())


def _printable(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return good / len(text)


def _as_text(raw: bytes) -> str | None:
    """Bytes as text when they read as text: UTF-16LE (every other byte zero, as PowerShell encodes),
    else UTF-8, else Latin-1. None when what they read as is mostly not printable."""
    if not raw:
        return None
    candidates = []
    if len(raw) >= 4 and raw[1::2].count(0) >= len(raw) // 2 * 0.9:
        candidates.append(raw.decode("utf-16-le", "replace"))
    try:
        candidates.append(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        if exc.start >= len(raw) - 3:    # a character cut where the bytes were cut
            candidates.append(raw[:exc.start].decode("utf-8", "replace"))
        else:
            candidates.append(raw.decode("latin-1"))
    for text in candidates:
        if _printable(text) >= PRINTABLE:
            return text
    return None


# --- IOCs -----------------------------------------------------------------------------------------

def _add(found: dict[str, list[str]], kind: str, value: str) -> None:
    kept = found.setdefault(kind, [])
    if value not in kept and len(kept) < IOC_MAX:
        kept.append(value)


def iocs(texts: list[str]) -> dict[str, list[str]]:
    """URLs, IP addresses, domains, registry keys and command lines in ``texts``. Values, not verdicts:
    a private address or an internal name is kept apart (``ip_private``) so that it is never sent out."""
    found: dict[str, list[str]] = {}
    for text in texts:
        for match in _URL.finditer(text):
            _add(found, "url", match.group(0).rstrip(".,;:)]}'\""))
        for match in _IPV4.finditer(text):
            try:
                address = ipaddress.IPv4Address(match.group(0))
            except ValueError:
                continue
            _add(found, "ip_public" if address.is_global else "ip_private", str(address))
        for match in _IPV6.finditer(text):
            try:
                address6 = ipaddress.IPv6Address(match.group(0))
            except ValueError:
                continue
            _add(found, "ip_public" if address6.is_global else "ip_private", str(address6))
        for match in _DOMAIN.finditer(text):
            value = match.group(0).lower()
            tld = value.rsplit(".", 1)[1]
            if tld not in NOT_TLD and (len(tld) == 2 or tld in TLDS) and value.split(".", 1)[0] not in NOT_DOMAIN_HEAD:
                _add(found, "domain", value)
        for match in _REGISTRY.finditer(text):
            _add(found, "registry", match.group(0)[:STRING_MAX])
        for match in _COMMAND.finditer(text):
            _add(found, "command", match.group(0).strip()[:STRING_MAX])
    return found


# --- deobfuscation ----------------------------------------------------------------------------------

def _b64(text: str) -> bytes | None:
    body = re.sub(r"\s+", "", text[:RUN_MAX * 2])
    if len(body) > RUN_MAX:              # what decodes past what can be shown is not decoded
        body = body[:RUN_MAX]
    else:
        body += "=" * (-len(body) % 4)
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None


_XOR_TABLES = [bytes(b ^ key for b in range(256)) for key in range(256)]
_PRINTABLE_BYTES = bytes([9, 10, 13, *range(0x20, 0x7f)])
# the most frequent characters of English text and of commands: a key one bit off still turns letters into
# letters, but seldom into these
_WORDY_BYTES = b" etaoinsrhldcumETAOINSRHLDCUM./:-\\"
WORDY_MARGIN = 0.15             # how much more like words a XOR reading must be than the plain one


_HINTS = (*_KEYWORDS, "cmd", ".exe", ".dll", ".ps1", "whoami", "net ", "/c ", "http", "reg ", "rundll32",
          "certutil", "schtasks", "bitsadmin", "mshta", "wscript", "regsvr32")


def _hints(text: str) -> int:
    lowered = text[:4096].lower()
    return sum(hint in lowered for hint in _HINTS)


def _wordy(raw: bytes) -> float:
    """The share of the commonest characters of text: text reads mostly so, a XOR-ed text far less."""
    return 1 - len(raw.translate(None, _WORDY_BYTES)) / len(raw) if raw else 0.0


def _xor(raw: bytes) -> tuple[int, str, float] | None:
    """The key that turns ``raw`` into text most like words, when one turns it into text at all: (key, text,
    how wordy). ``bytes.translate``: no code of the input is run, and 255 keys over a sample cost little."""
    if len(raw) < 8:
        return None
    best: tuple[float, int] | None = None
    sample = raw[:4096]
    for key in range(1, 256):
        turned = sample.translate(_XOR_TABLES[key])
        if 1 - len(turned.translate(None, _PRINTABLE_BYTES)) / len(sample) < XOR_PRINTABLE:
            continue
        score = _wordy(turned)
        if best is None or score > best[0]:
            best = (score, key)
    if best is None:
        return None
    return best[1], raw.translate(_XOR_TABLES[best[1]]).decode("latin-1"), best[0]


def _decoded_bytes(raw: bytes | None, method: str) -> tuple[str, str] | None:
    """(method, text) for bytes that read as text, or as text under a single-byte XOR: the XOR reading is
    taken when the bytes are no text, or when it reads far more like words than the bytes do as they are."""
    if not raw:
        return None
    text = _as_text(raw)
    keyed = _xor(raw)
    # bytes that read as text already are read under a key only when that names more of what scripts and
    # commands are made of: Base64 or any run of letters reads "like words" under some key as well
    if keyed is not None and text is not None:
        plain = _wordy(text[:4096].encode("utf-8", "replace"))
        if not (keyed[2] > plain + WORDY_MARGIN and _hints(keyed[1]) > _hints(text)):
            keyed = None
    if keyed is not None:
        return f"{method}+xor(0x{keyed[0]:02x})", keyed[1]
    if text is not None:
        return method, text
    return None


def _layers(text: str) -> list[tuple[str, str, str]]:
    """What can be taken off ``text`` at one layer: (method, the run it came from, the text it is)."""
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    def keep(method: str, run: str, made: tuple[str, str] | None) -> None:
        if made is not None and made[1].strip() and made[1] not in seen and made[1] != text:
            seen.add(made[1])
            out.append((made[0], run, made[1]))

    # every kind of run is cut to CANDIDATES before it is decoded (patch 8-1: these two were not)
    for match in itertools.islice(_ENCODED.finditer(text), CANDIDATES):
        raw = _b64(match.group(1))
        if raw is not None:
            keep("powershell_encoded", match.group(1), ("powershell_encoded", raw.decode("utf-16-le", "replace")))
    for match in itertools.islice(_FROM_BASE64.finditer(text), CANDIDATES):
        keep("frombase64string", match.group(1), _decoded_bytes(_b64(match.group(1)), "frombase64string"))
    for match in itertools.islice(_BASE64.finditer(text), CANDIDATES):
        if any(match.group(0) in run for _, run, _ in out):
            continue
        keep("base64", match.group(0), _decoded_bytes(_b64(match.group(0)), "base64"))
    for match in itertools.islice(_HEX.finditer(text), CANDIDATES):
        digits = re.sub(r"(?i)0x|[\s,]", "", match.group(0)[:RUN_MAX * 2])[:RUN_MAX]
        digits = digits[:len(digits) - len(digits) % 2]
        try:
            raw = bytes.fromhex(digits)
        except ValueError:
            continue
        keep("hex", match.group(0), _decoded_bytes(raw, "hex"))
    lowered = text.lower()
    reversed_text = text[::-1]
    if sum(k in reversed_text.lower() for k in _KEYWORDS) > sum(k in lowered for k in _KEYWORDS):
        keep("reversed", text, ("reversed", reversed_text))
    return out[:CANDIDATES]


def deobfuscate(text: str) -> dict[str, Any]:
    """The layers under ``text``, ``DEPTH`` down at the most and ``OUT_MAX`` characters in all."""
    layers: list[dict[str, Any]] = []
    room = OUT_MAX
    cut = False
    todo: list[tuple[int, str]] = [(1, text[:TEXT_MAX])]
    while todo:
        depth, current = todo.pop(0)
        for method, run, made in _layers(current):
            if room <= 0:
                cut = True
                break
            shown = made[:room]
            cut = cut or len(shown) < len(made)
            room -= len(shown)
            layers.append({"depth": depth, "method": method, "from": run[:EXCERPT], "text": shown})
            if depth < DEPTH:
                todo.append((depth + 1, shown))
            elif _layers(shown):
                cut = True               # more lies under it than is taken off
        if room <= 0:
            cut = True
            break
    return {"layers": layers, "cut": cut}


# --- PE ---------------------------------------------------------------------------------------------

def _category_of(name: str) -> list[str]:
    hits = []
    for category, patterns in API_CATEGORIES.items():
        for pattern in patterns:
            if pattern.endswith("*"):
                if name.startswith(pattern[:-1]):
                    hits.append(category)
                    break
            elif name == pattern or name in (pattern + "A", pattern + "W"):
                hits.append(category)
                break
    return hits


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value).replace("\x00", "").strip()[:STRING_MAX]


def pe_triage(data: bytes) -> dict[str, Any] | None:
    """The PE header's facts, or None when ``data`` is no PE. Bytes only: pefile reads them from memory."""
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    import pefile  # the wheel is imported where it is used

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:     # bytes an attacker may have written: whatever pefile raises
        return {"error": f"{type(exc).__name__}: {exc}"[:200]}
    try:
        return _pe_facts(pe, pefile)
    except Exception as exc:     # what pefile raises reading what the constructor let through: said, not raised
        return {"error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        pe.close()


def _pe_facts(pe: Any, pefile: Any) -> dict[str, Any]:
    header = pe.FILE_HEADER
    stamp = int(header.TimeDateStamp)
    out: dict[str, Any] = {
        "machine": pefile.MACHINE_TYPE.get(header.Machine, hex(header.Machine)),
        "is_dll": bool(header.Characteristics & 0x2000),
        "compile_time": datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace("+00:00", "Z") if stamp else None,
        "sections": [],
    }
    for section in pe.sections[:SECTIONS_MAX]:
        value = round(float(section.get_entropy()), 3)
        out["sections"].append({"name": _text(section.Name), "raw_size": int(section.SizeOfRawData),
                                "virtual_size": int(section.Misc_VirtualSize), "entropy": value,
                                "high_entropy": value >= ENTROPY_HIGH,
                                "executable": bool(section.Characteristics & 0x20000000),
                                "writable": bool(section.Characteristics & 0x80000000)})
    out["high_entropy_sections"] = [s["name"] for s in out["sections"] if s["high_entropy"]]
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:            # a directory pefile cannot read: what the headers said is kept
        pass
    try:
        out["imphash"] = pe.get_imphash() or None
    except Exception:
        out["imphash"] = None
    try:
        security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        out["authenticode_present"] = bool(security.VirtualAddress and security.Size)
    except (AttributeError, IndexError):
        out["authenticode_present"] = False
    suspicious: dict[str, list[str]] = {}
    count = 0
    dlls = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[:IMPORTS_MAX]:
        dlls.append(_text(entry.dll))
        for imported in entry.imports:
            count += 1
            if count > IMPORTS_MAX:
                break
            if imported.name is None:
                continue
            name = _text(imported.name)
            for category in _category_of(name):
                if name not in suspicious.setdefault(category, []):
                    suspicious[category].append(name)
    out["imports"] = {"dlls": dlls[:256], "functions": count}
    out["suspicious_apis"] = suspicious
    warnings = pe.get_warnings()
    if warnings:
        out["warnings"] = [str(w)[:200] for w in warnings[:3]]
    return out


# --- the whole -----------------------------------------------------------------------------------

def strings(data: bytes) -> tuple[list[str], int, int]:
    """(the strings, ASCII count, UTF-16LE count), within ``STRINGS_SCANNED`` characters."""
    found: list[str] = []
    room = STRINGS_SCANNED
    ascii_count = utf16_count = 0
    for match in _ASCII.finditer(data):
        ascii_count += 1
        if room > 0:
            found.append(match.group(0).decode("ascii"))
            room -= len(found[-1])
    for match in _UTF16.finditer(data):
        utf16_count += 1
        if room > 0:
            found.append(match.group(0).decode("utf-16-le"))
            room -= len(found[-1])
    return found, ascii_count, utf16_count


def triage(data: bytes, name: str | None = None) -> dict[str, Any]:
    """The first look at the bytes of one file. ``data`` beyond ``MAX_BYTES`` is not looked at."""
    size = len(data)
    cut = size > MAX_BYTES
    body = bytes(data[:MAX_BYTES])
    out: dict[str, Any] = {"name": name, "size": size, "sha256": hashlib.sha256(data).hexdigest(),
                           "looked_at_bytes": len(body), "cut": cut, "untrusted": True}
    pe = pe_triage(body)
    head = body[:65536]
    start = 2 if body[:2] == b"\xff\xfe" else 3 if body[:3] == b"\xef\xbb\xbf" else 0    # a byte order mark
    text = None if pe is not None else _as_text(body[start:start + TEXT_MAX * 2])
    if pe is not None:
        out["kind"] = "pe"
        out["pe"] = pe
    elif text is not None:
        out["kind"] = "text"
    else:
        out["kind"] = "binary"
        out["entropy"] = round(entropy(head), 3)
    if text is not None:
        out["iocs"] = iocs([text[:TEXT_MAX]])
        out["decoded"] = deobfuscate(text)
        out["iocs"] = _merged(out["iocs"], iocs([layer["text"] for layer in out["decoded"]["layers"]]))
        return out
    found, ascii_count, utf16_count = strings(body)
    out["strings"] = {"ascii": ascii_count, "utf16le": utf16_count, "samples": found[:STRINGS_SHOWN]}
    out["iocs"] = iocs(found)
    scripts = [s for s in found if _ENCODED.search(s) or _FROM_BASE64.search(s)][:SCRIPTS_IN_BINARY]
    if scripts:
        decoded = deobfuscate("\n".join(scripts))
        out["decoded"] = decoded
        out["iocs"] = _merged(out["iocs"], iocs([layer["text"] for layer in decoded["layers"]]))
    return out


def triage_text(text: str) -> dict[str, Any]:
    """The first look at a command line or a script given as text."""
    cut = len(text) > TEXT_MAX
    body = text[:TEXT_MAX]
    decoded = deobfuscate(body)
    found = _merged(iocs([body]), iocs([layer["text"] for layer in decoded["layers"]]))
    return {"kind": "text", "size": len(text), "cut": cut, "iocs": found, "decoded": decoded, "untrusted": True}


def _merged(first: dict[str, list[str]], second: dict[str, list[str]]) -> dict[str, list[str]]:
    out = {kind: list(values) for kind, values in first.items()}
    for kind, values in second.items():
        for value in values:
            _add(out, kind, value)
    return out
