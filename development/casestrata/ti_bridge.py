"""casestrata-ti-bridge: looks a request file up online and writes the answer file (Sprint 3, Pillar 3).

The case's PC asks no service anything (``casestrata.core`` holds no network client). A person exports
``enrichment_req.json`` there (``casestrata enrich export``), carries it to a PC that may go online, and runs

    casestrata-ti-bridge enrichment_req.json -o enrichment_res.json

which asks the services whose keys are set and writes the answer file ``casestrata enrich import`` takes back:

    VirusTotal v3   VT_API_KEY          files/{sha256}, ip_addresses/{ip}, domains/{domain}
    AbuseIPDB v2    ABUSEIPDB_API_KEY   check?ipAddress={ip} (addresses only)
    OTX             OTX_API_KEY         indicators/{file|IPv4|IPv6|domain}/{value}/general

Before anything is asked, every item of the request is held again to the fourth grade
(``enrichment.grade4``): one item that is not (a private address, an inside name, a mail address, a path, a
value that is not a SHA-256) and the whole run stops with no request sent. Only the indicator's value leaves,
in the path or the query of an HTTPS request with the key in a header; the request's cites, case and approval
stay. ``--dry-run`` says what would be asked and asks nothing.

What a service answers is untrusted: its size is capped, it is read as JSON and only the fields named here are
taken, clipped to what the answer file allows. Redirects are not followed. Requests to one service are paced
(``--min-interval``, else the service's own), a 429 waits for ``Retry-After`` (60 s at most) and is tried
again, as a 5xx is; a 404 is the service not knowing the indicator (``unknown``); a 401 or 403 stops that
service for the rest of the run. What could not be asked is said on standard error, never in the file.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import math
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from casestrata.core import enrichment
from casestrata.core.errors import CaseStrataError

REQUEST_MAX = 4 * 1024 * 1024       # bytes of a request file (2,000 indicators fit in far less)
BASE_MAP_MAX = 64 * 1024            # bytes of a base URL map (three addresses)
BODY_MAX = 2 * 1024 * 1024          # bytes of one service's answer
TIMEOUT_S = 15.0
RETRIES = 2                         # more tries after a 429 or a 5xx
RETRY_AFTER_MAX = 60.0
RETRY_WAIT_S = 5.0                  # before trying again after a 5xx, times the try
EXIT_PARTIAL = 4                    # the file was written, but some indicators could not be asked
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
TEXT = {"summary": 2000, "tag": 100, "reference_url": 2000}
TAGS_MAX = 50


@dataclass(frozen=True)
class Provider:
    name: str
    env: str
    base: str
    kinds: tuple[str, ...]
    interval: float                 # seconds between two requests (the free tier's pace)


PROVIDERS = {
    "virustotal": Provider("virustotal", "VT_API_KEY", "https://www.virustotal.com/api/v3",
                           ("sha256", "ip", "domain"), 15.0),
    "abuseipdb": Provider("abuseipdb", "ABUSEIPDB_API_KEY", "https://api.abuseipdb.com/api/v2", ("ip",), 1.0),
    "otx": Provider("otx", "OTX_API_KEY", "https://otx.alienvault.com/api/v1", ("sha256", "ip", "domain"), 1.0),
}


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sleep(seconds: float) -> None:
    if seconds > 0:
        time.sleep(seconds)


# --- the request file ------------------------------------------------------------------------------------------

def _bounded(path: str | os.PathLike[str], most: int, field: str) -> bytes:
    """The bytes of ``path``, refused by its size (``too_large``) before it is read, and never more than ``most``
    of them read should it grow meanwhile."""
    with open(path, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > most:
            raise _invalid(f"{field} 파일은 {most:,}바이트 이하입니다", field=field, reason="too_large")
        data = handle.read(most + 1)
    if len(data) > most:
        raise _invalid(f"{field} 파일은 {most:,}바이트 이하입니다", field=field, reason="too_large")
    return data


def read_request(data: bytes) -> tuple[str, list[tuple[str, str]]]:
    """(the file's SHA-256, its indicators) when every item is of the fourth grade; else nothing is asked."""
    if len(data) > REQUEST_MAX:
        raise _invalid(f"요청 파일은 {REQUEST_MAX // (1024 * 1024)}MiB 이하입니다", reason="too_large")
    try:
        body = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _invalid("요청 파일은 UTF-8 JSON입니다", reason="not_json") from None
    if not isinstance(body, dict) or body.get("schema_version") != enrichment.SCHEMA_VERSION:
        raise _invalid(f"schema_version {enrichment.SCHEMA_VERSION}의 요청 파일이 아닙니다", reason="schema_version")
    unknown = sorted(set(body) - {"schema_version", "case_id", "approval_uid", "exported_at", "items"})
    if unknown:
        raise _invalid("요청 파일에 모르는 항목이 있습니다", reason="unknown_field", fields=[str(f)[:40] for f in unknown[:10]])
    items = body.get("items")
    if not isinstance(items, list) or not items or len(items) > enrichment.EXPORT_MAX:
        raise _invalid(f"items는 1~{enrichment.EXPORT_MAX}개의 목록입니다", reason="items")
    found: dict[tuple[str, str], None] = {}
    refused = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or set(item) - {"kind", "value", "cites"}:
            refused.append({"index": index, "why": "not_item"})
            continue
        kind = item.get("kind")
        value, why = enrichment.grade4(kind, item.get("value"))
        if why is not None:
            refused.append({"index": index, "kind": str(kind)[:20], "why": why})
            continue
        found[(kind, value)] = None
    if refused:
        # the value is not said back: it is what must not travel
        raise _invalid("4등급이 아닌 지표가 있어 아무것도 조회하지 않았습니다", reason=enrichment.FORBIDDEN,
                       refused=refused[:50], refused_count=len(refused))
    return hashlib.sha256(data).hexdigest(), list(found)


# --- where each question goes -------------------------------------------------------------------------------------

def _base_urls(path: str | None, allow_custom_host: bool = False) -> dict[str, str]:
    """The services' addresses, or those a person maps to others (a local mock): HTTPS, or HTTP to this PC. The key
    of a service goes with each question, so an address on another host than this PC or the service's own is
    refused unless the person says so (``--allow-custom-host``, patch 9): a mock's map left beside the real keys
    sent them to whatever host it named."""
    bases = {name: p.base for name, p in PROVIDERS.items()}
    if path is None:
        return bases
    try:
        given = json.loads(_bounded(path, BASE_MAP_MAX, "base_url_map").decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError):
        raise _invalid("--base-url-map은 {서비스: 주소} JSON 파일입니다", reason="base_url_map") from None
    if not isinstance(given, dict):
        raise _invalid("--base-url-map은 {서비스: 주소} JSON 파일입니다", reason="base_url_map")
    for name, url in given.items():
        if name not in PROVIDERS:
            raise _invalid(f"모르는 서비스입니다(아는 것: {', '.join(PROVIDERS)})", reason="unknown_provider")
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment \
                or any(c.isspace() for c in url):
            raise _invalid("서비스 주소가 올바르지 않습니다", reason="base_url", provider=name)
        if not (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK)):
            raise _invalid("서비스 주소는 HTTPS입니다(HTTP는 이 PC의 127.0.0.1만)", reason="not_https", provider=name)
        own = urlsplit(PROVIDERS[name].base).hostname
        if parts.hostname not in LOOPBACK and parts.hostname != own and not allow_custom_host:
            raise _invalid("이 PC나 서비스 자신이 아닌 호스트에는 API 키를 보내지 않습니다(--allow-custom-host로만)",
                           reason="custom_host", provider=name)
        bases[name] = url.rstrip("/")
    return bases


def question(provider: str, base: str, kind: str, value: str) -> tuple[str, dict[str, str]]:
    """(URL, headers without the key) of one indicator at one service."""
    v = quote(value, safe="")
    if provider == "virustotal":
        part = {"sha256": "files", "ip": "ip_addresses", "domain": "domains"}[kind]
        return f"{base}/{part}/{v}", {"Accept": "application/json"}
    if provider == "abuseipdb":
        return f"{base}/check?ipAddress={v}&maxAgeInDays=90", {"Accept": "application/json"}
    if provider == "otx":
        part = {"sha256": "file", "domain": "domain"}.get(kind) or \
            ("IPv6" if ipaddress.ip_address(value).version == 6 else "IPv4")
        return f"{base}/indicators/{part}/{v}/general", {"Accept": "application/json"}
    raise ValueError(provider)


KEY_HEADER = {"virustotal": "x-apikey", "abuseipdb": "Key", "otx": "X-OTX-API-KEY"}


def reference(provider: str, kind: str, value: str) -> str:
    v = quote(value, safe="")
    if provider == "virustotal":
        part = {"sha256": "file", "ip": "ip-address", "domain": "domain"}[kind]
        return f"https://www.virustotal.com/gui/{part}/{v}"
    if provider == "abuseipdb":
        return f"https://www.abuseipdb.com/check/{v}"
    part = {"sha256": "file", "ip": "ip", "domain": "domain"}[kind]
    return f"https://otx.alienvault.com/indicator/{part}/{v}"


# --- reading what came back (untrusted) -----------------------------------------------------------------------

def _dig(value: Any, *keys: str) -> Any:
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10**9 else 0


def _number(value: Any) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or \
            (isinstance(value, float) and not math.isfinite(value)) or not -1e6 <= value <= 1e6:
        return None
    return value


def _clean(value: Any, limit: int) -> str:
    """A service's text as the answer file may hold it: control characters out, clipped."""
    if not isinstance(value, str):
        return ""
    text = "".join(c if c >= " " or c in "\t" else " " for c in value).strip()
    return text[:limit]


def _tags(values: Any) -> list[str]:
    out: list[str] = []
    for value in values if isinstance(values, list) else []:
        tag = _clean(value, TEXT["tag"])
        if tag and tag not in out:
            out.append(tag)
        if len(out) == TAGS_MAX:
            break
    return out


def read_virustotal(body: Any) -> tuple[str, float | int | None, list[str], str]:
    attributes = _dig(body, "data", "attributes")
    stats = _dig(attributes, "last_analysis_stats")
    if not isinstance(stats, dict):
        return "unknown", None, [], "VirusTotal: 분석 통계 없음"
    bad, odd, good, none = (_count(stats.get(k)) for k in ("malicious", "suspicious", "harmless", "undetected"))
    verdict = ("malicious" if bad >= 3 else "suspicious" if bad + odd >= 1 else "harmless" if good >= 1
               else "undetected")
    tags = _tags(_dig(attributes, "tags"))
    label = _clean(_dig(attributes, "popular_threat_classification", "suggested_threat_label"), TEXT["tag"])
    if label and label not in tags and len(tags) < TAGS_MAX:
        tags.append(label)
    return verdict, bad, tags, f"VirusTotal 엔진 판정: 악성 {bad}, 의심 {odd}, 무해 {good}, 미탐 {none}"


def read_abuseipdb(body: Any) -> tuple[str, float | int | None, list[str], str]:
    data = _dig(body, "data")
    score = _number(_dig(data, "abuseConfidenceScore"))
    if score is None:
        return "unknown", None, [], "AbuseIPDB: 신뢰도 점수 없음"
    reports = _count(_dig(data, "totalReports"))
    listed = _dig(data, "isWhitelisted") is True
    verdict = ("harmless" if listed else "malicious" if score >= 75 else "suspicious" if score >= 25
               else "undetected")
    usage = _clean(_dig(data, "usageType"), TEXT["tag"])
    return verdict, score, [usage] if usage else [], f"AbuseIPDB: 악용 신뢰도 {score}, 신고 {reports}건"


def read_otx(body: Any) -> tuple[str, float | int | None, list[str], str]:
    info = _dig(body, "pulse_info")
    if not isinstance(info, dict):
        return "unknown", None, [], "OTX: 펄스 정보 없음"
    pulses = _count(info.get("count"))
    tags: list[str] = []
    for pulse in info.get("pulses") if isinstance(info.get("pulses"), list) else []:
        for tag in _tags(_dig(pulse, "tags") if isinstance(pulse, dict) else None):
            if tag not in tags and len(tags) < TAGS_MAX:
                tags.append(tag)
    allowed = isinstance(body, dict) and isinstance(body.get("validation"), list) and bool(body["validation"])
    verdict = "harmless" if allowed and not pulses else "suspicious" if pulses else "undetected"
    return verdict, pulses, tags, f"OTX: 관련 펄스 {pulses}개"


READERS: dict[str, Callable[[Any], tuple[str, float | int | None, list[str], str]]] = {
    "virustotal": read_virustotal, "abuseipdb": read_abuseipdb, "otx": read_otx}


# --- asking ---------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is not followed: the key would go where the answer says (and maybe over plain HTTP)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - urllib's signature
        return None


def opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                       _NoRedirect())


class Asked(Exception):
    """An indicator a service could not be asked about (said on standard error, never in the file)."""

    def __init__(self, why: str, *, stop: bool = False) -> None:
        super().__init__(why)
        self.why = why
        self.stop = stop               # the service is stopped for the rest of the run (a key it refuses)


def _get(open_: urllib.request.OpenerDirector, url: str, headers: Mapping[str, str]) -> tuple[int, bytes, Any]:
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with open_.open(request, timeout=TIMEOUT_S) as reply:            # noqa: S310 - https, or the mapped loopback
            body = reply.read(BODY_MAX + 1)
            return reply.status, body, reply.headers
    except urllib.error.HTTPError as exc:
        exc.close()
        return exc.code, b"", exc.headers
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", None)
        raise Asked("timeout" if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError)
                    else f"network:{type(reason or exc).__name__}") from None


def _retry_after(headers: Any, tried: int) -> float:
    raw = headers.get("Retry-After") if headers is not None else None
    try:
        wait = float(raw) if raw is not None else RETRY_WAIT_S * tried
    except ValueError:
        wait = RETRY_WAIT_S * tried
    return min(max(wait, 0.0), RETRY_AFTER_MAX)


class Bridge:
    def __init__(self, keys: Mapping[str, str], bases: Mapping[str, str], *, min_interval: float | None = None,
                 open_: urllib.request.OpenerDirector | None = None) -> None:
        self.keys = dict(keys)
        self.bases = dict(bases)
        self.min_interval = min_interval
        self.open = open_ or opener()
        self.last: dict[str, float] = {}
        self.stopped: dict[str, str] = {}
        self.requests = 0

    def _pace(self, provider: str) -> None:
        interval = PROVIDERS[provider].interval if self.min_interval is None else self.min_interval
        if provider in self.last:
            _sleep(interval - (time.monotonic() - self.last[provider]))
        self.last[provider] = time.monotonic()

    def ask(self, provider: str, kind: str, value: str) -> dict[str, Any]:
        """One row of the answer file, or ``Asked`` (why not)."""
        if provider in self.stopped:
            raise Asked(self.stopped[provider])
        url, headers = question(provider, self.bases[provider], kind, value)
        headers[KEY_HEADER[provider]] = self.keys[provider]
        tried = 0
        while True:
            self._pace(provider)
            self.requests += 1
            status, body, reply_headers = _get(self.open, url, headers)
            tried += 1
            if status in (401, 403):
                self.stopped[provider] = f"http_{status}"
                raise Asked(f"http_{status}", stop=True)
            if (status == 429 or 500 <= status <= 599) and tried <= RETRIES:
                _sleep(_retry_after(reply_headers, tried))
                continue
            break
        row = {"kind": kind, "value": value, "provider": provider, "queried_at": _now(),
               "reference_url": reference(provider, kind, value)}
        if status == 404:
            return {**row, "verdict": "unknown", "score": None, "tags": ["not_found"],
                    "summary": f"{provider}: 기록 없음(404)"}
        if status != 200:
            raise Asked(f"http_{status}")
        if len(body) > BODY_MAX:
            raise Asked("too_large")
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise Asked("not_json") from None
        verdict, score, tags, summary = READERS[provider](parsed)
        return {**row, "verdict": verdict, "score": score, "tags": tags, "summary": summary[:TEXT["summary"]]}


def plan(items: Sequence[tuple[str, str]], providers: Sequence[str]) -> list[tuple[str, str, str]]:
    """(provider, kind, value) of each question: each indicator at each service that takes its kind."""
    return [(p, kind, value) for kind, value in items for p in providers if kind in PROVIDERS[p].kinds]


def run(bridge: Bridge, asked: Sequence[tuple[str, str, str]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    results, failed = [], []
    for provider, kind, value in asked:
        try:
            results.append(bridge.ask(provider, kind, value))
        except Asked as exc:
            failed.append({"provider": provider, "kind": kind, "why": exc.why})
    return results, failed


# --- the command --------------------------------------------------------------------------------------------

def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="casestrata-ti-bridge",
        description="CaseStrata의 TI 요청 파일(enrichment_req.json)을 온라인 TI 서비스에 조회해 결과 파일을 쓴다. "
                    "키: VT_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY")
    parser.add_argument("request", help="casestrata enrich export가 쓴 요청 파일")
    parser.add_argument("-o", "--out", help="쓸 결과 파일(이미 있으면 쓰지 않는다)")
    parser.add_argument("--dry-run", action="store_true", help="물을 것만 말하고 아무것도 묻지 않는다")
    parser.add_argument("--provider", action="append", choices=sorted(PROVIDERS),
                        help="이 서비스만(여러 번 줄 수 있다). 없으면 키가 있는 서비스 모두")
    parser.add_argument("--base-url-map", help="서비스 주소를 바꾸는 JSON 파일(시험용 모의 서버). "
                                               "이 PC(127.0.0.1, localhost)나 서비스 자신의 호스트만")
    parser.add_argument("--allow-custom-host", action="store_true",
                        help="--base-url-map이 다른 호스트를 가리켜도 그곳에 API 키를 보낸다(사람이 확인한 경우만)")
    parser.add_argument("--min-interval", type=float, help="같은 서비스에 보내는 요청 사이의 초(기본은 서비스별)")
    return parser


def _main(args: argparse.Namespace, environ: Mapping[str, str]) -> int:
    if args.min_interval is not None and not (0 <= args.min_interval <= 3600):
        raise _invalid("--min-interval은 0~3600초입니다", field="min_interval")
    if not args.dry_run and not args.out:
        raise _invalid("결과 파일(-o)을 주십시오", field="out")
    data = _bounded(args.request, REQUEST_MAX, "request")
    request_sha, items = read_request(data)
    bases = _base_urls(args.base_url_map, args.allow_custom_host)
    chosen = list(dict.fromkeys(args.provider or PROVIDERS))
    # a key as it was set, less the spaces and line break of the file or the shell it came from
    keys = {p: environ[PROVIDERS[p].env].strip() for p in chosen if environ.get(PROVIDERS[p].env, "").strip()}
    if args.dry_run:
        for provider in chosen:
            print(f"# {provider}: {'키 있음' if provider in keys else '키 없음(' + PROVIDERS[provider].env + ')'}")
        asked = plan(items, chosen)
        for provider, kind, value in asked:
            print(f"GET {question(provider, bases[provider], kind, value)[0]}")
        print(f"지표 {len(items)}개, 물을 것 {len(asked)}건(묻지 않았다)", file=sys.stderr)
        return 0
    if not keys:
        raise CaseStrataError("E_NOT_FOUND", "API 키가 없습니다",
                              {"env": [PROVIDERS[p].env for p in chosen], "reason": "no_api_key"})
    out = Path(args.out)
    if out.exists() or out.is_symlink():
        raise _invalid("결과 파일 자리에 이미 무엇이 있습니다", field="out", reason="exists")
    if not out.parent.is_dir():
        raise _invalid("결과 파일의 폴더가 없습니다", field="out", reason="no_folder")
    bridge = Bridge(keys, bases, min_interval=args.min_interval)
    asked = plan(items, list(keys))
    results, failed = run(bridge, asked)
    for f in failed:
        print(f"조회 실패: {f['provider']} {f['kind']} ({f['why']})", file=sys.stderr)
    if not results:
        print(f"결과가 없어 파일을 쓰지 않았습니다(요청 {bridge.requests}건, 실패 {len(failed)}건)", file=sys.stderr)
        return EXIT_PARTIAL
    body = {"schema_version": enrichment.SCHEMA_VERSION, "request_sha256": request_sha, "results": results}
    with out.open("xb") as handle:
        handle.write(json.dumps(body, ensure_ascii=False, indent=1).encode())
    print(f"결과 {len(results)}건, 실패 {len(failed)}건, 요청 {bridge.requests}건\t{out}")
    return EXIT_PARTIAL if failed else 0


def main(argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")                      # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    args = _parser().parse_args(argv)
    try:
        return _main(args, os.environ if environ is None else environ)
    except CaseStrataError as exc:
        code, line = exc.to_cli()
        print(line, file=sys.stderr)
        return code
    except OSError as exc:
        print(f"E_STORAGE: 파일을 읽거나 쓰지 못했습니다 {json.dumps({'os_error': exc.strerror or type(exc).__name__})}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
