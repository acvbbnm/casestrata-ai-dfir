"""A kill chain checked against the evidence it cites (requirement FR-06.4).

The checks are deterministic: the same chain over the same evidence gives the same answers. Each
check answers once for a chain, ``pass``, ``warn`` or ``fail``, with the steps and citations it is
about:

    citation    every step's citation still reads (its stream is there and sealed), as it was when cited
    time_order  the cause of a link is not later than its effect, by one clock
    basis       a link's basis is not more than its two records carry
    log_gap     no gap of a log lies over a step, or between two linked steps of one machine
    reviewed    the hypotheses the steps rest on were judged by a person, and their rivals are not open

``fail`` is what the evidence contradicts (a citation that does not read, an effect before its cause
with both times certain and of one machine's clock). ``warn`` is what could not be told, or what a
person should look at: a time that is a guess, an effect before its cause by two clocks that may
differ (two hosts, a packet capture and a host), a "direct reference" between two records that share
no value, a gap in between.

A step may cite a row of the $MFT (``fs:``). Its time is not one instant but the span of the row's
$SI and $FN times: the order of a link is contradicted only when no time of the file bears it. Where
$SI is earlier than $FN (a time stomp is suspected) the $FN times alone are taken, and ``time_order``
warns of the step (``timestomp_suspected``). Where the order holds only by a time at which the file was
not written on this disk (a time of access, which any reading sets; a time of modification earlier than
the file was made here, which it brought from where it was copied from), ``time_order`` warns of the link
(``file_time_loose``, patch 4): years of a file's times bore any order, and the check passed in silence.
A step may cite a row of the change journal (``usn:``): the
one instant the change was written, by the same clock as the file rows of its disk (patch 3-1). The other
checks leave a file row and a journal row out: neither is in a log, and their values are not compared
for a basis.

``verify`` only reads. ``record`` writes what it found to ``inv_checks`` (append-only): the tool an AI
runs does both, the screen shows the answers of the moment.
"""
from __future__ import annotations

import json
import sqlite3
from bisect import bisect_left, bisect_right
from collections import defaultdict
from typing import Any

from casestrata.core import digest, ids, reasoning
from casestrata.core.connect import reading
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

CHECKS = ("citation", "time_order", "basis", "log_gap", "reviewed")
UNSURE = ("assumed", "ambiguous")          # a time that is no ground alone for which came first (design spec 6.4)
# What one record can say of the other: the same session, process, file, key, address or account.
SHARED = ("session_id", "process_path", "file_path", "file_hash", "registry_key", "command_line", "domain")
ADDRESSES = ("src_ip", "dst_ip")
ACCOUNTS = ("actor_account", "target_account")
ORDER = {"pass": 0, "warn": 1, "fail": 2}
# Two clocks can be apart by what two wrongly set zones make (UTC-12 to UTC+14), not by days: an
# effect further before its cause than this is no matter of clocks.
CLOCKS_APART_US = 26 * 3600 * 1_000_000
FILE_TIMES = ("si_created_us", "si_modified_us", "si_changed_us", "si_accessed_us",
              "fn_created_us", "fn_modified_us", "fn_changed_us", "fn_accessed_us")
# The times of a $MFT read as it is are UTC by its format; a listing another tool made of it (CSV, a
# bodyfile) writes them in a zone nobody stated, and is a guess as to which of two came first.
FILE_CLOCKS = ("utc_by_format", "explicit_offset")
DETAIL_MAX = 3500
CITES_MAX = 50


def _event(evidence: sqlite3.Connection, cite: str) -> dict[str, Any] | None:
    if not cite.startswith("ev:"):
        return None
    try:
        return store_query.get_event(evidence, cite)
    except CaseStrataError:
        return None


def _file(evidence: sqlite3.Connection, cite: str) -> dict[str, Any] | None:
    """What a cited row of the $MFT (``fs:``) says of time. A file row has eight times, not one: the
    file is there from the earliest (``low_us``) and was last touched at the latest (``high_us``). Where
    $SI is earlier than $FN a time stomp is suspected, and only the $FN times are taken (``stomped``):
    a tool that sets times reaches $SI. Within that span, ``written_low_us`` to ``written_high_us`` is
    when the file was written on this disk (made; modified or changed since it was made): the span an
    order is doubted by (``file_time_loose``). None when the row does not read or has no time."""
    if not cite.startswith("fs:"):
        return None
    try:
        uid = ids.parse_cite(cite).uid
    except CaseStrataError:
        return None
    with reading(evidence):
        row = evidence.execute(
            f"SELECT coalesce(h.name, ''), x.stream_id, x.tz_basis, f.name, f.si_lt_fn, {', '.join('f.' + c for c in FILE_TIMES)} "
            "FROM fs_rows f JOIN fs_sources x ON x.fs_source_id = f.fs_source_id "
            "JOIN streams s ON s.stream_id = x.stream_id LEFT JOIN hosts h ON h.host_id = x.host_id "
            "WHERE f.fs_uid = ? AND s.sealed = 1", (uid,)).fetchone()
    if row is None:
        return None
    stomped = bool(row[4])
    times = {name: value for name, value in zip(FILE_TIMES, row[5:])
             if value is not None and (not stomped or name.startswith("fn_"))}
    if not times:
        return None
    # When the file was written on this disk: made, and modified or changed since. A time of modification
    # earlier than the file was made here came with it from where it was copied or unpacked from, and a
    # time of access says that something read it.
    made = [value for name, value in times.items() if name.endswith("_created_us")]
    written = made + [value for name, value in times.items()
                      if name.endswith(("_modified_us", "_changed_us")) and made and value >= min(made)]
    if not written:
        written = [value for name, value in times.items() if not name.endswith("_accessed_us")] or list(times.values())
    return {"host": row[0], "stream": ("fs", row[1]), "name": row[3], "file": True, "stomped": stomped,
            "low_us": min(times.values()), "high_us": max(times.values()),
            "written_low_us": min(written), "written_high_us": max(written), "ts_unc_us": 0,
            "tz_conf": "exact" if row[2] in FILE_CLOCKS else "assumed"}


def _journal(evidence: sqlite3.Connection, cite: str) -> dict[str, Any] | None:
    """What a cited row of the change journal (``usn:``) says of time: the one instant the change was
    written, by the clock of the disk's host. The journal read as it is is UTC by its format, as the $MFT
    is. None when the row does not read."""
    if not cite.startswith("usn:"):
        return None
    try:
        uid = ids.parse_cite(cite).uid
    except CaseStrataError:
        return None
    with reading(evidence):
        row = evidence.execute(
            "SELECT coalesce(h.name, ''), x.stream_id, x.tz_basis, u.name, u.ts_us FROM usn_rows u "
            "JOIN fs_sources x ON x.fs_source_id = u.fs_source_id JOIN streams s ON s.stream_id = x.stream_id "
            "LEFT JOIN hosts h ON h.host_id = x.host_id WHERE u.usn_uid = ? AND s.sealed = 1", (uid,)).fetchone()
    if row is None:
        return None
    return {"host": row[0], "stream": ("fs", row[1]), "name": row[3], "file": False, "stomped": False,
            "low_us": row[4], "high_us": row[4], "ts_unc_us": 0,
            "tz_conf": "exact" if row[2] in FILE_CLOCKS else "assumed"}


def _timed(events: dict[str, dict[str, Any] | None], files: dict[str, dict[str, Any] | None], cite: str) -> dict[str, Any] | None:
    """The step's record with the span of time it stands for (an event: one instant); None without a time."""
    if cite in files:
        return files[cite]
    event = events.get(cite)
    if not event or event.get("ts_us") is None:
        return None
    return {**event, "low_us": event["ts_us"], "high_us": event["ts_us"]}


def _same(a: Any, b: Any) -> bool:
    if a in (None, "") or b in (None, ""):
        return False
    return str(a).strip().lower() == str(b).strip().lower()


def shared_values(first: dict[str, Any], second: dict[str, Any]) -> list[str]:
    """The names of what two records have in common, as one record referring to the other would."""
    found = [name for name in SHARED if _same(first.get(name), second.get(name))]
    if any(_same(first.get(a), second.get(b)) for a in ADDRESSES for b in ADDRESSES):
        found.append("address")
    if any(_same(first.get(a), second.get(b)) for a in ACCOUNTS for b in ACCOUNTS):
        found.append("account")
    same_host = _same(first.get("host"), second.get("host"))
    if same_host and (_same(first.get("pid"), second.get("pid")) or _same(first.get("pid"), second.get("parent_pid"))
                      or _same(first.get("parent_pid"), second.get("pid"))):
        found.append("process")
    return found


class _Gaps:
    """The gaps of one machine's logs, looked up by time. ``rows`` are (start, end, unit, kind) in the
    order of their start. Beside the starts is kept how far the gaps up to each one reach (the latest end
    among them), which only grows: whether a gap lies over an instant, and which began first, is two
    searches by halving, not a reading of every gap."""
    __slots__ = ("_starts", "_reach", "_labels", "_series")

    def __init__(self, rows: list[tuple[int, int, str, str]]):
        self._starts = [row[0] for row in rows]
        self._labels = [(row[2], row[3]) for row in rows]
        self._reach = self._furthest([row[1] for row in rows])
        of: dict[tuple[str, str], tuple[list[int], list[int]]] = {}
        for start, end, unit, kind in rows:
            starts, ends = of.setdefault((unit, kind), ([], []))
            starts.append(start)
            ends.append(end)
        self._series = {label: (starts, self._furthest(ends)) for label, (starts, ends) in sorted(of.items())}

    @staticmethod
    def _furthest(ends: list[int]) -> list[int]:
        out, far = [], None
        for end in ends:
            far = end if far is None or end > far else far
            out.append(far)
        return out

    def over(self, at: int) -> tuple[str, str] | None:
        """(unit, kind) of the gap that lies over ``at`` (start <= at <= end), the one that began first."""
        began = bisect_right(self._starts, at)                   # the gaps that had begun by then
        first = bisect_left(self._reach, at, 0, began)           # the first of them that had not ended before
        return self._labels[first] if first < began else None

    def between(self, low: int, high: int) -> list[tuple[str, str]]:
        """(unit, kind) of the gaps that lie within ``low``..``high`` or over a part of it (start < high and
        end > low), each once: one search for each log and kind of gap the machine has."""
        found = []
        for label, (starts, reach) in self._series.items():
            began = bisect_left(starts, high)                    # the gaps that began before ``high``
            if began and reach[began - 1] > low:
                found.append(label)
        return found


def _gaps(evidence: sqlite3.Connection, hosts: set[str]) -> dict[str, _Gaps]:
    """host -> the gaps of its logs that have both ends, of the machines in ``hosts`` and no other: read
    by the host, its log units and their gaps (the index ``unit_gaps_unit``)."""
    rows: dict[str, list[tuple[int, int, str, str]]] = defaultdict(list)
    names = sorted(hosts)
    with reading(evidence):
        for at in range(0, len(names), store_query.KEYS_AT_ONCE):
            part = names[at:at + store_query.KEYS_AT_ONCE]
            for host, artifact, channel, start, end, kind in evidence.execute(
                    "SELECT h.name, u.artifact, u.channel, g.start_us, g.end_us, g.kind FROM hosts h "
                    "JOIN log_units u ON u.host_id = h.host_id JOIN unit_gaps g ON g.unit_id = u.unit_id "
                    f"WHERE h.name IN ({', '.join('?' * len(part))}) AND g.start_us IS NOT NULL AND g.end_us IS NOT NULL "
                    "ORDER BY g.start_us, g.gap_id", part):
                rows[host].append((start, end, f"{artifact}/{channel}" if channel else artifact, kind))
    return {host: _Gaps(found) for host, found in rows.items()}


def _answer(items: list[dict[str, Any]]) -> dict[str, Any]:
    result = max((item["result"] for item in items), key=ORDER.__getitem__, default="pass")
    return {"result": result, "items": items}


def verify(evidence: sqlite3.Connection, analysis: sqlite3.Connection, chain_uid: str | None = None) -> dict[str, Any]:
    """Every kill chain (or the one named) checked. E_NOT_FOUND when the named chain is not there."""
    with reading(analysis):
        chains = analysis.execute("SELECT chain_id, chain_uid, name FROM causal_chains WHERE ? IS NULL OR chain_uid = ? "
                                  "ORDER BY chain_id", (chain_uid, chain_uid)).fetchall()
        steps = analysis.execute("SELECT step_id, chain_id, step_uid, position, cite, cite_rev, title FROM chain_steps "
                                 "ORDER BY chain_id, position").fetchall()
        links = analysis.execute("SELECT chain_id, link_uid, from_step_id, to_step_id, basis FROM chain_links "
                                 "ORDER BY link_id").fetchall()
        refs = analysis.execute("SELECT step_id, target_id FROM chain_step_refs WHERE target_kind = 'hypothesis' "
                                "ORDER BY ref_id").fetchall()
        hypotheses = {uid: (hid, parent, status, title) for hid, uid, parent, status, title in analysis.execute(
            "SELECT hypothesis_id, hypothesis_uid, parent_id, status, title FROM inv_hypotheses")}
    if chain_uid is not None and not chains:
        raise CaseStrataError("E_NOT_FOUND", "그런 킬체인이 없습니다", {"chain_uid": str(chain_uid)[:80]})
    by_id = {row[0]: row for row in steps}
    events = {row[4]: _event(evidence, row[4]) for row in steps}
    files = {row[4]: _file(evidence, row[4]) for row in steps if row[4].startswith("fs:")}
    files.update({row[4]: _journal(evidence, row[4]) for row in steps if row[4].startswith("usn:")})
    hosts = {event["host"] for event in events.values() if event and event.get("host")}
    gaps = _gaps(evidence, hosts)
    out = []
    for cid, uid, name in chains:
        mine = [row for row in steps if row[1] == cid]
        joined = [row for row in links if row[0] == cid]
        checks = {"citation": _answer(_citations(evidence, mine)),
                  "time_order": _answer(_order(joined, by_id, events, files)),
                  "basis": _answer(_basis(joined, by_id, events)),
                  "log_gap": _answer(_in_gaps(mine, joined, by_id, events, gaps)),
                  "reviewed": _answer(_reviewed(evidence, analysis, mine, refs, hypotheses))}
        worst = max((check["result"] for check in checks.values()), key=ORDER.__getitem__)
        out.append({"chain": uid, "name": name, "steps": len(mine), "links": len(joined), "result": worst,
                    "checks": [{"check": kind, **checks[kind]} for kind in CHECKS]})
    return {"generation": store_query.generation(evidence), "chains": out}


def _citations(evidence: sqlite3.Connection, steps: list[tuple]) -> list[dict[str, Any]]:
    items = []
    for _, _, uid, _, cite, cite_rev, _ in steps:
        try:
            found = store_query.cited(evidence, cite)
        except CaseStrataError:
            items.append({"result": "fail", "code": "citation_gone", "steps": [uid], "cites": [cite],
                          "detail": "인용한 증거를 지금 읽을 수 없다(스트림이 없거나 봉인되지 않았다)"})
            continue
        if found.interp_rev != cite_rev:
            items.append({"result": "warn", "code": "reinterpreted", "steps": [uid], "cites": [cite],
                          "detail": "인용한 뒤 그 이벤트의 해석이 바뀌었다(재정규화나 시간대 지정)"})
    return items


def _span(us: int) -> str:
    """A length of time as a person says it."""
    seconds = us // 1_000_000
    for unit, size in (("일", 86400), ("시간", 3600), ("분", 60)):
        if seconds >= size:
            whole, rest = divmod(seconds, size)
            below = {"일": ("시간", 3600), "시간": ("분", 60), "분": ("초", 1)}[unit]
            return f"{whole}{unit}" + (f" {rest // below[1]}{below[0]}" if rest // below[1] else "")
    return f"{seconds}초" if seconds else "1초 미만"


def _clock(event: dict[str, Any]) -> str | None:
    """Whose clock wrote the record's time: the host's. None when the record names no host (a packet
    capture, a device's log): its clock is none of the hosts'."""
    host = event.get("host")
    return str(host).strip().lower() if host not in (None, "") else None


def _one_clock(first: dict[str, Any], second: dict[str, Any]) -> bool:
    """Whether one clock wrote the times of both records: the same host, or, when neither names a host,
    the same source (two packets of one capture, two lines of one device's log). A record with a host
    and one without are two clocks, and so are two sources that name no host."""
    one, other = _clock(first), _clock(second)
    if one is None and other is None:
        return first.get("stream") is not None and first.get("stream") == second.get("stream")
    return one == other


def _by_file(*records: dict[str, Any]) -> str:
    """What to say of the times of the file rows among ``records``: which of them the order was told by."""
    rows = [r for r in records if r.get("file")]
    if not rows:
        return ""
    if any(r["stomped"] for r in rows):
        return " 파일 행은 $SI가 $FN보다 일러(타임스톰핑 의심) $FN 시각만으로 봤고, 그 가운데 어느 시각으로도 이 순서가 되지 않는다"
    return " 파일 행은 $SI·$FN 시각 여덟 개 가운데 어느 것으로도 이 순서가 되지 않는다"


def _order(links: list[tuple], steps: dict[int, tuple], events: dict[str, dict[str, Any] | None],
           files: dict[str, dict[str, Any] | None]) -> list[dict[str, Any]]:
    """A step that cites an event is one instant; one that cites a file row is the span of the file's
    times. A link is contradicted when the earliest the cause can be is later than the latest the
    effect can be. One that only a reading of the file, or a time the file brought from elsewhere, keeps
    from being contradicted is not passed in silence: the check warns (``file_time_loose``), for a file
    read years after it was made would bear any order."""
    items = []
    doubted: dict[str, str] = {}                # step uid -> cite, of the file rows judged by $FN alone
    for _, link_uid, cause_id, effect_id, _basis_name in links:
        cause, effect = steps[cause_id], steps[effect_id]
        first, second = _timed(events, files, cause[4]), _timed(events, files, effect[4])
        about = {"link": link_uid, "steps": [cause[2], effect[2]], "cites": [cause[4], effect[4]]}
        for step, record in ((cause, first), (effect, second)):
            if record and record.get("stomped"):
                doubted.setdefault(step[2], step[4])
        if not first or not second:
            items.append({**about, "result": "warn", "code": "time_unknown",
                          "detail": "두 단계 가운데 시각을 알 수 없는 것이 있어 선후를 확인하지 못했다"})
            continue
        slack = (first.get("ts_unc_us") or 0) + (second.get("ts_unc_us") or 0)
        if first["low_us"] > second["high_us"] + slack:
            apart = first["low_us"] - second["high_us"]
            clocks = (_clock(first), _clock(second))
            if first.get("tz_conf") in UNSURE or second.get("tz_conf") in UNSURE:
                items.append({**about, "result": "warn", "code": "order_unsure",
                              "detail": "원인이 결과보다 늦게 적혀 있지만 한쪽 시각이 추정이라 단정하지 못한다"})
            elif not _one_clock(first, second) and apart <= CLOCKS_APART_US:
                # two clocks: the order may be right and the clocks apart (a capture and a host, two hosts)
                names = " · ".join(name or "호스트 없는 기록(패킷 캡처·장비 로그·호스트를 모르는 디스크)" for name in clocks)
                items.append({**about, "result": "warn", "code": "clock_offset_possible", "apart_us": apart,
                              "clocks": list(clocks),
                              "detail": f"원인이 결과보다 {_span(apart)} 늦게 적혀 있지만 두 기록의 시계가 다르다({names}). "
                                        "시계 차이일 수 있으니 두 출처의 시각 차이를 확인한다"})
            else:
                items.append({**about, "result": "fail", "code": "effect_before_cause",
                              "detail": "원인으로 둔 단계가 결과로 둔 단계보다 늦다" + (
                                  "" if _one_clock(first, second)
                                  else f"(시계가 다른 두 기록이지만 차이가 {_span(apart)}로, 시계 차이로 볼 폭을 넘는다)")
                              + ("." + _by_file(first, second) if _by_file(first, second) else "")})
        elif first.get("written_low_us", first["low_us"]) > second.get("written_high_us", second["high_us"]) + slack:
            # Some time of the file bears the order, but none at which the file was written on this disk:
            # a reading of it by anything since, or a time of modification it brought from elsewhere.
            apart = first.get("written_low_us", first["low_us"]) - second.get("written_high_us", second["high_us"])
            items.append({**about, "result": "warn", "code": "file_time_loose", "apart_us": apart,
                          "detail": f"파일이 이 디스크에 쓰인 시각(생성, 그 뒤의 수정·변경)으로는 원인이 결과보다 {_span(apart)} 늦다. "
                                    "접근 시각이나 생성보다 이른 수정 시각(다른 곳에서 딸려 온 값)까지 넣어야 순서가 맞으므로, "
                                    "이 단계가 파일의 어느 시각을 말하는지 확인한다"})
    for uid, cite in doubted.items():
        items.append({"result": "warn", "code": "timestomp_suspected", "steps": [uid], "cites": [cite],
                      "detail": "이 단계의 파일은 $SI 시각이 $FN보다 이르다(타임스톰핑 의심). $SI는 믿지 않고 "
                                "$FN 시각만으로 선후를 판정했다. 파일의 실제 생성 시각은 $FN과 $J(USN)로 확인한다"})
    return items


def _basis(links: list[tuple], steps: dict[int, tuple], events: dict[str, dict[str, Any] | None]) -> list[dict[str, Any]]:
    items = []
    for _, link_uid, cause_id, effect_id, basis in links:
        cause, effect = steps[cause_id], steps[effect_id]
        first, second = events.get(cause[4]), events.get(effect[4])
        if not first or not second or basis == "temporal_hypothesis":
            continue                # a file row is not compared here, and the weakest basis claims nothing more
        about = {"link": link_uid, "steps": [cause[2], effect[2]], "cites": [cause[4], effect[4]]}
        if basis == "direct_reference" and not shared_values(first, second):
            items.append({**about, "result": "warn", "code": "no_shared_value",
                          "detail": "직접 참조라고 했지만 두 레코드에 같은 세션·프로세스·파일·주소·계정 값이 없다"})
        if basis == "cross_artifact_corroboration" and \
                (first.get("host"), first.get("artifact"), first.get("channel")) == \
                (second.get("host"), second.get("artifact"), second.get("channel")):
            items.append({**about, "result": "warn", "code": "same_log",
                          "detail": "교차 확인이라고 했지만 두 레코드가 같은 로그에서 나왔다"})
    return items


def _in_gaps(steps: list[tuple], links: list[tuple], by_id: dict[int, tuple], events: dict[str, dict[str, Any] | None],
             gaps: dict[str, _Gaps]) -> list[dict[str, Any]]:
    items = []
    for _, _, uid, _, cite, _, _ in steps:
        event = events.get(cite)
        if not event or event.get("ts_us") is None:
            continue
        of_host = gaps.get(event.get("host") or "")
        over = of_host.over(event["ts_us"]) if of_host else None
        if over:
            items.append({"result": "warn", "code": "step_in_gap", "steps": [uid], "cites": [cite],
                          "detail": f"이 단계의 시각이 로그 공백 안에 있다: {over[0]} ({over[1]})"})
    for _, link_uid, cause_id, effect_id, _basis_name in links:
        cause, effect = by_id[cause_id], by_id[effect_id]
        first, second = events.get(cause[4]), events.get(effect[4])
        if not first or not second or first.get("ts_us") is None or second.get("ts_us") is None:
            continue
        low, high = sorted((first["ts_us"], second["ts_us"]))
        between = sorted({label for host in {first.get("host") or "", second.get("host") or ""} if host in gaps
                          for label in gaps[host].between(low, high)})
        if between:
            items.append({"result": "warn", "code": "gap_between", "link": link_uid, "steps": [cause[2], effect[2]],
                          "cites": [cause[4], effect[4]],
                          "detail": "두 단계 사이에 로그 공백이 있다: "
                                    + ", ".join(f"{unit} ({kind})" for unit, kind in between[:3])})
    return items


def _reviewed(evidence: sqlite3.Connection, analysis: sqlite3.Connection, steps: list[tuple], refs: list[tuple],
              hypotheses: dict[str, tuple]) -> list[dict[str, Any]]:
    mine = {row[0]: row[2] for row in steps}
    rested: dict[str, list[str]] = defaultdict(list)
    for step_id, target in refs:
        if step_id in mine and target in hypotheses:
            rested[target].append(mine[step_id])
    items = []
    for uid, on in sorted(rested.items()):
        _, parent, _, title = hypotheses[uid]
        state = digest.state_of(evidence, analysis, "hypothesis", uid)
        if state is None:
            items.append({"result": "warn", "code": "not_judged", "steps": on, "hypothesis": uid,
                          "detail": f"사람이 판정하지 않은 가설에 기댄다: {title}"})
        elif state.get("stale"):
            items.append({"result": "warn", "code": "judged_stale", "steps": on, "hypothesis": uid,
                          "detail": f"가설을 판정한 뒤 그 근거가 바뀌었다: {title}"})
        if parent is not None:
            rivals = sorted(other for other, (_, other_parent, status, _) in hypotheses.items()
                            if other != uid and other_parent == parent and status == "open")
            if rivals:
                items.append({"result": "warn", "code": "rival_open", "steps": on, "hypothesis": uid, "rivals": rivals,
                              "detail": f"같은 물음의 다른 가설 {len(rivals)}개가 아직 열려 있다"})
    return items


def record(analysis: sqlite3.Connection, found: dict[str, Any], *, origin: str = "system",
           session_id: str | None = None) -> int:
    """What ``verify`` found, one row per chain and check in ``inv_checks``. Returns how many."""
    written = 0
    for chain in found["chains"]:
        for check in chain["checks"]:
            cites = sorted({cite for item in check["items"] for cite in item.get("cites", ())})[:CITES_MAX]
            detail = json.dumps([{k: v for k, v in item.items() if k != "cites"} for item in check["items"]],
                                ensure_ascii=False, sort_keys=True)
            if len(detail) > DETAIL_MAX:
                detail = json.dumps({"problems": len(check["items"]), "cut": True,
                                     "codes": sorted({item["code"] for item in check["items"]})}, ensure_ascii=False)
            reasoning.record_check(analysis, "chain", chain["chain"], check["check"], check["result"],
                                   generation=found["generation"], detail=detail if check["items"] else None,
                                   cites=cites, origin=origin, session_id=session_id)
            written += 1
    return written


def recorded(analysis: sqlite3.Connection, limit: int = 50) -> list[dict[str, Any]]:
    """The latest rows of ``inv_checks`` for chains, newest first."""
    with reading(analysis):
        rows = analysis.execute("SELECT check_id, target_id, check_kind, result, origin, generation, created_at "
                                "FROM inv_checks WHERE target_kind = 'chain' ORDER BY check_id DESC LIMIT ?",
                                (int(limit),)).fetchall()
    return [dict(zip(("check_id", "chain", "check", "result", "origin", "generation", "created_at"), row)) for row in rows]
