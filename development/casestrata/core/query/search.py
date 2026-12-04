"""Searching the evidence (docs/spec/05_DESIGN_SPEC.md 8.3).

    word       the full-text index (``raw_fts``) over every value of every raw record. Words are
               ANDed unless ``OR`` or ``NOT`` stands between them (in capitals). ``abc*`` is a
               prefix. A word with Hangul in it is always a prefix: the tokenizer keeps a Korean
               word with its particle (관리자가), and the bare word must still find it.
               ``"a b c"`` is a phrase: the index gives the records with all three words and each
               is checked against its raw text for the words side by side. The index keeps no
               positions (detail=none), so that check is the only way.
    phrase     the whole text is one phrase
    substring  part of a word in ``command_line``, ``file_path``, ``process_path`` or ``summary``
               (a scan, 8.2 rule 2). The index cannot find ``katz`` in ``mimikatz``.

A substring of the raw text, or a regular expression over it, is a job over all raw records, not an
interactive query (8.3), and is not here.

A phrase is checked on at most ``PHRASE_CANDIDATES`` records a page; past that the page stops as if
its time ran out, and its count is a lower bound.
"""
from __future__ import annotations

import re
import sqlite3
import unicodedata
from collections.abc import Mapping
from typing import Any, NamedTuple

from casestrata.core.errors import CaseStrataError
from casestrata.core.query import Filter, QueryPage, budget_of, page_size
from casestrata.core.store import query as store_query
from casestrata.core.store import rawstore

MODES = ("word", "phrase", "substring")
PHRASE_CANDIDATES = 50_000
TERMS_MAX = 32
TEXT_MAX = 1000
OPERATORS = ("AND", "OR", "NOT")
_ITEM = re.compile(r'"[^"]*"|\S+')
_TOKEN = re.compile(r"[^\W_]+")
_HANGUL = re.compile(r"[ᄀ-ᇿ㄰-㆏가-힯]")


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _fold(text: str) -> str:
    """What the unicode61 tokenizer compares: case folded, accents removed."""
    text = unicodedata.normalize("NFD", text.casefold())
    # composed again: a Hangul syllable comes apart into jamo under NFD, and the index keeps syllables
    return unicodedata.normalize("NFC", "".join(ch for ch in text if not unicodedata.combining(ch)))


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(_fold(text))


def _term(token: str, prefix: bool) -> str:
    return f'"{token}"' + ("*" if prefix or _HANGUL.search(token) else "")


class Parsed(NamedTuple):
    expression: str                      # for FTS5 MATCH
    phrases: tuple[tuple[str, ...], ...]  # words a record must hold side by side


def parse(text: str, mode: str = "word") -> Parsed:
    """The FTS5 expression for ``text`` and the phrases a record must also hold. Every word is
    quoted, so nothing in the text is read as FTS syntax."""
    if mode not in ("word", "phrase"):
        raise _invalid("mode는 word, phrase, substring 가운데 하나입니다", field="mode")
    if not isinstance(text, str) or not text.strip() or len(text) > TEXT_MAX or "\x00" in text:
        raise _invalid("검색어는 비어 있지 않은 텍스트입니다", field="text")
    items = [f'"{text}"'] if mode == "phrase" else _ITEM.findall(text)
    parts: list[str] = []
    phrases: list[tuple[str, ...]] = []
    expect_term = True
    terms = 0
    for item in items:
        if item in OPERATORS:
            if expect_term:
                raise _invalid("연산자는 두 낱말 사이에 둡니다", operator=item)
            parts.append(item)
            expect_term = True
            continue
        quoted = item.startswith('"') and item.endswith('"') and len(item) >= 2
        prefix = not quoted and item.endswith("*")
        tokens = _tokens(item[1:-1] if quoted else item.rstrip("*"))
        if not tokens:
            continue
        terms += len(tokens)
        if not expect_term:
            parts.append("AND")
        if len(tokens) == 1:
            parts.append(_term(tokens[0], prefix))
        else:
            # several words in one item ("a b c", foo-bar): all of them, and side by side
            last = len(tokens) - 1
            parts.append("(" + " AND ".join(_term(t, prefix and i == last) for i, t in enumerate(tokens)) + ")")
            phrases.append(tuple(tokens))
        expect_term = False
    if not parts or expect_term:
        raise _invalid("검색어에 낱말이 없거나 연산자로 끝납니다", field="text")
    if terms > TERMS_MAX:
        raise _invalid(f"낱말은 {TERMS_MAX}개까지입니다", field="text")
    if phrases and any(p in ("OR", "NOT") for p in parts):
        raise _invalid("구절 검색은 OR·NOT과 함께 쓸 수 없습니다", field="text")
    return Parsed(" ".join(parts), tuple(phrases))


def _holds(tokens: list[str], phrase: tuple[str, ...]) -> bool:
    size = len(phrase)
    first = phrase[0]
    for at, token in enumerate(tokens):
        if token == first and tuple(tokens[at:at + size]) == phrase:
            return True
    return False


def _decoded(data: bytes) -> str | None:
    """The raw record as text, or None when it cannot be read as text with confidence: UTF-16 with
    its mark, UTF-8, UTF-16LE without a mark (many zero bytes), CP949; strictly, no replacement."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    tries = ["utf-8"]
    if data and data[1::2].count(0) > len(data) // 4:
        tries.insert(0, "utf-16-le")
    tries.append("cp949")
    for encoding in tries:
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


def _phrase_check(phrases: tuple[tuple[str, ...], ...]):
    """Does a record hold the phrases side by side? A record whose raw text cannot be read (binary,
    an unknown encoding) is kept, not dropped, and counted in ``check.unverified``: the answer is
    then a superset and its count is not exact."""
    seen: dict[int, bool] = {}
    checked = [0]

    def check(conn: sqlite3.Connection, raw_id: int) -> bool | None:
        if raw_id in seen:
            return seen[raw_id]
        if checked[0] >= PHRASE_CANDIDATES:
            return None
        checked[0] += 1
        text = _decoded(rawstore.payload(conn, raw_id))
        if text is None:
            check.unverified += 1
            seen[raw_id] = True
        else:
            tokens = _tokens(text)
            seen[raw_id] = all(_holds(tokens, phrase) for phrase in phrases)
        return seen[raw_id]
    check.unverified = 0
    return check


def holding(conn: sqlite3.Connection, text: str, flt: Filter | Mapping[str, Any] | None = None, *,
            budget: float = store_query.SCAN_BUDGET_S, rows: int = store_query.SCAN_ROWS) -> store_query.Scanned:
    """Every event within ``flt`` whose raw record holds all the words of ``text``, in any order: for a
    caller that then compares the value itself (an attribute that equals a hash, an account of that
    name). The index finds the records, and only those are looked at: a filter on an attribute alone
    reads every event of the case to compare each.

    It finds a record by the words of its raw values. A value that is in the raw record only as a part of
    a longer word (no space or punctuation around it) is not found this way."""
    flt = Filter.of(flt)
    tokens = _tokens(text) if isinstance(text, str) else []
    if not tokens:
        raise _invalid("검색어에 낱말이 없습니다", field="text")
    c = store_query.conditions(flt)
    c.add("e.raw_id IN (SELECT rowid FROM raw_fts WHERE raw_fts MATCH ?)",
          " AND ".join(_term(token, False) for token in tokens[:TERMS_MAX]))
    return store_query.scan(conn, flt, budget=budget, rows=rows, given=c)


class Held(NamedTuple):
    records: int | None   # raw records with an event that holds the value; None: not counted
    whole: bool           # every record the index offered was looked at: ``records`` is the count, else at least
    # why it is not whole: "cap" (past ``cap`` offered), "no_terms" (no word to look it up by), "error" (the
    # index refused it; the next ask may not)
    why: str | None = None


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def fold(text: str) -> str:
    """A text with its ASCII letters in lower case, the others as they are: SQLite's ``lower()``, so a value
    told alike here is counted alike in the case (``Ärger`` and ``ärger`` are two values in both)."""
    return text.translate(_ASCII_LOWER)


def _value_terms(value: str | int) -> str | None:
    """The index expression that finds every record a value may be in: its words, all of them; a number
    written in decimal or in hex (a process ID is 7524 in Sysmon and 0x1d64 in a Security event)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f'"{value}" OR "{value:#x}"' if value >= 0 else None
    tokens = _tokens(value) if isinstance(value, str) else []
    return " AND ".join(_term(token, False) for token in tokens[:TERMS_MAX]) if tokens else None


def records_holding(conn: sqlite3.Connection, value: str | int, *, columns: tuple[str, ...], cap: int,
                    host: str | None = None) -> Held:
    """How many raw records of the case have a sealed event that holds ``value`` in one of ``columns`` or in
    its ``attrs`` (the map: how rare a value two linked events share is). A text is compared with its ASCII
    letters folded (``fold``); a number only with the columns. ``host``: on that host only (a process ID names
    a process on one host).

    The index (the words of the values the parser read) gives the records the value may be in, and only
    those events are compared. A value the mapping wrote otherwise than the record (an IPv6 address made
    short) may not be among those words: the caller knows the records of its own events hold it, and says
    a count below that as "at least" (``map.ties``).
    Past ``cap`` of those the rest are not looked at, and the count is of the first ``cap`` (``whole`` False):
    a limit on the time it takes, said, never a judgment of the value."""
    expression = _value_terms(value)
    if expression is None or not columns or not set(columns) <= set(store_query.COLUMNS):
        return Held(None, False, "no_terms")
    number = isinstance(value, int)
    held = " OR ".join(f"e.{c} = :v" if number else f"lower(e.{c}) = :v" for c in columns)
    if not number:
        held += " OR EXISTS (SELECT 1 FROM json_each(e.attrs) j WHERE j.type = 'text' AND lower(j.value) = :v)"
    on_host = " AND e.host_id = (SELECT host_id FROM hosts WHERE name = :host)" if host is not None else ""
    params = {"q": expression, "cap": cap, "v": value if number else fold(value), "host": host}
    try:
        (offered,) = conn.execute("SELECT count(*) FROM (SELECT 1 FROM raw_fts WHERE raw_fts MATCH :q LIMIT :cap + 1)",
                                  params).fetchone()
        (found,) = conn.execute(
            "SELECT count(DISTINCT e.raw_id) FROM events e JOIN streams s ON s.stream_id = e.stream_id "
            "WHERE s.sealed = 1 AND e.raw_id IN (SELECT rowid FROM raw_fts WHERE raw_fts MATCH :q LIMIT :cap)"
            f"{on_host} AND ({held})", params).fetchone()
    except sqlite3.OperationalError:
        return Held(None, False, "error")
    return Held(found, True) if offered <= cap else Held(found, False, "cap")


def records_total(conn: sqlite3.Connection) -> int:
    """How many raw records the case has (the index has one row a record)."""
    (found,) = conn.execute("SELECT count(*) FROM raw_fts").fetchone()
    return found


def records_on_host(conn: sqlite3.Connection, host: str) -> int:
    """How many raw records of the case have a sealed event on ``host``."""
    (found,) = conn.execute("SELECT count(DISTINCT e.raw_id) FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                            "WHERE s.sealed = 1 AND e.host_id = (SELECT host_id FROM hosts WHERE name = ?)",
                            (host,)).fetchone()
    return found


def search(conn: sqlite3.Connection, text: str, mode: str = "word",
           flt: Filter | Mapping[str, Any] | None = None, *, cursor: str | None = None,
           limit: int | None = None, budget: float | None = None) -> QueryPage:
    """A page of the events ``text`` finds within ``flt`` (8.3)."""
    flt = Filter.of(flt)
    if mode not in MODES:
        raise _invalid("mode는 word, phrase, substring 가운데 하나입니다", field="mode")
    if mode == "substring":
        if flt.contains is not None:
            raise _invalid("부분 문자열 검색은 contains가 아니라 검색어를 받습니다", field="contains")
        if not isinstance(text, str) or not text or len(text) > TEXT_MAX or "\x00" in text:
            raise _invalid("검색어는 비어 있지 않은 텍스트입니다", field="text")
        inner = Filter.of({**flt.canonical(), "attrs": list(flt.attrs), "contains": text})
        return store_query.run(conn, inner, store_query.conditions(inner),
                               inner.sha256(kind="search", mode=mode), cursor, page_size(limit), budget_of(budget),
                               untimed=store_query.conditions(inner, with_time=False))
    expression, phrases = parse(text, mode)
    made = []
    for with_time in (True, False):
        c = store_query.conditions(flt, with_time=with_time)
        c.add("e.raw_id IN (SELECT rowid FROM raw_fts WHERE raw_fts MATCH ?)", expression)
        if phrases:
            c.check = _phrase_check(phrases)
        made.append(c)
    try:
        return store_query.run(conn, flt, made[0], flt.sha256(kind="search", mode=mode, text=expression),
                               cursor, page_size(limit), budget_of(budget), untimed=made[1])
    except sqlite3.OperationalError as exc:
        if "fts5" in str(exc).lower():
            raise _invalid("검색어를 해석할 수 없습니다", field="text") from exc
        raise
