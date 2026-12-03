"""The raw records, unpacked (docs/spec/05_DESIGN_SPEC.md 3.4, 7.2).

The one module that turns ``records_raw`` back into bytes. Three places may import it: the raw view
(``core/raw_view.py``), the re-normalize job and the verification of a phrase search. The analysis
modules and the MCP server never see a raw payload but through the raw view, one record at a time.

codec 0 is the bytes as kept, 1 zlib, 2 zstd; 1 and 2 may use a dictionary of ``codec_dicts``.
"""
from __future__ import annotations

import sqlite3
import zlib

from casestrata.core.errors import CaseStrataError

RAW_MAX = 64 * 1024 * 1024   # what one record may unpack to


def decode(codec: int, payload: bytes, dictionary: bytes | None = None) -> bytes:
    payload = bytes(payload)
    if codec == 0:
        return payload
    if codec == 1:
        try:
            inflater = zlib.decompressobj(zdict=dictionary) if dictionary else zlib.decompressobj()
            out = inflater.decompress(payload, RAW_MAX + 1)
        except zlib.error as exc:   # a damaged row or the wrong dictionary: an error of the store, not a crash
            raise CaseStrataError("E_STORAGE", "저장된 원문을 풀 수 없습니다",
                                  {"codec": codec, "cause": str(exc)[:200]}) from exc
        if len(out) > RAW_MAX or inflater.unconsumed_tail:
            raise CaseStrataError("E_STORAGE", "원문이 풀린 크기 상한을 넘습니다")
        return out
    if codec == 2:
        import zstandard
        # the writer's dictionaries are records' bytes (raw content), whatever their first bytes are:
        # told to guess, zstd takes bytes that begin with its dictionary magic for a trained one
        params = zstandard.ZstdCompressionDict(dictionary, dict_type=zstandard.DICT_TYPE_RAWCONTENT) \
            if dictionary else None
        try:
            reader = zstandard.ZstdDecompressor(dict_data=params)
            out = reader.decompress(payload, max_output_size=RAW_MAX + 1)
        except zstandard.ZstdError as exc:
            raise CaseStrataError("E_STORAGE", "저장된 원문을 풀 수 없습니다",
                                  {"codec": codec, "cause": str(exc)[:200]}) from exc
        if len(out) > RAW_MAX:
            raise CaseStrataError("E_STORAGE", "원문이 풀린 크기 상한을 넘습니다")
        return out
    raise CaseStrataError("E_STORAGE", "알 수 없는 방식으로 압축한 원문입니다", {"codec": codec})


def payload(conn: sqlite3.Connection, raw_id: int) -> bytes:
    """The raw record ``raw_id``, unpacked. No seal check: callers that serve a person or the AI go
    through the raw view, which checks."""
    row = conn.execute("SELECT r.codec, r.payload, d.dict FROM records_raw r LEFT JOIN codec_dicts d "
                       "ON d.dict_id = r.dict_id WHERE r.raw_id = ?", (raw_id,)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 원문이 없습니다")
    return decode(row[0], row[1], row[2])


def get_raw(conn: sqlite3.Connection, event_uid: bytes) -> bytes:
    """The raw record of a visible event (its stream sealed), or E_NOT_FOUND."""
    row = conn.execute("SELECT e.raw_id FROM events e JOIN streams s ON s.stream_id = e.stream_id "
                       "WHERE e.event_uid = ? AND s.sealed = 1", (bytes(event_uid),)).fetchone()
    if row is None:
        raise CaseStrataError("E_NOT_FOUND", "그런 이벤트가 없습니다")
    return payload(conn, row[0])


def text(data: bytes) -> str:
    """Raw bytes as text for reading and phrase checks: UTF-8, or UTF-16 with its byte order mark,
    with what does not decode replaced."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")
