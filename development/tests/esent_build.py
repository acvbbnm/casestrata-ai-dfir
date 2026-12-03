"""Real ESE databases for the tests, written by the engine itself (``esent.dll``, Windows only).

``ese_build.py`` wrote pages by hand, as this project's own reader understood them: a database only
its own reader and its own writer agree on proves little about either, and that reader did not read
what Windows writes. What is made here is what Windows makes, in the format revision of the machine
the tests run on, with long values and compression where the engine puts them.

    make(path, {"T": ([("Id", LONG), ("Name", LONG_TEXT, COMPRESSED), ...], rows)})   -> path

A value is an int, a float, a ``datetime`` (an OLE date), a str (UTF-16, or a GUID for a GUID
column) or bytes. Recovery is off: no log files, and the database is closed clean.
"""
from __future__ import annotations

import ctypes
import struct
import sys
import uuid
from ctypes import byref, c_ulong, c_ushort, c_void_p, c_wchar_p
from datetime import datetime, timezone
from pathlib import Path

AVAILABLE = sys.platform == "win32"
BIT, UBYTE, SHORT, LONG, DATETIME, BINARY, TEXT, LONG_BINARY, LONG_TEXT, ULONG, LONGLONG, GUID = \
    1, 2, 3, 4, 8, 9, 10, 11, 12, 14, 15, 16
TAGGED, COMPRESSED = 0x2, 0x80000           # JET_bitColumnTagged, JET_bitColumnCompressed
UNICODE = 1200
SIZES = {BIT: 1, UBYTE: 1, SHORT: 2, LONG: 4, ULONG: 4, LONGLONG: 8}
PAGE_SIZE, RECOVERY, SYSTEM_PATH, TEMP_PATH, LOG_PATH, NO_EVENTS = 64, 34, 0, 1, 2, 50
_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)
_made = 0


class _ColumnDef(ctypes.Structure):
    _fields_ = [("cbStruct", c_ulong), ("columnid", c_ulong), ("coltyp", c_ulong), ("wCountry", c_ushort),
                ("langid", c_ushort), ("cp", c_ushort), ("wCollate", c_ushort), ("cbMax", c_ulong), ("grbit", c_ulong)]


def _check(code: int, what: str) -> None:
    if code < 0:
        raise OSError(f"{what}: JET error {code}")


def _bytes(kind: int, value) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, datetime):
        return struct.pack("<d", (value - _EPOCH).total_seconds() / 86400)
    if isinstance(value, float):
        return struct.pack("<d", value)
    if isinstance(value, str):
        return uuid.UUID(value).bytes_le if kind == GUID else value.encode("utf-16-le")
    return int(value).to_bytes(SIZES[kind], "little", signed=kind in (SHORT, LONG, LONGLONG))


def make(path: Path, tables: dict[str, tuple[list[tuple], list[dict]]], *, page_size: int = 8192) -> Path:
    """The tables ``name -> (columns, rows)`` in one database at ``path``. A column is (name, type)
    or (name, type, grbit). The folder of ``path`` is used for nothing else."""
    global _made
    _made += 1
    esent = ctypes.WinDLL("esent.dll")
    folder = str(path.parent) + "\\"
    instance, session = c_void_p(), c_void_p()
    database = c_ulong()
    _check(esent.JetSetSystemParameterW(None, None, c_ulong(PAGE_SIZE), c_void_p(page_size), None), "page size")
    _check(esent.JetCreateInstanceW(byref(instance), c_wchar_p(f"cs-test-{_made}-{path.stem}")), "instance")
    try:
        for param, number, text in ((RECOVERY, 0, "off"), (SYSTEM_PATH, 0, folder), (TEMP_PATH, 0, folder),
                                    (LOG_PATH, 0, folder), (NO_EVENTS, 1, None)):
            _check(esent.JetSetSystemParameterW(byref(instance), None, c_ulong(param), c_void_p(number),
                                                c_wchar_p(text)), f"parameter {param}")
        _check(esent.JetInit(byref(instance)), "init")
        _check(esent.JetBeginSessionW(instance, byref(session), None, None), "session")
        _check(esent.JetCreateDatabaseW(session, c_wchar_p(str(path)), None, byref(database), c_ulong(0)), "create")
        _check(esent.JetBeginTransaction(session), "begin")
        for table, (columns, rows) in tables.items():
            cursor = c_void_p()
            _check(esent.JetCreateTableW(session, database, c_wchar_p(table), c_ulong(0), c_ulong(100), byref(cursor)),
                   f"table {table}")
            ids, kinds = {}, {}
            for name, kind, *more in columns:
                text = kind in (TEXT, LONG_TEXT)
                spec = _ColumnDef(ctypes.sizeof(_ColumnDef), 0, kind, 0, 0, UNICODE if text else 0, 0, 0,
                                  more[0] if more else 0)
                found = c_ulong()
                _check(esent.JetAddColumnW(session, cursor, c_wchar_p(name), byref(spec), None, c_ulong(0),
                                           byref(found)), f"column {name}")
                ids[name], kinds[name] = found, kind
            for number, row in enumerate(rows):
                if number and number % 2000 == 0:      # the version store holds one transaction's changes: not all in one
                    _check(esent.JetCommitTransaction(session, c_ulong(0)), "commit")
                    _check(esent.JetBeginTransaction(session), "begin")
                _check(esent.JetPrepareUpdate(session, cursor, c_ulong(0)), "prepare")
                for name, value in row.items():
                    data = _bytes(kinds[name], value)
                    _check(esent.JetSetColumn(session, cursor, ids[name], ctypes.c_char_p(data), c_ulong(len(data)),
                                              c_ulong(0), None), f"set {name}")
                _check(esent.JetUpdate(session, cursor, None, c_ulong(0), None), "update")
            _check(esent.JetCloseTable(session, cursor), "close table")
        _check(esent.JetCommitTransaction(session, c_ulong(0)), "commit")
        _check(esent.JetCloseDatabase(session, database, c_ulong(0)), "close")
        _check(esent.JetDetachDatabaseW(session, c_wchar_p(str(path))), "detach")
        _check(esent.JetEndSession(session, c_ulong(0)), "end session")
    finally:
        esent.JetTerm(instance)
    return path
