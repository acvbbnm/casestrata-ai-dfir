"""Parser contract, the registry and the generic text parser (docs/spec/05_DESIGN_SPEC.md 5.6, 6.1)."""
from __future__ import annotations

import codecs
import hashlib
import io
import tracemalloc

import pytest

from casestrata.core import parsers
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord, registry, text

CTX = ParseContext("root:a/x.log", "x.log")
BLANK = b" \t\r\n\x00\x0b\x0c"


def source(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parse(data: bytes) -> list[RawRecord | ParseIssue]:
    return list(text.TextParser().parse(source(data), CTX))


def records(data: bytes) -> list[RawRecord]:
    return [item for item in parse(data) if isinstance(item, RawRecord)]


def issues(data: bytes) -> list[ParseIssue]:
    return [item for item in parse(data) if isinstance(item, ParseIssue)]


def texts(data: bytes) -> list[str]:
    return [record.fields["text"] for record in records(data)]


def assert_covers(data: bytes) -> None:
    """Every byte is in exactly one record, in order, but for blank stretches between records."""
    at = 0
    for record in records(data):
        offset = int(record.record_ref.removeprefix("off:"))
        assert offset >= at and data[at:offset].strip(BLANK) == b""
        assert data[offset:offset + len(record.raw)] == record.raw
        at = offset + len(record.raw)
    assert data[at:].strip(BLANK) == b""


class Fake:
    version = "1"
    origin = "original"
    fidelity = "structured"

    def __init__(self, name, answer, artifacts=("thing",)):
        self.name, self.answer, self.artifacts = name, answer, artifacts
        self.asked = []

    def sniff(self, head, name):
        self.asked.append((head, name))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def parse(self, src, ctx):
        return iter(())


# --- the contract ----------------------------------------------------------------------------------

def test_what_the_contract_fixes():
    assert parsers.HEAD_BYTES == 4096
    assert (parsers.KINDS, parsers.SEVERITIES) == (("extraction", "recovery"), ("info", "degraded"))
    assert ParseIssue("why") == ParseIssue("why", "", "extraction", "degraded", 0, "")
    record = RawRecord("off:0", {"a": 1}, b"raw")
    with pytest.raises(AttributeError):
        record.raw = b"other"


def test_every_parser_in_the_registry_meets_the_contract():
    names = [parser.name for parser in registry.PARSERS]
    assert len(set(names)) == len(names)
    assert names[-1] == "text"  # the generic parser is asked last
    for parser in registry.PARSERS:
        assert parser.name and parser.version and isinstance(parser.version, str)
        assert isinstance(parser.artifacts, tuple) and parser.artifacts
        assert parser.origin in ("original", "tool_output")
        assert parser.fidelity in ("structured", "raw_only")


def test_the_text_parser_says_what_it_is():
    parser = text.TextParser()
    assert (parser.name, parser.version, parser.artifacts) == ("text", "1", ("text",))
    assert (parser.origin, parser.fidelity) == ("original", "raw_only")


# --- the registry ----------------------------------------------------------------------------------

def test_the_surest_parser_reads_the_stream():
    low, high = Fake("low", 0.2), Fake("high", 0.9)
    found = registry.choose(b"head", "a.log", [low, high])
    assert (found.parser, found.score, found.broken) == (high, 0.9, ())
    assert low.asked == [(b"head", "a.log")] and high.asked == [(b"head", "a.log")]
    assert registry.choose(b"", "", [high, low]).parser is high


def test_of_two_equally_sure_the_earlier_one_is_taken():
    first, second = Fake("first", 0.5), Fake("second", 0.5)
    assert registry.choose(b"", "", [first, second]).parser is first
    assert registry.choose(b"", "", [second, first]).parser is second


def test_a_stream_nobody_claims_has_no_parser():
    found = registry.choose(b"\x00\x01", "x.bin", [Fake("a", 0.0), Fake("b", 0)])
    assert (found.parser, found.score, found.broken, found.artifact) == (None, 0.0, (), None)
    assert registry.choose(b"", "", []) == registry.Choice(None)


def test_a_whole_number_is_a_score():
    found = registry.choose(b"", "", [Fake("sure", 1)])
    assert found.score == 1.0 and type(found.score) is float


@pytest.mark.parametrize("answer", [RuntimeError("boom"), ValueError("x"), 1.01, -0.1, float("nan"), float("inf"),
                                    True, "0.9", None])
def test_a_sniff_that_fails_is_passed_over_and_named(answer):
    good = Fake("good", 0.3)
    found = registry.choose(b"", "", [Fake("bad", answer), good, Fake("worse", answer)])
    assert (found.parser, found.broken) == (good, ("bad", "worse"))
    assert registry.choose(b"", "", [Fake("bad", answer)]) == registry.Choice(None, 0.0, ("bad",))


def test_the_guess_is_the_one_artifact_of_the_parser():
    assert registry.choose(b"", "", [Fake("one", 0.5, ("evtx",))]).artifact == "evtx"
    assert registry.choose(b"", "", [Fake("many", 0.5, ("auth", "syslog"))]).artifact is None
    assert registry.choose(b"plain\n", "notes").artifact == "text"


def test_the_real_registry_gives_text_to_the_text_parser_and_nothing_else():
    found = registry.choose(b"started the backup at noon\n", "backup.log")  # no format a parser knows
    assert (found.parser.name, found.score) == ("text", text.SCORE)
    assert registry.choose(b"Jan  1 00:00:01 host sshd[1]: ok\n", "auth.log").parser.name == "syslog"
    assert registry.choose(b"MZ\x90\x00\x03\x00\x00\x00", "a.exe").parser is None


def test_a_parser_is_found_by_its_name():
    assert registry.get("text") is registry.PARSERS[-1]
    assert registry.get("Text") is None and registry.get("") is None
    one, other = Fake("one", 0), Fake("other", 0)
    assert registry.get("other", [one, other]) is other


@pytest.mark.parametrize("lineage, name", [
    ("root:a/auth.log", "auth.log"),
    ("root:a/var/log/auth.log", "auth.log"),
    ("root:a/x.zip!logs/app.log", "app.log"),
    ("root:a/x.zip!inner.tar!./etc/passwd", "passwd"),
    ("root:a/x.zip!top", "top"),
    ("root:a/x.zip!dir/inner.tar!top", "top"),
    ("root:a/odd%21name.txt", "odd%21name.txt"),
])
def test_the_name_of_a_stream_is_the_last_part_of_its_lineage(lineage, name):
    assert registry.stream_name(lineage) == name


# --- what counts as text ---------------------------------------------------------------------------

@pytest.mark.parametrize("head", [
    b"plain ascii\n",
    b"",
    b"tab\there\r\nform\x0cfeed\x0bvertical",
    b"\x1b[31mred\x1b[0m\n",
    "한글 로그\n".encode("utf-8"),
    "한글 로그\n".encode("cp949"),
    codecs.BOM_UTF8 + b"with a mark",
    codecs.BOM_UTF8,
    codecs.BOM_UTF16_LE + "wide".encode("utf-16-le"),
    codecs.BOM_UTF16_BE + "wide".encode("utf-16-be"),
    codecs.BOM_UTF16_LE + b"\x00\x01\x02\x03",  # the mark says text, whatever follows
    "no mark\r\n".encode("utf-16-le"),
    "no mark\r\n".encode("utf-16-be"),
    "user 가 logged on to the server".encode("utf-16-le"),  # U+AC00 has a NUL in the other byte
    "user 가 logged on to the server".encode("utf-16-be"),
])
def test_text_is_claimed_with_the_lowest_score(head):
    assert text.TextParser().sniff(head, "whatever.bin") == text.SCORE == 0.1


@pytest.mark.parametrize("head", [
    b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00",
    b"\x00",
    b"\x00\x00\x00\x00",
    b"text with one\x00NUL",
    codecs.BOM_UTF32_LE + "x".encode("utf-32-le"),
    codecs.BOM_UTF32_BE + "x".encode("utf-32-be"),
    b"\x01\x02\x03\x04",
    b"\x7f\x7f\x7f",
])
def test_what_is_not_text_is_not_claimed(head):
    assert text.TextParser().sniff(head, "notes.txt") == 0.0


def test_text_has_at_most_one_control_character_in_twenty_bytes():
    assert text.CONTROL_SHARE == 20
    assert text.encoding_of(b"\x01" + b"a" * 19) == "utf-8"
    assert text.encoding_of(b"\x01" + b"a" * 18) is None
    assert text.encoding_of(b"\x01\x02" + b"a" * 38) == "utf-8"
    assert text.encoding_of(b"\x7f" + b"a" * 18) is None
    assert text.encoding_of(b"\x1f" + b"a" * 18) is None
    assert text.encoding_of(b"\x20" * 19) == "utf-8"
    assert text.encoding_of(b"\t\n\x0b\x0c\r\x1b" * 5) == "utf-8"


def test_which_encoding_the_start_of_a_file_tells():
    assert text.encoding_of(codecs.BOM_UTF8 + b"a") == "utf-8"
    assert text.encoding_of(codecs.BOM_UTF16_LE + b"a\x00") == "utf-16-le"
    assert text.encoding_of(codecs.BOM_UTF16_BE + b"\x00a") == "utf-16-be"
    assert text.encoding_of(b"a\x00b\x00") == "utf-16-le"
    assert text.encoding_of(b"\x00a\x00b") == "utf-16-be"
    assert text.encoding_of(b"a\x00b") == "utf-16-le"  # an odd number of bytes


def test_utf16_without_a_mark_is_told_by_where_the_nul_bytes_are():
    # One byte of each pair is NUL at least half the time ...
    assert text.encoding_of(b"a\x00" * 2 + b"\x01\xac\x02\xac") == "utf-16-le"
    assert text.encoding_of(b"a\x00" + b"\x01\xac\x02\xac") is None
    # ... and the other hardly ever: at most once in twenty.
    assert text.encoding_of(b"a\x00" * 19 + b"\x00\x00") == "utf-16-le"
    assert text.encoding_of(b"a\x00" * 18 + b"\x00\x00") is None
    assert text.encoding_of(b"\x00a" * 19 + b"\x00\x00") == "utf-16-be"
    assert text.encoding_of(b"\x00a" * 18 + b"\x00\x00") is None


# --- one record per line ---------------------------------------------------------------------------

def test_one_record_per_line_at_its_byte_offset_with_its_bytes():
    data = b"first\nsecond line\r\nlast"
    assert parse(data) == [
        RawRecord("off:0", {"text": "first"}, b"first\n"),
        RawRecord("off:6", {"text": "second line"}, b"second line\r\n"),
        RawRecord("off:19", {"text": "last"}, b"last"),
    ]
    assert_covers(data)


def test_an_empty_file_has_no_records():
    assert parse(b"") == []


@pytest.mark.parametrize("blank", [b"\n", b"\r\n", b"   \n", b"\t \t\r\n", b"\x00\x00\x00\n", b" \x00 \x00\n", b"\x0c\n"])
def test_a_line_of_nothing_gives_no_record(blank):
    data = b"a\n" + blank + blank + b"b\n" + blank
    assert parse(data) == [RawRecord("off:0", {"text": "a"}, b"a\n"),
                           RawRecord(f"off:{2 + 2 * len(blank)}", {"text": "b"}, b"b\n")]
    assert_covers(data)


@pytest.mark.parametrize("blank", [b"\n", b"\r\n", b"\r", b"   \n", b"   ", b"\t \t\r\n", b"\x00\x00\x00\n", b"\x00\x00",
                                   b"\x0c\n", b"\n\n\n"])
def test_a_file_of_nothing_but_blank_lines_has_no_records(blank):
    assert parse(blank) == []


def test_the_line_ending_is_not_in_the_text():
    assert texts(b"a\r\r\nb\n\rc\r") == ["a", "b", "\rc"]
    assert texts(b"  indented  \n") == ["  indented  "]


def test_a_carriage_return_alone_does_not_end_a_line():
    assert parse(b"10%\r20%\r100%\n") == [RawRecord("off:0", {"text": "10%\r20%\r100%"}, b"10%\r20%\r100%\n")]


def test_parsing_twice_gives_the_same_records():
    data = "가\nb\r\n\n".encode("utf-8") * 50
    assert parse(data) == parse(data)
    assert [record.record_ref for record in records(data)][:3] == ["off:0", "off:4", "off:8"]


def test_the_context_changes_nothing():
    data = b"a\nb\n"
    other = list(text.TextParser().parse(source(data), ParseContext("root:b/y!z", "z")))
    assert other == parse(data)


# --- encodings -------------------------------------------------------------------------------------

def test_utf8_is_read_as_it_is():
    data = "관리자 로그온\n😀 emoji\n".encode("utf-8")
    assert parse(data) == [RawRecord("off:0", {"text": "관리자 로그온"}, "관리자 로그온\n".encode("utf-8")),
                           RawRecord("off:20", {"text": "😀 emoji"}, "😀 emoji\n".encode("utf-8"))]


def test_the_utf8_mark_stays_in_the_bytes_and_out_of_the_text():
    data = codecs.BOM_UTF8 + b"first\n" + codecs.BOM_UTF8 + b"second\n"
    assert parse(data) == [RawRecord("off:0", {"text": "first"}, codecs.BOM_UTF8 + b"first\n"),
                           RawRecord("off:9", {"text": "﻿second"}, codecs.BOM_UTF8 + b"second\n")]
    assert parse(codecs.BOM_UTF8) == [] and parse(codecs.BOM_UTF8 + b"\n") == []


@pytest.mark.parametrize("encoding, bom", [("utf-16-le", codecs.BOM_UTF16_LE), ("utf-16-be", codecs.BOM_UTF16_BE),
                                           ("utf-16-le", b""), ("utf-16-be", b"")])
def test_utf16_lines(encoding, bom):
    lines = ["first line\r\n", "\r\n", "둘째 줄 with ascii\n", "last"]
    data = bom + "".join(lines).encode(encoding)
    first = bom + lines[0].encode(encoding)
    third = lines[2].encode(encoding)
    assert parse(data) == [
        RawRecord("off:0", {"text": "first line"}, first),
        RawRecord(f"off:{len(first) + 4}", {"text": "둘째 줄 with ascii"}, third),
        RawRecord(f"off:{len(first) + 4 + len(third)}", {"text": "last"}, lines[3].encode(encoding)),
    ]
    assert_covers(data)


def test_a_line_ending_is_one_utf16_code_unit_not_two_halves():
    # 41 0A | 00 41 is U+0A41 U+4100 in little endian: the bytes 0A 00 lie across two units.
    le = codecs.BOM_UTF16_LE + b"\x41\x0a\x00\x41" + "\nnext".encode("utf-16-le")
    assert texts(le) == ["ੁ䄀", "next"]
    be = codecs.BOM_UTF16_BE + b"\x41\x00\x0a\x41" + "\nnext".encode("utf-16-be")
    assert texts(be) == ["䄀ੁ", "next"]
    assert [record.record_ref for record in records(le)] == ["off:0", "off:8"]
    # Twice in a row: 41 0A | 00 0A | 00 41 is U+0A41 U+0A00 U+4100.
    twice = codecs.BOM_UTF16_LE + b"\x41\x0a\x00\x0a\x00\x41" + "\nnext".encode("utf-16-le")
    assert texts(twice) == ["ੁ਀䄀", "next"]


def test_utf16_that_does_not_decode_is_read_with_the_bad_parts_replaced():
    data = codecs.BOM_UTF16_LE + "ok\n".encode("utf-16-le") + b"a\x00\x00\xd8\n\x00" + "tail".encode("utf-16-le") + b"\x41"
    assert parse(data) == [
        RawRecord("off:0", {"text": "ok"}, codecs.BOM_UTF16_LE + "ok\n".encode("utf-16-le")),
        ParseIssue("undecodable_bytes", "off:8", severity="info"),
        RawRecord("off:8", {"text": "a�"}, b"a\x00\x00\xd8\n\x00"),
        ParseIssue("undecodable_bytes", "off:14", severity="info"),
        RawRecord("off:14", {"text": "tail�"}, "tail".encode("utf-16-le") + b"\x41"),
    ]


def test_a_line_that_is_not_utf8_is_tried_as_cp949():
    assert text.FALLBACKS == ("cp949",)
    korean = "관리자 로그인 실패\r\n".encode("cp949")
    data = b"ascii line\n" + korean + "utf8 한글\n".encode("utf-8")
    assert parse(data) == [
        RawRecord("off:0", {"text": "ascii line"}, b"ascii line\n"),
        ParseIssue("decoded_as:cp949", "off:11", severity="info"),
        RawRecord("off:11", {"text": "관리자 로그인 실패"}, korean),
        RawRecord(f"off:{11 + len(korean)}", {"text": "utf8 한글"}, "utf8 한글\n".encode("utf-8")),
    ]


def test_bytes_no_encoding_explains_are_replaced_in_the_text_and_kept_in_the_raw():
    data = b"before \xff\xff after\nclean\n"
    assert parse(data) == [
        ParseIssue("undecodable_bytes", "off:0", severity="info"),
        RawRecord("off:0", {"text": "before �� after"}, b"before \xff\xff after\n"),
        RawRecord("off:16", {"text": "clean"}, b"clean\n"),
    ]


def test_the_fallbacks_are_tried_in_order(monkeypatch):
    line = "é\n".encode("latin-1")  # E9 0A: not UTF-8, not CP949
    assert [issue.reason for issue in issues(line)] == ["undecodable_bytes"]
    monkeypatch.setattr(text, "FALLBACKS", ("cp949", "latin-1"))
    assert parse(line) == [ParseIssue("decoded_as:latin-1", "off:0", severity="info"),
                           RawRecord("off:0", {"text": "é"}, line)]
    korean = "가\n".encode("cp949")
    assert [issue.reason for issue in issues(korean)] == ["decoded_as:cp949"]
    monkeypatch.setattr(text, "FALLBACKS", ("latin-1", "cp949"))
    assert [issue.reason for issue in issues(korean)] == ["decoded_as:latin-1"]
    monkeypatch.setattr(text, "FALLBACKS", ())
    assert [issue.reason for issue in issues(korean)] == ["undecodable_bytes"]


def test_utf16_is_never_tried_as_another_encoding(monkeypatch):
    monkeypatch.setattr(text, "FALLBACKS", ("latin-1",))  # decodes anything
    data = codecs.BOM_UTF16_LE + b"\x00\xd8\n\x00"
    assert [issue.reason for issue in issues(data)] == ["undecodable_bytes"]
    assert texts(data) == ["�"]


@pytest.mark.parametrize("data", [
    b"\xed\xa0\x80 an encoded surrogate\n",
    codecs.BOM_UTF16_LE + b"\x00\xdc\x41\x00\n\x00",
    b"\xf4\x90\x80\x80 beyond the last code point\n",
])
def test_the_text_is_always_valid_unicode(data):
    for found in texts(data):
        found.encode("utf-8")  # raises on a lone surrogate
    assert "�" in texts(data)[0]


def test_bytes_that_were_not_text_are_still_cut_into_lines():
    data = b"\x00\x01binary\x00\nmore\xff\n"
    assert text.encoding_of(data) is None
    assert parse(data) == [
        RawRecord("off:0", {"text": "\x00\x01binary\x00"}, b"\x00\x01binary\x00\n"),
        ParseIssue("undecodable_bytes", "off:10", severity="info"),
        RawRecord("off:10", {"text": "more�"}, b"more\xff\n"),
    ]


# --- long lines ------------------------------------------------------------------------------------

@pytest.fixture
def short_lines(monkeypatch):
    monkeypatch.setattr(text, "LINE_MAX", 8)


def test_the_longest_line_is_a_mebibyte_and_even():
    assert text.LINE_MAX == 2**20 and text.LINE_MAX % 2 == 0


def test_a_long_line_is_cut_into_records_and_reported_once(short_lines):
    data = b"abcdefghijklmnopqrst\nshort\n0123456789\n"
    assert parse(data) == [
        ParseIssue("long_line", "off:0", severity="info"),
        RawRecord("off:0", {"text": "abcdefgh"}, b"abcdefgh"),
        RawRecord("off:8", {"text": "ijklmnop"}, b"ijklmnop"),
        RawRecord("off:16", {"text": "qrst"}, b"qrst\n"),
        RawRecord("off:21", {"text": "short"}, b"short\n"),
        ParseIssue("long_line", "off:27", severity="info"),
        RawRecord("off:27", {"text": "01234567"}, b"01234567"),
        RawRecord("off:35", {"text": "89"}, b"89\n"),
    ]
    assert_covers(data)


def test_a_line_is_long_when_it_has_more_bytes_than_the_limit_with_its_ending(short_lines):
    assert parse(b"1234567\nx\n") == [RawRecord("off:0", {"text": "1234567"}, b"1234567\n"),
                                       RawRecord("off:8", {"text": "x"}, b"x\n")]
    assert parse(b"12345678\nx\n") == [ParseIssue("long_line", "off:0", severity="info"),
                                        RawRecord("off:0", {"text": "12345678"}, b"12345678"),
                                        RawRecord("off:9", {"text": "x"}, b"x\n")]
    assert parse(b"123456\r\n") == [RawRecord("off:0", {"text": "123456"}, b"123456\r\n")]


def test_the_last_line_without_an_ending_follows_the_same_limit(short_lines):
    assert parse(b"12345678") == [RawRecord("off:0", {"text": "12345678"}, b"12345678")]
    assert parse(b"123456789") == [ParseIssue("long_line", "off:0", severity="info"),
                                   RawRecord("off:0", {"text": "12345678"}, b"12345678"),
                                   RawRecord("off:8", {"text": "9"}, b"9")]
    assert parse(b"a\n12345678") == [RawRecord("off:0", {"text": "a"}, b"a\n"),
                                     RawRecord("off:2", {"text": "12345678"}, b"12345678")]


@pytest.mark.parametrize("lead, char", [(7, "é"), (6, "한"), (7, "한"), (5, "😀"), (6, "😀"), (7, "😀")])
def test_a_cut_does_not_split_a_utf8_character(short_lines, lead, char):
    data = (b"a" * lead + char.encode("utf-8") + b"tail\n")
    found = parse(data)
    assert found[0] == ParseIssue("long_line", "off:0", severity="info")
    assert found[1] == RawRecord("off:0", {"text": "a" * lead}, b"a" * lead)
    assert found[2].record_ref == f"off:{lead}" and found[2].fields["text"].startswith(char)
    assert [issue.reason for issue in issues(data)] == ["long_line"]
    assert_covers(data)


def test_a_cut_falls_where_the_limit_is_when_no_character_starts_nearby(short_lines):
    data = b"abcd" + b"\x80" * 12 + b"\n"
    assert [record.raw for record in records(data)] == [b"abcd\x80\x80\x80\x80", b"\x80" * 8]
    assert_covers(data)
    exact = b"abcde" + "한".encode("utf-8") + b"zz\n"  # the character ends where the limit is
    assert [record.raw for record in records(exact)] == [b"abcde" + "한".encode("utf-8"), b"zz\n"]
    # A character has three bytes after its first at most: a fourth is not looked behind.
    far = b"abcd\xf0" + b"\x80" * 4 + b"zz\n"
    assert [record.raw for record in records(far)] == [b"abcd\xf0\x80\x80\x80", b"\x80zz\n"]


def test_a_long_utf16_line_is_cut_between_code_units(short_lines):
    data = codecs.BOM_UTF16_LE + "abcdefghij\nk".encode("utf-16-le")
    assert parse(data) == [
        ParseIssue("long_line", "off:0", severity="info"),
        RawRecord("off:0", {"text": "abc"}, data[:8]),
        RawRecord("off:8", {"text": "defg"}, data[8:16]),
        RawRecord("off:16", {"text": "hij"}, data[16:24]),
        RawRecord("off:24", {"text": "k"}, data[24:]),
    ]
    # A9 00 is U+00A9. A9 would continue a character in UTF-8; here nothing is moved for it.
    sign = codecs.BOM_UTF16_LE + "abc©©©©©".encode("utf-16-le")
    assert [(record.record_ref, record.fields["text"]) for record in records(sign)] == [
        ("off:0", "abc"), ("off:8", "©©©©"), ("off:16", "©")]
    assert [issue.reason for issue in issues(sign)] == ["long_line"]


def pieces(data: bytes, newline: bytes = b"\n", limit: int = 8) -> list[tuple[int, bytes, bool]]:
    return list(text._pieces(io.BytesIO(data), newline, limit))


def test_the_pieces_a_file_is_read_in():
    assert pieces(b"") == []
    assert pieces(b"a\n") == [(0, b"a\n", False)]
    assert pieces(b"a\nbc") == [(0, b"a\n", False), (2, b"bc", False)]
    assert pieces(b"\n\n") == [(0, b"\n", False), (1, b"\n", False)]
    assert pieces(b"0123456789\n") == [(0, b"01234567", True), (8, b"89\n", False)]
    assert pieces(b"0123456789abcdefgh") == [(0, b"01234567", True), (8, b"89abcdef", True), (16, b"gh", False)]
    assert pieces(b"a\x00\n\x00b\x00", b"\n\x00") == [(0, b"a\x00\n\x00", False), (4, b"b\x00", False)]


CONTENTS = [
    b"abcdefghijklmnopqrst\nshort\r\n\r\n0123456789\nlast",
    "가나다라마바사 아자차\n카타\n\n파하".encode("utf-8"),
    "가나다라마바사\n".encode("cp949") + b"\xff\xfe\xfd\n",
    codecs.BOM_UTF16_LE + "wide line one\r\n\r\ntwo\nthree".encode("utf-16-le") + b"\x00",
    codecs.BOM_UTF16_BE + "䄀ੁ wide\nx".encode("utf-16-be"),
    b"\n\n\n",
    b"x" * 100,
]


@pytest.mark.parametrize("data", CONTENTS)
@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 7, 16])
def test_how_the_file_is_read_in_chunks_changes_nothing(monkeypatch, short_lines, data, chunk):
    whole = parse(data)
    monkeypatch.setattr(text, "CHUNK", chunk)
    assert parse(data) == whole
    assert_covers(data)


def test_a_file_that_is_one_long_line_is_not_held_in_memory():
    data = b"x" * (24 * 2**20)
    src = source(data)
    tracemalloc.start()
    try:
        count = 0
        for item in text.TextParser().parse(src, CTX):
            count += isinstance(item, RawRecord)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert count == 24
    assert peak < 12 * 2**20
