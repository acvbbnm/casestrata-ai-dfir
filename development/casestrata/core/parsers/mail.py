"""Mail as files (design spec 6.1.1, F15): a message (``.eml``, RFC 5322 and MIME) and a mailbox (``mbox``, the
messages one after another, each after a line that starts with ``From ``). Read with the standard library's
``email`` package.

A message is one record: who sent it, to whom, the subject, its Date header, its Message-ID, the first and
the last Received hop (the sender's side and the receiving server's), X-Originating-IP, and the names of
its attachments. Each attachment is one record more: its name, type, size and SHA-256. The body is not
put in the fields (the raw record keeps the message).
"""
from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import orjson

from casestrata.core.parsers import ParseContext, ParseIssue, RawRecord

if TYPE_CHECKING:
    from casestrata.core.accessor.source import SpooledSource

FILE_MAX = 512 * 2**20
TEXT_MAX = 2000
_IP = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7})\]?")
_HEADERS = (b"From:", b"To:", b"Subject:", b"Date:", b"Message-ID:", b"Received:", b"MIME-Version:", b"Return-Path:")


def _text(value: Any) -> str | None:
    if value is None:
        return None
    return str(value).replace("\r", " ").replace("\n", " ").strip()[:TEXT_MAX] or None


def _date(value: str | None) -> str | None:
    try:
        when = email.utils.parsedate_to_datetime(value) if value else None
    except (TypeError, ValueError, IndexError):
        return None
    return when.isoformat() if when is not None else None


def message_records(raw: bytes, ref: str) -> Iterator[tuple[str, dict[str, Any], bytes]]:
    message = email.message_from_bytes(raw, policy=email.policy.compat32)
    received = message.get_all("Received") or []
    hops = [_IP.search(str(r)) for r in received]
    names = []
    attachments = []
    for part in message.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if not name and part.get_content_disposition() != "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        names.append(_text(name) or "")
        attachments.append({"kind": "attachment", "file_name": _text(name), "content_type": part.get_content_type(),
                            "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
    base = {"message_id": _text(message.get("Message-ID")), "subject": _text(message.get("Subject")),
            "sender": _text(message.get("From")), "to": _text(message.get("To")), "cc": _text(message.get("Cc")),
            "date": _date(message.get("Date"))}
    fields = {"kind": "message", **base, "reply_to": _text(message.get("Reply-To")),
              "return_path": _text(message.get("Return-Path")), "originating_ip": _text(message.get("X-Originating-IP")),
              "first_hop_ip": next((h[1] for h in reversed(hops) if h), None), "last_hop_ip": next((h[1] for h in hops if h), None),
              "hops": len(received), "attachments": ", ".join(n for n in names if n) or None,
              "auth_results": _text(message.get("Authentication-Results"))}
    yield ref, {k: v for k, v in fields.items() if v not in (None, "")}, raw
    for i, attachment in enumerate(attachments):
        merged = {k: v for k, v in {**attachment, **{k: base[k] for k in ("message_id", "subject", "sender", "date")}}.items()
                  if v not in (None, "")}
        yield f"{ref}/att:{i}", merged, orjson.dumps(merged)


class EmlParser:
    name = "mail_eml"
    version = "1"
    artifacts = ("mail",)
    origin = "original"
    fidelity = "structured"

    def sniff(self, head: bytes, name: str) -> float:
        hits = sum(1 for h in _HEADERS if re.search(rb"(?m)^" + re.escape(h), head[:16384]))
        if name.lower().endswith((".eml", ".msg.txt")) and hits >= 2:
            return 0.9
        return 0.6 if hits >= 4 and not head.startswith(b"From ") else 0.0

    def fields_of(self, raw: bytes, ctx: ParseContext) -> dict[str, Any] | None:
        if raw.lstrip()[:1] == b"{":
            try:
                value = orjson.loads(raw)
            except orjson.JSONDecodeError:
                return None
            return value if isinstance(value, dict) else None
        return next((f for _, f, _ in message_records(raw, "msg:0")), None)

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        if len(raw) > FILE_MAX:
            yield ParseIssue("mail_too_large", "msg:0", lost=1)
            return
        for ref, fields, payload in message_records(raw, "msg:0"):
            yield RawRecord(ref, fields, payload)


class MboxParser(EmlParser):
    name = "mail_mbox"
    version = "1"

    def sniff(self, head: bytes, name: str) -> float:
        if not head.startswith(b"From "):
            return 0.0
        return 0.9 if any(re.search(rb"(?m)^" + re.escape(h), head[:16384]) for h in (b"Subject:", b"Message-ID:", b"Date:")) \
            else 0.0

    def parse(self, src: SpooledSource, ctx: ParseContext) -> Iterator[RawRecord | ParseIssue]:
        with src.open() as handle:
            raw = handle.read(FILE_MAX + 1)
        if len(raw) > FILE_MAX:
            yield ParseIssue("mail_too_large", "msg:0", lost=1)
            return
        starts = [m.start() for m in re.finditer(rb"(?m)^From [^\r\n]*\r?\n", raw) if m.start() == 0 or raw[m.start() - 1:m.start()] == b"\n"]
        for n, start in enumerate(starts):
            end = starts[n + 1] if n + 1 < len(starts) else len(raw)
            body = raw[start:end]
            body = body.split(b"\n", 1)[1] if b"\n" in body else b""          # the From_ line is mbox's, not the message's
            body = re.sub(rb"(?m)^>(>*From )", rb"\1", body)                  # mboxrd quoting
            for ref, fields, payload in message_records(body, f"msg:{n}"):
                yield RawRecord(ref, fields, payload)
