"""STIX 2.1 bundle of the IOCs a person marked (FR-08.3; design spec 10.9).

For sharing outside the case, so only ``ioc`` annotations a person wrote or adopted (a live
``adopt`` approval) go in; the AI's IOC drafts do not. Identifiers are UUIDv5 of the value, so the
same IOC has the same STIX id in every export. Pattern strings escape ``\\`` and ``'`` (an IOC value
is a string from the evidence).
"""
from __future__ import annotations

import sqlite3
import uuid
from typing import Any

from casestrata.core import digest
from casestrata.core.connect import reading

NAMESPACE = uuid.UUID("6f1c2a52-8c1b-4b0e-9a55-2f6d7c1e9b10")
PATTERNS = {
    "ipv4": "[ipv4-addr:value = '{}']",
    "ip": "[ipv4-addr:value = '{}']",
    "ipv6": "[ipv6-addr:value = '{}']",
    "domain": "[domain-name:value = '{}']",
    "url": "[url:value = '{}']",
    "sha256": "[file:hashes.'SHA-256' = '{}']",
    "sha1": "[file:hashes.'SHA-1' = '{}']",
    "md5": "[file:hashes.MD5 = '{}']",
    "file_name": "[file:name = '{}']",
    "email": "[email-addr:value = '{}']",
    "account": "[user-account:account_login = '{}']",
}
EPOCH = "1970-01-01T00:00:00.000Z"


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stamp(text: str | None) -> str:
    if not text:
        return EPOCH
    return text.replace("+00:00", "Z") if text.endswith("+00:00") else text


def bundle(evidence: sqlite3.Connection, analysis: sqlite3.Connection) -> dict[str, Any]:
    objects = []
    skipped = []
    with reading(analysis), reading(evidence):
        rows = analysis.execute("SELECT annotation_uid, cite, ioc_type, ioc_value, comment, origin, created_at "
                                "FROM annotations WHERE kind = 'ioc' ORDER BY annotation_id").fetchall()
        for uid, cite, ioc_type, value, comment, origin, created in rows:
            if origin != "human" and not digest.confirmed(evidence, analysis, "annotation", uid):
                continue
            template = PATTERNS.get((ioc_type or "").lower())
            if template is None:
                skipped.append({"annotation_uid": uid, "ioc_type": ioc_type})
                continue
            key = f"{ioc_type.lower()}:{value}"
            objects.append({
                "type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(NAMESPACE, key)}",
                "created": _stamp(created), "modified": _stamp(created), "valid_from": _stamp(created),
                "pattern_type": "stix", "pattern": template.format(_quote(value)), "name": value,
                "description": comment or "", "external_references": [{"source_name": "casestrata", "external_id": cite}],
            })
    objects.sort(key=lambda o: o["id"])
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NAMESPACE, '|'.join(o['id'] for o in objects))}",
            "objects": objects, "skipped": skipped, "untrusted_evidence": True}
