"""Golden mapping tests (design spec 6.2, Phase B gate "골든 매핑 전수 통과").

Each file under tests/golden_mappings/<artifact>/ names one mapping file and holds records with the
whole of what the normalizer must make of them. A mapping file without a golden file fails the gate:
a mapping nobody checked against a record is a guess.
"""
from pathlib import Path

import pytest
import yaml

from casestrata.core import normalize

GOLDEN = Path(__file__).parent / "golden_mappings"


def _goldens():
    out = []
    for path in sorted(GOLDEN.rglob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for case in data["cases"]:
            out.append(pytest.param(data, case, id=f"{path.relative_to(GOLDEN).as_posix()}::{case['name']}"))
    return out


@pytest.mark.parametrize(("golden", "case"), _goldens())
def test_golden_case(golden, case):
    got = normalize.default().apply(case["record"], golden["artifact"])
    expect = case["expect"]
    common = golden["mapping"].endswith("/" + normalize.COMMON)
    assert got.mapping == (None if common else golden["mapping"])
    assert got.host == expect["host"]
    assert got.channel == expect["channel"]
    assert got.event_code == expect["event_code"]
    assert got.lane == expect["lane"]
    assert got.event_type == expect["event_type"]
    assert dict(got.columns) == expect["columns"]
    assert dict(got.attrs) == expect["attrs"]
    assert got.summary == expect["summary"]
    assert [[t.field, t.kind, t.raw, t.format] for t in got.times] == expect["times"]
    assert list(got.issues) == expect["issues"]


def test_every_mapping_file_has_a_golden_file():
    covered = {yaml.safe_load(p.read_text(encoding="utf-8"))["mapping"] for p in GOLDEN.rglob("*.yaml")}
    missing = sorted(set(normalize.default().mapping_files()) - covered)
    assert missing == []


def test_golden_files_name_mapping_files_that_exist():
    files = set(normalize.default().mapping_files())
    named = {p.relative_to(GOLDEN).as_posix(): yaml.safe_load(p.read_text(encoding="utf-8"))["mapping"]
             for p in GOLDEN.rglob("*.yaml")}
    assert {k: v for k, v in named.items() if v not in files} == {}
