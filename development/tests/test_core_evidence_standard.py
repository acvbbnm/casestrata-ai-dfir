"""The evidence standard (docs/design/EVIDENCE_HANDLING.md, docs/design/PHASE_F_PLAN.md F0): what a
collection holds is known to the baseline table, every kind of event says what it shows, every class
of evidence that proves an act can be judged absent, and the document says what the table says.

These checks are the machine half of "넣는 것, 적재, 가공, 활용, 해석". A failure names the gap and
the Phase F step that closes it; they all pass only when Phase F is done."""
import re
from pathlib import Path

import pytest

from casestrata.core import normalize, policy
from casestrata.core.analysis import anomaly, lateral
from casestrata.core.normalize import artifacts
from casestrata.core.parsers import path_of, registry
from query_case import SECOND, T0, Case, reader, rec

ROOT = Path(__file__).resolve().parent.parent
COLLECTIONS = Path(__file__).resolve().parent / "collections"
DOCUMENT = ROOT / "docs" / "design" / "EVIDENCE_HANDLING.md"
PLAN = ROOT / "docs" / "design" / "PHASE_F_PLAN.md"
# the classes that say something happened, which a person asks to be shown or ruled out
ACTS = ("execution", "configuration", "access", "logon", "network", "device", "deletion")


# --- 적재: what the table says is read, a parser reads ---------------------------------------------

def test_every_interpreted_entry_names_a_parser_that_exists_at_that_version_or_later():
    # the table must not say more than the code does; an export profile's version is its hash, so
    # only "from the first version" can be asked of it
    versions = {p.name: p.version for p in registry.PARSERS}
    gaps = []
    for entry in artifacts.table().entries:
        if entry.status != "interpreted":
            continue
        for name in entry.readers + entry.parsers:
            if name not in versions:
                gaps.append(f"{entry.id}: no parser {name} ({', '.join(entry.plan) or 'no plan'})")
            elif str(versions[name]).isdigit() and int(versions[name]) < entry.since:
                gaps.append(f"{entry.id}: {name} {versions[name]} < {entry.since}")
            elif not str(versions[name]).isdigit() and entry.since != 1:
                gaps.append(f"{entry.id}: {name} has a hash for a version, so since is 1")
    assert gaps == []


def test_the_codes_an_entry_promises_are_typed_by_the_parser_that_reads_it():
    # an entry that shares its file (a hive) is interpreted where a stream gave a typed record of its
    # codes (scope.py, 6.1.2): a code no mapping types would leave it untyped or without records for ever
    rules = normalize.default()
    artifacts_of = {p.name: p.artifacts for p in registry.PARSERS}
    gaps = []
    for entry in artifacts.table().entries:
        made = {a for name in entry.readers for a in artifacts_of.get(name, ())}
        gaps += [f"{entry.id}: {code}" for code in entry.kinds
                 if not any(rules.event_type_for(a, "", code) for a in made)]
    assert gaps == []


def test_every_plan_names_a_step_of_the_phase_f_plan_and_every_decision_one_of_the_design_spec():
    steps = set(re.findall(r"^### (F\d+)\. ", PLAN.read_text(encoding="utf-8"), re.M))
    spec = (ROOT / "docs" / "spec" / "05_DESIGN_SPEC.md").read_text(encoding="utf-8")
    decisions = {int(n) for n in re.findall(r"^\| (\d+) \| ", spec[spec.index("## 19."):], re.M)}
    for entry in artifacts.table().entries:
        assert set(entry.plan) <= steps, f"{entry.id}: {entry.plan}"
        assert entry.decision is None or entry.decision in decisions, f"{entry.id}: {entry.decision}"


# --- 넣는 것: what a collection holds, the table knows ------------------------------------------

def _lines(tool: str) -> list[tuple[str, str | None]]:
    """(path, the parser that takes it by its content, when its name alone is too common to say)."""
    lines = (COLLECTIONS / f"{tool}.txt").read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        if line.strip() and not line.startswith("#"):
            path, _, parser = line.partition("\t")
            out.append((path, parser or None))
    return out


def _paths(tool: str) -> list[str]:
    return [path for path, _ in _lines(tool)]


@pytest.mark.parametrize("tool", ["kape", "uac", "velociraptor", "cylr"])
def test_a_collection_of_each_tool_has_no_file_the_table_does_not_know(tool):
    table = artifacts.table()
    unknown = [p for p, parser in _lines(tool) if not table.entries_for(path_of(f"root:{tool}/{p}"), parser)]
    assert unknown == [], f"{tool}: files of no baseline table entry (PHASE_F_PLAN F10~F13, F15)"


def test_each_collection_is_told_by_its_marks():
    table = artifacts.table()
    for tool in ("kape", "uac", "velociraptor"):
        collector = next(c for c in table.collectors if c.id == tool)
        assert any(collector.pattern.fullmatch(path_of(f"root:{tool}/{p}")) for p in _paths(tool)), tool


# --- 가공: every kind of event says what it shows --------------------------------------------------

def test_every_event_type_has_an_evidence_class_and_every_artifact_file_types_or_says_it_does_not():
    rules = normalize.default()
    for artifact in rules.artifacts:
        common = rules._commons[artifact]
        assert (common.event_type is not None) != common.catch_all, common.file
    for event_type in {t for c in normalize.EVIDENCE for t in rules.event_types(c)}:
        assert rules.evidence_of(event_type) in normalize.EVIDENCE


# --- 활용: every class that proves an act can be judged absent --------------------------------------

def _template_classes() -> dict[str, set[str]]:
    rules = normalize.default()
    found: dict[str, set[str]] = {}
    for template in policy.builtin().templates.values():
        codes = template.predicate.get("event_code") or (None,)
        for channel in template.channels or ("",):
            for code in codes:
                kind = rules.evidence_of(rules.event_type_for(template.artifact, channel, code))
                if kind:
                    found.setdefault(kind, set()).add(template.id)
    return found


def test_the_templates_name_entries_of_the_table():
    table = artifacts.table()
    for template in policy.builtin().templates.values():
        assert template.needs is None or table.entry(template.needs) is not None, template.id


def test_every_class_of_evidence_that_proves_an_act_has_an_absence_template():
    found = _template_classes()
    assert [kind for kind in ACTS if kind not in found] == [], "classes no template judges (PHASE_F_PLAN F16)"


# --- 해석: execution is not presence -----------------------------------------------------------------

@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def _shimcache(i: int, name: str, at: int):
    return rec(f"s{i}", at=at, artifact="registry", channel="", lane="process", summary="shimcache",
               columns={"event_code": "shimcache", "event_type": "file_listed_in_shimcache", "process_name": name})


def test_a_shimcache_list_is_no_rare_program_and_a_run_is(case):
    case.stream([_shimcache(i, f"tool{i}.exe", T0 + i * SECOND) for i in range(30)], artifact="registry")
    case.stream([rec("p", at=T0, lane="process", columns={"event_code": "4688", "event_type": "process_start",
                                                          "process_name": "evil.exe"})])
    with reader(case) as conn:
        rare = {a.value for a in anomaly.detect(conn).items if a.kind == "rare_program"}
        narrowed = anomaly.detect(conn, {"event_types": ["file_listed_in_shimcache"]})
    assert rare == {"evil.exe"}
    assert not [a for a in narrowed.items if a.kind == "rare_program"]


def _cloud(at: int):
    return rec("c", host="123456789012", at=at, artifact="cloudtrail", channel="us-east-1", lane="cloud",
               columns={"event_code": "PutBucketPolicy", "event_type": "account_changed",
                        "actor_account": "arn:aws:iam::123456789012:user/x"})


@pytest.mark.parametrize(("record", "staged"), [
    (_shimcache(1, "rclone.exe", T0), False),
    (rec("p", at=T0, lane="process", columns={"event_code": "4688", "event_type": "process_start",
                                              "process_name": "rclone.exe"}), True),
])
def test_a_staging_tool_before_a_cloud_action_is_staging_when_it_ran_not_when_it_was_listed(case, record, staged):
    case.stream([record], artifact=record.norm.artifact)
    case.stream([_cloud(T0 + 60 * SECOND)], artifact="cloudtrail")
    with reader(case) as conn:
        found = lateral.hybrid_pivot(conn)
    assert bool([p for p in found.items if p.bridge == "cloud_staging_sequence"]) is staged


def test_the_document_lists_every_entry_of_the_table():
    text = DOCUMENT.read_text(encoding="utf-8")
    appendix = text[text.index("## 부록 A"):]
    listed = re.findall(r"^\| `([a-z0-9_]+)` \|", appendix, re.M)
    ids = [e.id for e in artifacts.table().entries]
    assert sorted(listed) == sorted(ids) and len(listed) == len(set(listed))
