"""What the documents say about the commands, the tools, the tables and the rules is what the code has
(the hardening work order's gate 8). A document is not proved right by this: the things a reader
acts on by name or by number are held to the code, so a command added, a table added or a tool
renamed without its line in the documents fails here.

The design documents were frozen on 2026-12-01 (decision record 008): what changed in the code since is
written in ``docs/PATCHES.md`` only. So the code is held to the frozen documents and the patch record
together: a command or a tool added since has its line there.
"""
from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from casestrata.core import cli, control, errors, mcp_server, normalize, rules
from casestrata.core.ingest import tools
from casestrata.core.store import schema
from query_case import Case

REPO = Path(__file__).resolve().parent.parent
README = "README.md"
ARCH = "docs/spec/04_ARCHITECTURE_API_FUNCTIONS.md"
DESIGN = "docs/spec/05_DESIGN_SPEC.md"
ERD = "docs/spec/03_ERD_DATA_MODEL.md"
API = "docs/deliverables/09_API_SPEC.md"
MANUAL = "docs/deliverables/12_OPERATIONS_MANUAL.md"
PATCHES = "docs/PATCHES.md"   # what changed since the documents were frozen
NOT_THERE = ("아직 없", "만들지 않", "두지 않", "없는 명령", "아직 하지 않", "미구현")   # how a document says something is not there
SPEC = ("docs/spec/02_SRS_FR_NFR.md", "docs/spec/03_ERD_DATA_MODEL.md", "docs/spec/04_ARCHITECTURE_API_FUNCTIONS.md",
        "docs/spec/05_DESIGN_SPEC.md", "docs/spec/HANDOVER_FOR_AI.md")


def text(name: str) -> str:
    return (REPO / name).read_text(encoding="utf-8")


def commands() -> dict[str, list[str]]:
    """The commands of the command line with their options: ``root add`` is one command."""
    found: dict[str, list[str]] = {}
    top = next(a for a in cli._parser()._actions if isinstance(getattr(a, "choices", None), dict))
    for name, sub in top.choices.items():
        inner = next((a for a in sub._actions if isinstance(getattr(a, "choices", None), dict)), None)
        for full, parser in ([(f"{name} {n}", p) for n, p in inner.choices.items()] if inner else [(name, sub)]):
            found[full] = [o for a in parser._actions for o in a.option_strings if o not in ("-h", "--help")]
    return found


@pytest.mark.parametrize("document", [ARCH, API])
def test_every_command_and_option_of_the_command_line_is_in_the_documents_that_list_them(document):
    body = text(document) + text(PATCHES)
    for name, options in commands().items():
        assert re.search(rf"`casestrata {re.escape(name)}\b", body) or f"`{name} " in body or f"`{name}`" in body, name
        for option in options:
            assert option in body, (name, option)


@pytest.mark.parametrize("document", [README, ARCH, DESIGN, ERD, API, MANUAL, "docs/spec/02_SRS_FR_NFR.md"])
def test_no_document_names_a_command_that_is_not_there_without_saying_so(document):
    known = {name.split()[0] for name in commands()}
    for line in text(document).splitlines():
        for said in re.findall(r"casestrata(?:\.exe)? ([a-z][a-z-]+)", line):
            if said not in known:
                assert any(word in line for word in NOT_THERE), (said, line[:200])


def test_the_help_of_the_command_line_names_every_command_the_readme_runs():
    known = {name.split()[0] for name in commands()}
    run = set(re.findall(r"casestrata\.exe ([a-z][a-z-]+)", text(README)))
    assert run and run <= known, run - known
    # every command says in the help what it does (one added without a help text is not in this list)
    top = next(a for a in cli._parser()._actions if isinstance(getattr(a, "choices", None), dict))
    said = {action.dest: action.help for action in top._choices_actions}
    assert set(said) == set(top.choices), set(top.choices) - set(said)
    assert all(isinstance(line, str) and len(line) > 10 for line in said.values())


def test_the_tools_an_ai_has_are_those_the_api_document_lists_and_the_readme_counts(tmp_path):
    made = Case(tmp_path)
    try:
        with closing(mcp_server.Server(made.dir)) as server:
            server_tools = set(server.tools)
    finally:
        made.close()
    body = text(API)
    table = body[body.index("## 4. MCP"):body.index("## 5. CLI")]
    listed = set(re.findall(r"^\| `([a-z_]+)` \| ", table, re.M))
    patches = text(PATCHES)
    # the tools of every patch: each that adds one has a section "### MCP 도구" with their table
    since: set[str] = set()
    for part in patches.split("### MCP 도구")[1:]:
        block = re.split(r"^#{2,3} ", part, maxsplit=1, flags=re.M)[0]
        since |= set(re.findall(r"^\| `([a-z_]+)` \| ", block, re.M))
    assert since and not since & listed, since & listed       # a tool of a patch is one the frozen document has not
    assert listed | since == server_tools, (sorted(server_tools - listed - since), sorted((listed | since) - server_tools))
    assert f"MCP 도구 {len(server_tools)}개" in text(README)
    assert f"도구는 모두 {len(server_tools)}개다" in patches


@pytest.mark.parametrize("document", [DESIGN, API])
def test_the_error_codes_of_the_documents_are_those_of_the_catalog(document):
    # the documents are frozen with the codes there were then; a code added since is in the patch record
    frozen = set(errors.CATALOG) - set(errors.ADDED_AFTER_FREEZE)
    said = set(re.findall(r"`(E_[A-Z_]+)`", text(document)))
    assert said == frozen, (sorted(frozen - said), sorted(said - frozen))
    assert set(errors.ADDED_AFTER_FREEZE) <= set(errors.CATALOG)
    assert all(f"`{code}`" in text(PATCHES) for code in errors.ADDED_AFTER_FREEZE)


@pytest.mark.parametrize("name", ["evidence", "analysis", "control"])
def test_the_number_of_tables_the_documents_give_is_the_number_the_schema_has(name):
    conn = sqlite3.connect(":memory:")
    schema.create(conn, name)
    tables = [row[0] for row in conn.execute("select name from sqlite_master where type = 'table' and name not like "
                                             "'sqlite_%' and name not like 'raw_fts_%'")]
    conn.close()
    for document in (DESIGN, ERD):
        body = text(document)
        said = re.findall(rf"^#+ [\d.]+ `{name}\.sqlite` \((\d+)개\)", body, re.M)
        assert said and all(int(n) == len(tables) for n in said), (document, said, len(tables))
        assert not [table for table in tables if f"`{table}`" not in body], document


def test_the_design_spec_names_every_dependency_and_every_kind_of_job():
    body = text(DESIGN)
    block = text("pyproject.toml").split("dependencies = [", 1)[1].split("\n]", 1)[0]
    for package in re.findall(r'^\s*"([A-Za-z0-9_.\-]+)', block, re.M):
        assert package.lower() in body.lower(), package
    for kind in control.JOB_TYPES:
        assert f"`{kind}`" in body, kind


def test_the_documents_count_the_rules_shipped_and_name_the_adapters_of_external_tools():
    # the documents are frozen with the rules there were then; the patch record says how many there are now
    shipped = rules.builtin(normalize.default())
    for document in (DESIGN, "docs/design/EVIDENCE_HANDLING.md", MANUAL):
        assert f"규칙 {RULES_WHEN_FROZEN}개" in text(document), document
    assert f"내장 규칙은 모두 {len(shipped.rules)}개다" in text(PATCHES)
    for document in (DESIGN, ARCH, API, MANUAL):
        body = text(document) + text(PATCHES)       # an adapter added since the freeze is in the patch record
        assert all(f"`{name}`" in body for name in tools.ADAPTERS), document


def test_every_path_the_viewer_serves_is_in_the_api_document():
    import inspect

    from casestrata.core import viewer

    def plain(path: str) -> str:
        return re.sub(r"<[^>]+>|\{[^}]+\}", "", path).split("?")[0].rstrip("/")

    served = {(method, plain(path)) for method, path in re.findall(r'\("(GET|POST)", "(/api/[A-Za-z_/]+)"\)',
                                                                 inspect.getsource(viewer))}
    # the API document as it was frozen, and the paths the patch record adds
    listed = {(method, plain(path)) for method, path in re.findall(r"^\| (GET|POST) \| `(/api/[^`]+)`",
                                                                 text(API) + text(PATCHES), re.M)}
    assert len(served) > 40
    missing = sorted(route for route in served if route not in listed
                     and not any(method == route[0] and path.startswith(route[1] + "/") for method, path in listed))
    assert not missing, missing


SCREENS_DIR = REPO / "casestrata" / "core" / "static" / "js" / "screens"


def _block(shell: str, name: str) -> str:
    found = re.search(rf"^const {name} = \{{(.*?)\}};", shell, re.M | re.S)
    return found.group(1) if found else ""


def screen_problems(shell: str, files: set[str]) -> list[str]:
    """What does not hold between the screen files and what the shell (``main.js``) registers (patch 9-1; the test
    counted files): every ``SCREENS`` entry renders the module of its own name, imported from ``./screens/``; every
    ``MOVED`` entry is a screen file and goes to a screen of ``SCREENS``; every screen file is one or the other."""
    imported = {local: module for local, module in
                re.findall(r'^import (\w+)(?:, \{[^}]*\})? from "\./screens/(\w+)\.js";', shell, re.M)}
    screens = dict(re.findall(r"^\s*(\w+): \{[^}]*render: (\w+)", _block(shell, "SCREENS"), re.M))
    moved = dict(re.findall(r'(\w+): \["(\w+)"', _block(shell, "MOVED")))
    problems = [f"{key}: renders {render}, not ./screens/{key}.js" for key, render in screens.items()
                if imported.get(render) != key]
    problems += [f"moved {key}: no such file" for key in moved if key not in files]
    problems += [f"moved {key}: to {to}, not a screen" for key, to in moved.items() if to not in screens]
    problems += [f"{name}.js: neither a screen nor moved" for name in sorted(files - set(screens) - set(moved))]
    problems += [f"{key}: no file" for key in sorted(set(screens) - files)]
    return problems


def test_the_screens_the_documents_count_are_the_screens_there_are():
    shell = (SCREENS_DIR.parent / "main.js").read_text(encoding="utf-8")
    files = {path.stem for path in SCREENS_DIR.glob("*.js")}
    assert screen_problems(shell, files) == []
    # patch 9-3: the screens the shell registers and the old paths moved to them, counted apart (it counted files)
    screens = re.findall(r"^\s*(\w+): \{[^}]*render: ", _block(shell, "SCREENS"), re.M)
    moved = re.findall(r'(\w+): \["', _block(shell, "MOVED"))
    assert (len(screens), len(moved)) == (10, 2) and len(screens) + len(moved) == len(files)
    assert f"전체 {len(screens)}개 화면(이전 경로 {len(moved)}개는 이동 별칭)" in text(README)
    # the architecture is frozen (decision 008) with the files counted: the patch record says the difference
    assert f"뷰어({len(files)}개 화면" in text(ARCH)
    assert f"등록 화면 {len(screens)}개와 이동 별칭 {len(moved)}개" in text(REPO / "docs" / "PATCHES.md")


# --- what the first of these tests did not look at (the review of Phase 4) --------------------------------

PLANNED = ("`doctor`", "`rules fetch`", "casestrata[ml]", "`reparse`")   # designed, not built
RULES_WHEN_FROZEN = 23    # the rules shipped when the documents were frozen (2026-12-01)
BUILT_SINCE = ("`verify-originals`",)   # the frozen documents say "not there yet"; built since, and the patch record says so


def test_what_the_frozen_documents_call_not_built_and_now_is_stands_in_the_patch_record():
    patches = text(PATCHES)
    built = patches[patches.index("### 문서가 아직 없다고 적은 것 가운데 생긴 것"):patches.index("### 하지 않기로 한 것")]
    dropped = patches[patches.index("### 하지 않기로 한 것"):patches.index("### 문서와 다른 채로 남은 것")]
    known = {name.split()[0] for name in commands()}
    for name in BUILT_SINCE:
        assert name in built and name.strip("`") in known, name
    assert "FR-06.4" in built and "FR-07.3" in built
    assert "FR-03.2" in dropped and "casestrata[ml]" in dropped and "Skeptic" in dropped
    for name in PLANNED:                              # and what is still not built is not said to be
        assert name not in built, name


@pytest.mark.parametrize("document", [README, API, MANUAL, *SPEC])
def test_what_was_designed_and_not_built_is_named_only_where_that_is_said(document):
    """A command, an install extra or a job the design has and the code has not: every paragraph that
    names one says it is not there. The name of a job in the list of job kinds is told by the list."""
    for line in text(document).splitlines():
        if not any(name in line for name in PLANNED):
            continue
        only_reparse = "`reparse`" in line and not any(name in line for name in PLANNED if name != "`reparse`")
        if only_reparse and ("`reinterpret`" in line and "`register_root`" in line and "아직" not in line):
            continue                       # a bare list of the job kinds a row of a table may hold
        assert any(word in line for word in NOT_THERE), line[:220]


def test_the_counts_of_tables_are_right_wherever_a_document_gives_them():
    counts = {}
    for name in ("evidence", "analysis", "control"):
        conn = sqlite3.connect(":memory:")
        schema.create(conn, name)
        counts[name] = conn.execute("select count(*) from sqlite_master where type = 'table' and name not like "
                                    "'sqlite_%' and name not like 'raw_fts_%'").fetchone()[0]
        conn.close()
    body = text(ERD)
    for name, count in counts.items():
        assert f"| `{name}.sqlite` | {count} |" in body, name
    assert f"표는 모두 {sum(counts.values())}개다" in body
    assert f"증거 DB({counts['evidence']}) + 분석 DB({counts['analysis']}) + 제어 DB({counts['control']})" in body
    handover = text("docs/spec/HANDOVER_FOR_AI.md")
    assert f"증거 {counts['evidence']}표, 분석 {counts['analysis']}표, 제어 {counts['control']}표" in handover
    assert f"에러 코드 {len(errors.CATALOG) - len(errors.ADDED_AFTER_FREEZE)}개" in handover   # as it was frozen


def test_the_tables_an_ai_may_write_are_those_the_design_spec_lists():
    from casestrata.core import connect

    body = text(DESIGN)
    assert f"쓸 수 있는 표는 {len(connect.MCP_WRITABLE)}개다" in body
    assert f"3.2의 {len(connect.MCP_WRITABLE)}개 밖의 표에 쓰기" in body
    paragraph = next(line for line in body.splitlines() if "쓸 수 있는 표는" in line)
    assert not [table for table in connect.MCP_WRITABLE if f"`{table}`" not in paragraph]


def test_the_jobs_the_engine_does_are_those_the_design_spec_says_it_does():
    """Asked for, each job kind the document says the engine does not do ends as the document says."""
    import inspect

    from casestrata.core.ingest import engine

    source = inspect.getsource(engine.Engine._do)
    done = set(re.findall(r'job\.type == "([a-z_]+)"', source))
    paragraph = next(line for line in text(DESIGN).splitlines() if "엔진이 지금 하는 것은" in line)
    says_done = set(re.findall(r"`([a-z_]+)`", paragraph.split("엔진이 지금 하는 것은", 1)[1].split("다.", 1)[0]))
    says_not = set(re.findall(r"`([a-z_]+)`", paragraph.split("다.", 2)[1].split("는 큐에", 1)[0])) if "는 큐에" in paragraph else set()
    assert done == says_done, (done, says_done)
    assert says_not == set(control.JOB_TYPES) - done, (says_not, set(control.JOB_TYPES) - done)


def test_the_screens_of_the_module_list_are_counted_too():
    screens = list((REPO / "casestrata" / "core" / "static" / "js" / "screens").glob("*.js"))
    assert f"더해 {len(screens)}개)" in text(ARCH)


def test_a_requirement_is_not_rewritten_to_what_was_built():
    """A requirement the code does not meet stays as it was written, and is listed as not built. The
    words of these four are held here so that none is quietly made to say what the code does."""
    body = text("docs/spec/02_SRS_FR_NFR.md")
    rows = {line.split("|")[1].strip(" *"): line for line in body.splitlines() if line.startswith("| **")}
    assert "비지도 Isolation Forest로 규칙에 안 걸린 이상치를 점수와 기여 특성과 함께 낸다. 선택 설치 항목이다." in rows["FR-03.2"]
    assert "결정론 체인 검증과 Skeptic 반증 감사가 인용 실존, 시간 순서 역전, 근거 등급 과장, 로그 공백, 미검토 갈래를 점검한다." in rows["FR-06.4"]
    assert "공격 영역 커버리지, Skeptic 감사를 한 화면에서 제공한다." in rows["FR-07.3"]
    assert "`verify-originals`로 원본 변경을 찾는다." in rows["NFR-01"]
    unmet = body[body.index("## 6. 구현되지 않은 요구사항"):]
    for name in ("FR-03.2", "FR-06.4", "FR-07.3", "NFR-01"):
        assert "미구현(6장)" in rows[name] and f"| {name} |" in unmet, name
