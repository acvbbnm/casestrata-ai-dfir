"""Field dictionary, mapping compiler and Normalizer (design spec 6.2, 6.3)."""
import shutil
import textwrap

import pytest

from casestrata.core import normalize
from casestrata.core.normalize import MappingError, lookup

COMMON = """\
schema: 1
source: "test"
artifact: demo
lane: system
catch_all: true
host: {from: h}
channel: {from: ch}
event_code: {from: id}
time: [{field: t, kind: event}]
summary: "{channel} {event_code}"
"""


def _tree(tmp_path, files, fields=None):
    """A rule folder with the package's dictionary (or ``fields``) and the given mapping files."""
    root = tmp_path / "rules"
    (root / "mappings").mkdir(parents=True)
    if fields is None:
        shutil.copy(normalize.HERE / normalize.FIELDS_FILE, root / normalize.FIELDS_FILE)
    else:
        (root / normalize.FIELDS_FILE).write_text(textwrap.dedent(fields), encoding="utf-8")
    for rel, text in files.items():
        path = root / "mappings" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def _refused(tmp_path, files, fields=None):
    with pytest.raises(MappingError) as caught:
        normalize.compile(_tree(tmp_path, files, fields))
    return caught.value


def _mapping(body, match='{artifact: demo, channel: Sec, event_code: ["1"]}'):
    return f'schema: 1\nsource: "test"\nmatch: {match}\n' + textwrap.dedent(body)


# ---------------------------------------------------------------- the package's own rules

def test_the_package_rules_compile_and_hash_the_same_twice():
    a, b = normalize.compile(), normalize.compile()
    assert a.norm_hash == b.norm_hash == normalize.norm_hash()
    assert len(a.norm_hash) == 32
    assert "evtx" in a.artifacts and "text" in a.artifacts


def test_every_column_field_is_an_events_column():
    for spec in normalize.default().fields.values():
        assert (spec.storage == "column") == (spec.name in normalize.COLUMNS)


def test_sigma_names_point_to_one_field_each():
    sigma = normalize.default().sigma
    assert sigma["TargetUserName"] == "target_account"
    assert sigma["CommandLine"] == "command_line"


# ---------------------------------------------------------------- norm_hash

def test_norm_hash_follows_content_and_path(tmp_path):
    base = normalize.compile(_tree(tmp_path / "a", {"demo/_artifact.yaml": COMMON})).norm_hash
    same = normalize.compile(_tree(tmp_path / "b", {"demo/_artifact.yaml": COMMON})).norm_hash
    edited = normalize.compile(_tree(tmp_path / "c", {"demo/_artifact.yaml": COMMON + "# note\n"})).norm_hash
    moved = normalize.compile(_tree(tmp_path / "d", {"demo/_artifact.yaml": COMMON,
                                                     "demo/x.yaml": _mapping("lane: auth\nevent_type: one\n"
                                                                             "evidence: other\n")})).norm_hash
    assert base == same
    assert len({base, edited, moved}) == 3


def test_a_file_that_is_not_yaml_is_hashed_and_refused(tmp_path):
    err = _refused(tmp_path, {"demo/_artifact.yaml": COMMON, "demo/notes.txt": "x"})
    assert err.file == "mappings/demo/notes.txt"


# ---------------------------------------------------------------- refusals

@pytest.mark.parametrize(("files", "problem"), [
    ({"demo/_artifact.yaml": COMMON.replace('source: "test"\n', "")}, "source"),
    ({"demo/_artifact.yaml": COMMON.replace('source: "test"', 'source: "  "')}, "source"),
    ({"demo/_artifact.yaml": COMMON.replace("schema: 1", "schema: 2")}, "schema must be 1"),
    ({"demo/_artifact.yaml": COMMON.replace("artifact: demo", "artifact: other")}, "folder's name"),
    ({"demo/_artifact.yaml": COMMON.replace("lane: system", "lane: nowhere")}, "lane must be one of"),
    ({"demo/_artifact.yaml": COMMON + "colour: red\n"}, "unknown key 'colour'"),
    ({"demo/_artifact.yaml": COMMON + "lane: auth\n"}, "key given twice"),
    ({"demo/_artifact.yaml": COMMON.replace("kind: event", "kind: someday")}, "unknown kind"),
    ({"demo/_artifact.yaml": COMMON.replace('"{channel} {event_code}"', '"{nobody}"')}, "not a field name"),
    ({"demo/_artifact.yaml": COMMON.replace('"{channel} {event_code}"', '"{host.__class__}"')}, "not a field name"),
    ({"demo/_artifact.yaml": COMMON.replace('"{channel} {event_code}"', '"{host!r}"')}, "not a field name"),
    ({"demo/_artifact.yaml": COMMON.replace('"{channel} {event_code}"', '"{host"')}, "summary"),
    ({"demo/x.yaml": _mapping("lane: auth\n")}, "no _artifact.yaml"),
    ({"demo/_artifact.yaml": COMMON, "demo/sub/x.yaml": _mapping("lane: auth\n")}, "mappings/<artifact>/<name>.yaml"),
    ({"Demo/_artifact.yaml": COMMON.replace("artifact: demo", "artifact: Demo")}, "lower-case name"),
    ({"demo/_artifact.yaml": "- a list\n"}, "not a mapping of keys"),
    ({"demo/_artifact.yaml": "schema: [\n"}, "not readable YAML"),
])
def test_files_that_are_refused(tmp_path, files, problem):
    assert problem in _refused(tmp_path, files).problem


@pytest.mark.parametrize(("body", "problem"), [
    ("fields: {nobody: {from: x}}\n", "not in the field dictionary"),
    ("fields: {record_id: {from: x}}\n", "kept as attr"),
    ("attrs: {src_ip: {from: x}}\n", "kept as column"),
    ("fields: {src_ip: {from: x, transform: int}}\n", "cannot give a ip"),
    ("fields: {src_ip: {from: x, transform: shout}}\n", "unknown transform"),
    ("fields: {src_ip: {from: x, const: 1.2.3.4}}\n", "exactly one of from and const"),
    ("fields: {src_ip: {}}\n", "exactly one of from and const"),
    ("fields: {outcome: {const: maybe}}\n", "not a outcome"),
    ("fields: {logon_type: {const: three}}\n", "not a int"),
    ("fields: {src_ip: {const: 1.2.3.4, empty: ['-']}}\n", "const takes nothing else"),
    ("fields: {target_account: {from: [a, b, c], transform: account_join}}\n", "takes two fields"),
    ("fields: {target_account: {from: a, transform: account_join}}\n", "takes two fields"),
    ("fields: {src_ip: {from: x, pattern: '('}}\n", "bad pattern"),
    ("fields: {src_ip: {from: x, pattern: 'a(b)(c)'}}\n", "exactly one group"),
    ("fields: {outcome: {from: x, map: {ok: fine}}}\n", "success or failure"),
    ("fields: {src_ip: {from: x, map: {a: 1}}}\n", "strings to strings"),
    ("fields: {src_ip: {from: x, empty: '-'}}\n", "list of strings"),
    ("fields: {src_ip: {from: x, wat: 1}}\n", "unknown key 'wat'"),
    ("fields: {src_ip: {from: ''}}\n", "dotted name"),
    ("fields: {src_ip: {from: a..b}}\n", "dotted name"),
    ("fields: {src_ip: {from: .a}}\n", "dotted name"),
    ("event_type: Logon\n", "lower-case name"),
    ("time: [{field: t, kind: event}, {field: t, kind: created}]\n", "listed twice"),
    ("time: {field: t}\n", "must be a list"),
    ("fields: [a]\n", "must be a mapping"),
])
def test_rules_that_are_refused(tmp_path, body, problem):
    err = _refused(tmp_path, {"demo/_artifact.yaml": COMMON, "demo/x.yaml": _mapping(body)})
    assert problem in err.problem
    assert err.file == "mappings/demo/x.yaml"


@pytest.mark.parametrize("match", [
    "{artifact: demo}",
    "{artifact: other, channel: Sec}",
    "{artifact: demo, channel: ''}",
    "{artifact: demo, event_code: []}",
    "{artifact: demo, event_code: [true]}",
    "{artifact: demo, host: x}",
    "[demo]",
])
def test_matches_that_are_refused(tmp_path, match):
    _refused(tmp_path, {"demo/_artifact.yaml": COMMON, "demo/x.yaml": _mapping("lane: auth\n", match)})


@pytest.mark.parametrize(("a", "b"), [
    ('{artifact: demo, channel: Sec, event_code: ["1"]}', '{artifact: demo, channel: sec, event_code: [1, 2]}'),
    ('{artifact: demo, channel: Sec}', '{artifact: demo, channel: Sec, event_code: ["1"]}'),
    ('{artifact: demo, event_code: ["1"]}', '{artifact: demo, channel: Sec, event_code: ["1"]}'),
    ('{artifact: demo, event_code: ["1"]}', '{artifact: demo, channel: Sec}'),
])
def test_two_files_that_match_the_same_record_are_refused(tmp_path, a, b):
    err = _refused(tmp_path, {"demo/_artifact.yaml": COMMON, "demo/a.yaml": _mapping("", a),
                              "demo/b.yaml": _mapping("", b)})
    assert "matches the same records" in err.problem


def test_files_that_do_not_overlap_are_both_used(tmp_path):
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": COMMON,
        "demo/a.yaml": _mapping("event_type: one\nevidence: other\n", '{artifact: demo, channel: Sec, event_code: ["1"]}'),
        "demo/b.yaml": _mapping("event_type: two\nevidence: other\n", '{artifact: demo, channel: Sec, event_code: ["2"]}'),
        "demo/c.yaml": _mapping("event_type: three\nevidence: other\n", '{artifact: demo, channel: Other}'),
    }))
    assert rules.apply({"ch": "SEC", "id": 1}, "demo").event_type == "one"
    assert rules.apply({"ch": "Sec", "id": "2"}, "demo").event_type == "two"
    assert rules.apply({"ch": "other", "id": "2"}, "demo").event_type == "three"
    assert rules.apply({"ch": "Sec", "id": "3"}, "demo").event_type is None
    assert rules.apply({"ch": "Sec", "id": "3"}, "demo").issues == ("no_mapping:3",)


@pytest.mark.parametrize(("fields", "problem"), [
    ("schema: 1\nlanes: [a]\n", "'fields' is required"),
    ("schema: 1\nlanes: []\nfields: {x: {type: int, storage: attr}}\n", "lanes must be"),
    ("schema: 1\nlanes: [A]\nfields: {x: {type: int, storage: attr}}\n", "lanes must be"),
    ("schema: 1\nlanes: [a]\nfields: {X: {type: int, storage: attr}}\n", "bad field name"),
    ("schema: 1\nlanes: [a]\nfields: {host: {type: int, storage: attr}}\n", "bad field name"),
    ("schema: 1\nlanes: [a]\nfields: {x: {type: date, storage: attr}}\n", "unknown type"),
    ("schema: 1\nlanes: [a]\nfields: {x: {type: int, storage: disk}}\n", "column or attr"),
    ("schema: 1\nlanes: [a]\nfields: {x: {type: int, storage: column}}\n", "events columns only"),
    ("schema: 1\nlanes: [a]\nfields: {src_ip: {type: ip, storage: attr}}\n", "events columns only"),
    ("schema: 1\nlanes: [a]\nfields: {x: {type: int, storage: attr, sigma: [A]}, y: {type: int, storage: attr, sigma: [A]}}\n",
     "already x"),
    ("schema: 1\nlanes: [a]\nfields: {x: {type: int, storage: attr, sigma: A}}\n", "list of names"),
    ("schema: 1\nlanes: [a]\nfields: {x: {type: int}}\n", "'storage' is required"),
    ("schema: 1\nlanes: [a]\nfields: []\n", "mapping of names"),
])
def test_dictionaries_that_are_refused(tmp_path, fields, problem):
    err = _refused(tmp_path, {}, fields)
    assert problem in err.problem
    assert err.file == "fields.yaml"


# ---------------------------------------------------------------- transforms

@pytest.mark.parametrize(("name", "value", "result", "problem"), [
    ("int", "42", 42, None), ("int", " 0x1A4 ", 420, None), ("int", 7, 7, None), ("int", True, None, "not_int"),
    ("int", "4 2", None, "not_int"), ("int", 3.5, None, "not_int"), ("int", str(1 << 63), None, "not_int"),
    ("int", str(-(1 << 63)), -(1 << 63), None),
    ("port", "65535", 65535, None), ("port", "65536", None, "not_port"), ("port", "-1", None, "not_port"),
    ("port", "x", None, "not_port"),
    ("ip", "::ffff:10.0.0.1", "10.0.0.1", None), ("ip", "2001:DB8::1", "2001:db8::1", None),
    ("ip", "[::1]", "::1", None), ("ip", "10.0.0.256", None, "not_ip"), ("ip", {"a": 1}, None, "not_ip"),
    ("hash", "ABCDEF0123456789ABCDEF0123456789", "abcdef0123456789abcdef0123456789", None),
    ("hash", "abc", None, "not_hash"), ("hash", "zz" * 16, None, "not_hash"),
    ("basename", r"C:\Windows\System32\cmd.exe", "cmd.exe", None), ("basename", "/usr/bin/ssh", "ssh", None),
    ("basename", "C:\\dir\\", None, None),
    ("account", "CORP\\Alice", "corp\\alice", None), ("account", "", None, None),
    ("host", "WS01.corp.example.", "ws01", None), ("host", "10.1.2.3", "10.1.2.3", None),
    ("host", "", None, None),
    ("str", True, "true", None), ("str", [1], None, "not_scalar"), ("lower", " MiXeD ", "mixed", None),
])
def test_transforms(name, value, result, problem):
    function = normalize.TRANSFORMS[name][0]
    assert function(value) == (result, problem)


@pytest.mark.parametrize(("domain", "name", "result"), [
    ("CORP", "Alice", "corp\\alice"), ("", "Alice", "alice"), (None, "Alice", "alice"),
    ("CORP", "OTHER\\Bob", "other\\bob"), ("CORP", "", None), ("CORP", ["x"], None),
])
def test_account_join(domain, name, result):
    assert normalize.TRANSFORMS["account_join"][0](domain, name)[0] == result


# ---------------------------------------------------------------- applying

def test_lookup_reads_keys_that_hold_dots_and_list_items():
    record = {"id.orig_h": "10.0.0.1", "a": {"b.c": {"d": 1}}, "l": [{"x": 2}], "n": None}
    assert lookup(record, "id.orig_h") == "10.0.0.1"
    assert lookup(record, "a.b.c.d") == 1
    assert lookup(record, "l.0.x") == 2
    assert lookup(record, "n") is None
    assert lookup(record, "l.1.x") is normalize._MISSING
    assert lookup(record, "a.b") is normalize._MISSING
    assert lookup(record, "a.b.c.d.e") is normalize._MISSING


def test_apply_with_pattern_map_and_empty(tmp_path):
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": COMMON,
        "demo/x.yaml": _mapping("""\
            lane: auth
            event_type: logon
            evidence: logon
            time: [{field: when, kind: created}, {field: also, kind: modified}]
            fields:
              outcome: {from: msg, pattern: '^(Accepted|Failed) ', map: {accepted: success, failed: failure}}
              src_ip: {from: [ip1, ip2], empty: ['-']}
              target_account: {from: msg, pattern: 'for (\\w+) from', transform: account}
            attrs:
              message: {from: msg}
            summary: "{outcome} {target_account} {src_ip} {nothing_here}"
        """.replace(" {nothing_here}", "")),
    }))
    got = rules.apply({"h": "Web-01", "ch": "Sec", "id": "1", "t": "x", "when": "w1", "also": "",
                       "msg": "Failed password for root from 1.2.3.4", "ip1": "-", "ip2": "1.2.3.4"}, "demo")
    assert got.host == "web-01"
    assert got.lane == "auth"
    assert dict(got.columns) == {"event_code": "1", "event_type": "logon", "outcome": "failure",
                                 "src_ip": "1.2.3.4", "target_account": "root"}
    assert dict(got.attrs) == {"message": "Failed password for root from 1.2.3.4"}
    assert got.summary == "failure root 1.2.3.4"
    assert [(t.field, t.kind, t.raw, t.format) for t in got.times] == [("when", "created", "w1", "auto")]
    assert got.mapping == "mappings/demo/x.yaml"
    other = rules.apply({"ch": "Sec", "id": "1", "msg": "Accepted publickey for alice from 5.6.7.8"}, "demo")
    assert other.columns["outcome"] == "success"
    assert other.host is None
    unknown = rules.apply({"ch": "Sec", "id": "1", "msg": "Session opened"}, "demo")
    assert "outcome" not in unknown.columns
    assert unknown.issues == ()


def test_a_value_the_map_does_not_know_is_not_an_outcome(tmp_path):
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": COMMON,
        "demo/x.yaml": _mapping("event_type: one\nevidence: other\nfields: {outcome: {from: r, map: {ok: success}}}\n"),
    }))
    got = rules.apply({"ch": "Sec", "id": "1", "r": "perhaps"}, "demo")
    assert "outcome" not in got.columns
    assert got.issues == ("not_outcome:outcome",)


def test_a_mapping_field_replaces_or_clears_the_common_one(tmp_path):
    common = COMMON + "fields: {src_ip: {from: a}}\nattrs: {message: {from: m}}\n"
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": common,
        "demo/x.yaml": _mapping("event_type: one\nevidence: other\nfields: {src_ip: {from: b}}\n"),
    }))
    assert rules.apply({"ch": "Sec", "id": "1", "a": "1.1.1.1", "b": "2.2.2.2"}, "demo").columns["src_ip"] == "2.2.2.2"
    assert "src_ip" not in rules.apply({"ch": "Sec", "id": "1", "a": "1.1.1.1"}, "demo").columns
    assert rules.apply({"ch": "Other", "id": "1", "a": "1.1.1.1"}, "demo").columns["src_ip"] == "1.1.1.1"


TYPED = COMMON.replace("catch_all: true\n", "event_type: thing\nevidence: other\n")


@pytest.mark.parametrize(("files", "problem"), [
    ({"demo/_artifact.yaml": COMMON.replace("catch_all: true\n", "")}, "catch_all: true"),
    ({"demo/_artifact.yaml": COMMON.replace("catch_all: true", "catch_all: yes please")}, "true or false"),
    ({"demo/_artifact.yaml": TYPED.replace("evidence: other\n", "")}, "evidence (what a thing shows)"),
    ({"demo/_artifact.yaml": TYPED.replace("evidence: other", "evidence: proof")}, "must be one of"),
    ({"demo/_artifact.yaml": TYPED + "catch_all: true\n"}, "catch_all is for"),
    ({"demo/_artifact.yaml": COMMON + "evidence: other\n"}, "evidence goes with event_type"),
    ({"demo/_artifact.yaml": TYPED.replace("time: [{field: t, kind: event}]\n", "")}, "say why (untimed)"),
    ({"demo/_artifact.yaml": COMMON, "demo/x.yaml": _mapping("lane: auth\n")}, "neither does the artifact file"),
    ({"demo/_artifact.yaml": COMMON, "demo/x.yaml": _mapping("event_type: one\n")}, "evidence (what a one shows)"),
    ({"demo/_artifact.yaml": TYPED, "demo/x.yaml": _mapping("evidence: execution\n")}, "evidence goes with event_type"),
    ({"demo/_artifact.yaml": TYPED, "demo/x.yaml": _mapping("event_type: thing\nevidence: execution\n")},
     "thing is evidence 'execution' here but 'other'"),
    ({"demo/_artifact.yaml": COMMON.replace("time: [{field: t, kind: event}]\n", ""),
      "demo/x.yaml": _mapping("event_type: one\nevidence: other\n")}, "say why (untimed)"),
])
def test_evidence_classes_that_are_refused(tmp_path, files, problem):
    assert problem in _refused(tmp_path, files).problem


def test_an_event_type_has_its_evidence_class_and_a_timeless_one_says_why(tmp_path):
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": TYPED.replace("time: [{field: t, kind: event}]\n", 'untimed: "no clock"\n'),
        "demo/x.yaml": _mapping("event_type: ran\nevidence: execution\n"),
        "demo/y.yaml": _mapping("event_type: ran\nevidence: execution\n", '{artifact: demo, channel: Other}'),
    }))
    assert rules.evidence_of("ran") == "execution" and rules.evidence_of("thing") == "other"
    assert rules.evidence_of(None) is None and rules.evidence_of("nothing") is None
    assert rules.event_types("execution") == ("ran",) and rules.event_types("execution", "other") == ("ran", "thing")
    assert rules.event_type_for("demo", "Sec", "1") == "ran" and rules.event_type_for("demo", "Sec", "2") == "thing"
    assert rules.event_type_for("nosuch", "", None) is None
    assert rules.catch_all("demo") is False
    with pytest.raises(ValueError):
        rules.event_types("proof")


def test_the_package_rules_tell_execution_from_presence():
    rules = normalize.default()
    ran, there = rules.event_types("execution"), rules.event_types("presence")
    assert {"process_start", "process_executed", "scheduled_task_run"} <= set(ran)
    assert {"file_listed_in_shimcache", "file_seen", "file_listed_in_cache"} <= set(there)
    assert rules.catch_all("evtx") and not rules.catch_all("prefetch")


def test_an_artifact_without_rules_is_said_not_guessed():
    got = normalize.default().apply({"x": 1}, "nosuch")
    assert (got.lane, got.columns, got.times, got.issues) == ("other", {}, (), ("no_artifact_mapping:nosuch",))


def test_a_summary_is_cut_at_its_limit(tmp_path):
    rules = normalize.compile(_tree(tmp_path, {
        "demo/_artifact.yaml": COMMON.replace('"{channel} {event_code}"', '"{channel}"'),
    }))
    assert len(rules.apply({"ch": "x" * 5000}, "demo").summary) == normalize.SUMMARY_MAX


def test_problems_in_common_fields_are_named_after_them():
    got = normalize.default().apply({"Event": {"System": {"Computer": ["x"], "Channel": "Security",
                                                          "EventID": 4624}}}, "evtx")
    assert "not_scalar:host" in got.issues
    assert got.host is None
