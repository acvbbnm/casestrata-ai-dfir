"""``casestrata verify-originals`` (requirement NFR-01): the originals read once more and held against
the hashes the stream ledger keeps. A file that changed, is gone or cannot be read makes the answer
"not intact" and the exit code 3; a file that was not there before is told and changes neither."""
from __future__ import annotations

import os

import pytest

from casestrata.core import cli, originals
from query_case import Case, reader, rec


@pytest.fixture
def case(tmp_path):
    made = Case(tmp_path)
    yield made
    made.close()


def collected(case, tmp_path, *names):
    """Streams of the collection root with their files: ``Case`` reads stream N as the bytes b"stream N"."""
    for number, name in enumerate(names, 1):
        case.stream([rec(f"{name}-1")], name=name)
        path = tmp_path / "ev" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(f"stream {number}".encode())


def checked(case):
    with reader(case) as evidence:
        return originals.check(evidence)


def test_originals_that_are_what_was_read_are_intact_and_nothing_is_written(case, tmp_path):
    collected(case, tmp_path, "Security.evtx", "logs/System.evtx")
    before = sorted((p.name, p.stat().st_mtime_ns, p.read_bytes()) for p in (tmp_path / "ev").rglob("*") if p.is_file())
    found = checked(case)
    assert found["intact"] is True and found["roots"] == 1
    assert found["counts"] == {"same": 2, "changed": 0, "missing": 0, "unreadable": 0, "added": 0, "not_read": 0}
    assert sorted((p.name, p.stat().st_mtime_ns, p.read_bytes()) for p in (tmp_path / "ev").rglob("*") if p.is_file()) == before


def test_a_changed_and_a_missing_original_are_named_and_the_command_ends_with_3(case, tmp_path, capsys):
    collected(case, tmp_path, "Security.evtx", "System.evtx", "Application.evtx")
    (tmp_path / "ev" / "Security.evtx").write_bytes(b"stream 1 and a line more")
    os.remove(tmp_path / "ev" / "System.evtx")
    found = checked(case)
    assert found["intact"] is False
    assert [(item["root"], item["lineage"]) for item in found["changed"]] == [("kape", "root:kape/Security.evtx")]
    assert [item["lineage"] for item in found["missing"]] == ["root:kape/System.evtx"]
    assert found["counts"]["same"] == 1
    assert cli.main(["verify-originals", str(case.dir)]) == cli.EXIT_INTEGRITY
    out = capsys.readouterr().out.splitlines()
    assert "changed\tkape\troot:kape/Security.evtx\tthe content is not what was read" in out
    assert "missing\tkape\troot:kape/System.evtx\t-" in out
    assert out[-1].startswith("same=1\tchanged=1\tmissing=1")


def test_a_file_of_the_same_size_and_other_bytes_is_changed(case, tmp_path):
    collected(case, tmp_path, "Security.evtx")
    (tmp_path / "ev" / "Security.evtx").write_bytes(b"stream 2")     # as long as b"stream 1"
    assert checked(case)["counts"]["changed"] == 1


def test_a_file_that_was_not_there_is_told_and_leaves_the_answer_intact(case, tmp_path, capsys):
    collected(case, tmp_path, "Security.evtx")
    (tmp_path / "ev" / "later.evtx").write_bytes(b"put here after the root was read")
    found = checked(case)
    assert found["intact"] is True and [item["lineage"] for item in found["added"]] == ["root:kape/later.evtx"]
    assert cli.main(["verify-originals", str(case.dir)]) == cli.EXIT_OK
    captured = capsys.readouterr()
    assert "added\tkape\troot:kape/later.evtx\t-" in captured.out and "not there when it was read" in captured.err


def test_a_stream_that_was_never_read_has_nothing_to_compare(case, tmp_path):
    collected(case, tmp_path, "Security.evtx")
    case.pending("later.evtx")                                       # in the ledger, not read: no hash
    (tmp_path / "ev" / "later.evtx").write_bytes(b"x")
    found = checked(case)
    assert found["counts"]["not_read"] == 1 and found["counts"]["added"] == 0 and found["intact"] is True


def test_a_folder_or_a_link_where_the_file_was_is_changed(case, tmp_path):
    collected(case, tmp_path, "Security.evtx", "System.evtx")
    os.remove(tmp_path / "ev" / "Security.evtx")
    (tmp_path / "ev" / "Security.evtx").mkdir()
    target = tmp_path / "elsewhere.evtx"
    target.write_bytes(b"stream 2")                                  # the right bytes, reached through a link
    os.remove(tmp_path / "ev" / "System.evtx")
    try:
        os.symlink(target, tmp_path / "ev" / "System.evtx")
    except (OSError, NotImplementedError):
        linked = False
    else:
        linked = True
    found = checked(case)
    assert found["intact"] is False
    states = {item["lineage"]: state for state in ("changed", "missing") for item in found[state]}
    # a folder at the path is not listed as a file any more: the file is missing; a link is not followed
    assert states["root:kape/Security.evtx"] in ("changed", "missing")
    assert states["root:kape/System.evtx"] in (("changed", "missing") if linked else ("missing",))
    assert found["counts"]["same"] == 0


def test_a_root_that_is_gone_makes_every_file_of_it_missing(case, tmp_path):
    collected(case, tmp_path, "Security.evtx", "System.evtx")
    for name in ("Security.evtx", "System.evtx"):
        os.remove(tmp_path / "ev" / name)
    os.rmdir(tmp_path / "ev")
    found = checked(case)
    assert found["intact"] is False and found["counts"]["missing"] == 2 and found["counts"]["same"] == 0


def test_a_member_of_an_archive_is_covered_by_its_container(case, tmp_path):
    collected(case, tmp_path, "collection.zip")
    with reader(case) as evidence:
        parent = evidence.execute("SELECT stream_id FROM streams").fetchone()[0]
    case.conn.execute("INSERT INTO streams (root_id, parent_stream_id, lineage, sha256, state, discovered_at) VALUES "
                      "(?, ?, 'root:kape/collection.zip!Security.evtx', ?, 'pending', 'now')",
                      (case.root.root_id, parent, b"\x07" * 32))
    case.conn.commit()
    found = checked(case)
    assert found["counts"]["same"] == 1 and found["counts"]["missing"] == 0 and found["intact"] is True


# --- more than one row of the ledger for one path (reviewer finding, 2026-12-02) ----------------------
# A later ingest of the root finds a link where a file that was read had been, and gives the lineage a
# second row: blocked, with no hash. Folded into one row for each lineage, that row hid the one with the
# hash, and the changed original was counted as "never read": intact.

def link_at(path, target) -> None:
    """A link to a folder at ``path``: a symlink, or a junction where symlinks take a privilege."""
    import subprocess
    try:
        os.symlink(target, path, target_is_directory=True)
    except (OSError, NotImplementedError):
        subprocess.run(["cmd", "/c", "mklink", "/J", str(path), str(target)], check=True, capture_output=True)


def test_a_second_row_for_the_path_does_not_hide_the_one_that_was_read(case, tmp_path, capsys):
    from casestrata.core.accessor import discover

    collected(case, tmp_path, "Security.evtx", "System.evtx")
    os.remove(tmp_path / "ev" / "Security.evtx")
    (tmp_path / "elsewhere").mkdir()
    link_at(tmp_path / "ev" / "Security.evtx", tmp_path / "elsewhere")
    discover.discover(case.conn, case.root)                         # what the next ingest of the root does first
    rows = case.conn.execute("SELECT state, sha256 IS NOT NULL FROM streams WHERE lineage = 'root:kape/Security.evtx' "
                             "ORDER BY stream_id").fetchall()
    assert rows == [("completed", 1), ("blocked", 0)]               # two rows: the one read, the link found later

    found = checked(case)
    assert found["intact"] is False
    assert [item["lineage"] for item in found["changed"] + found["missing"]] == ["root:kape/Security.evtx"]
    assert found["counts"]["same"] == 1 and found["counts"]["not_read"] == 0
    assert cli.main(["verify-originals", str(case.dir)]) == cli.EXIT_INTEGRITY


def test_a_path_read_as_two_contents_is_not_what_one_of_them_was_read_as(case, tmp_path):
    collected(case, tmp_path, "Security.evtx")
    case.conn.execute("INSERT INTO streams (root_id, lineage, sha256, state, discovered_at) VALUES "
                      "(?, 'root:kape/Security.evtx', ?, 'blocked', 'now')", (case.root.root_id, b"\x07" * 32))
    case.conn.commit()
    found = checked(case)                                           # the file is what the first row read
    assert found["intact"] is False and found["counts"]["changed"] == 1 and found["counts"]["same"] == 0
    assert "2" in found["changed"][0]["note"]


def test_rows_with_no_hash_only_are_still_not_read(case, tmp_path):
    collected(case, tmp_path, "Security.evtx")
    case.pending("later.evtx")
    case.conn.execute("INSERT INTO streams (root_id, lineage, state, state_reason, discovered_at) VALUES "
                      "(?, 'root:kape/later.evtx', 'blocked', 'not_found', 'now')", (case.root.root_id,))
    case.conn.commit()
    found = checked(case)
    assert found["counts"] == {"same": 1, "changed": 0, "missing": 0, "unreadable": 0, "added": 0, "not_read": 1}
    assert found["intact"] is True
