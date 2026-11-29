"""Phase F17: what the loading path adds. A ZIP member gets the files beside it that its parser reads along
with it; ZIP and tar members take the year of a line from the time the archive kept; the spool keeps a SHA-1,
which KAPE's CopyLog is checked against; a Recycle Bin $I names its $R; and the coverage counts the older
copies of a hive (RegBack, shadow copies)."""
import hashlib
import io
import struct
import tarfile
import zipfile
from contextlib import closing
from datetime import datetime, timezone

from casestrata.core import connect, expect, scope
from casestrata.core.parsers import ParseContext, RawRecord
from casestrata.core.parsers.windows_more import RecycleBinParser
from query_case import Case, reader, rec
from test_core_browsers import src
from test_core_engine import case, ingest, query  # noqa: F401  (case is a fixture)

AUTH = b"Nov 21 09:00:00 web01 sshd[11]: Accepted password for kim from 203.0.113.7 port 22 ssh2\n"


def _naive_of_syslog(case_dir):
    with closing(connect.open_evidence(case_dir, "viewer")) as ev:
        naive, basis = ev.execute("SELECT ts_naive_us, tz_basis FROM events WHERE artifact = 'syslog'").fetchone()
    return basis, datetime.fromtimestamp(naive / 1e6, timezone.utc).replace(tzinfo=None)


def test_a_zip_member_takes_its_companions_from_the_same_folder_of_the_zip(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    with zipfile.ZipFile(folder / "uac.zip", "w") as bundle:
        bundle.writestr("etc/timezone", "Asia/Seoul\n")
        bundle.writestr("etc/hostname", "web-01\n")
    assert ingest(case, folder).state == "finished"
    rows = query(case, "SELECT h.name FROM events e JOIN hosts h ON h.host_id = e.host_id WHERE e.artifact = 'linux_tz'")
    assert rows == [("web-01",)]
    notes = query(case, "SELECT count(*) FROM ingest_warnings WHERE reason = 'companions_not_looked_up'")
    assert notes == [(0,)]


def test_a_zip_member_takes_the_year_of_a_line_from_the_time_the_zip_kept(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    with zipfile.ZipFile(folder / "logs.zip", "w") as bundle:
        bundle.writestr(zipfile.ZipInfo("var/log/auth.log", date_time=(2024, 6, 1, 0, 0, 0)), AUTH)
    assert ingest(case, folder).state == "finished"
    assert _naive_of_syslog(case) == ("unknown", datetime(2023, 11, 21, 9))


def test_a_tar_member_takes_the_year_of_a_line_from_its_mtime(case, tmp_path):
    folder = tmp_path / "evidence"
    folder.mkdir()
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as bundle:
        info = tarfile.TarInfo("var/log/auth.log")
        info.size, info.mtime = len(AUTH), int(datetime(2024, 6, 1, tzinfo=timezone.utc).timestamp())
        bundle.addfile(info, io.BytesIO(AUTH))
    (folder / "uac.tar").write_bytes(packed.getvalue())
    assert ingest(case, folder).state == "finished"
    assert _naive_of_syslog(case) == ("unknown", datetime(2023, 11, 21, 9))


def test_the_spool_keeps_a_sha1_and_the_copylog_is_checked_against_it(case, tmp_path):
    folder = tmp_path / "evidence"
    (folder / "C" / "Windows" / "System32" / "config").mkdir(parents=True)
    system = b"not really a hive" * 10
    sam = b"another file" * 10
    (folder / "C" / "Windows" / "System32" / "config" / "SYSTEM").write_bytes(system)
    (folder / "C" / "Windows" / "System32" / "config" / "SAM").write_bytes(sam)
    other = hashlib.sha1(b"what KAPE copied, before it changed").hexdigest()
    rows = [f"2026-11-22 10:10:12,C:\\Windows\\System32\\config\\SYSTEM,D:\\out\\C\\Windows\\System32\\config\\SYSTEM,"
            f"{len(system)},{hashlib.sha1(system).hexdigest().upper()},False,,,,",
            f"2026-11-22 10:10:13,C:\\Windows\\System32\\config\\SAM,D:\\out\\C\\Windows\\System32\\config\\SAM,"
            f"{len(sam)},{other},False,,,,"]
    (folder / "2026-11-22T101010_CopyLog.csv").write_text(
        "CopiedTimestamp,SourceFile,DestinationFile,FileSize,SourceFileSha1,DeferredCopy,CreatedOnUtc,ModifiedOnUtc,"
        "LastAccessedOnUtc,CopyDuration\n" + "\n".join(rows) + "\n", encoding="utf-8")
    assert ingest(case, folder).state == "finished"
    (kept,) = query(case, "SELECT sha1 FROM streams WHERE lineage LIKE '%/SYSTEM'")
    assert bytes(kept[0]) == hashlib.sha1(system).digest()
    with closing(connect.open_evidence(case, "viewer")) as conn:
        found = {(i.code, i.paths[0] if i.paths else None) for i in expect.collection_requests(conn).items
                 if i.artifact == "collector_log"}
    # the same size both times: only the SHA-1 tells the changed SAM from the SYSTEM that is as it was copied
    assert found == {("collected_file_changed", "root:kape/C/Windows/System32/config/SAM")}


def test_a_recycle_bin_info_file_names_the_lineage_of_its_content():
    data = struct.pack("<QQQI", 2, 1234, 133108704000000000, 9) + "C:\\x.docx".encode("utf-16-le") + b"\x00\x00"
    lineage = "root:k/C/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC123.docx"
    found = [r for r in RecycleBinParser().parse(src(data), ParseContext(lineage, "$IABC123.docx", {}))
             if isinstance(r, RawRecord)]
    assert found[0].fields["content_lineage"] == "root:k/C/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.docx"


def test_the_coverage_counts_the_older_copies_of_a_hive(tmp_path):
    made = Case(tmp_path)
    try:
        for name in ("C/Windows/System32/config/SYSTEM", "C/Windows/System32/config/RegBack/SYSTEM"):
            made.stream([rec(name[-6:], artifact="registry", channel="system", columns={"event_code": "key"})],
                        artifact="registry", name=name)
        with reader(made) as conn:
            found = scope.measure(conn)
        (item,) = [i for h in found.hosts for i in h.items if i.id == "registry_system"]
        assert (item.streams, item.copies) == (2, 1)
    finally:
        made.close()
