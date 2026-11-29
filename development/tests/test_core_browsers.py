"""Browser history and Windows Timeline (design spec 6.1.1, F5), read from a copy of the database:
visits, downloads, activities; the write-ahead log beside a database read with it; nothing written
next to the evidence; a database that would make the reader write refused."""
import hashlib
import sqlite3
from contextlib import closing

import pytest

from casestrata.core import normalize
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.parsers import ParseContext, registry
from casestrata.core.parsers.browsers import ActivitiesCacheParser, ChromiumHistoryParser, FirefoxPlacesParser
from casestrata.core.parsers.sqlite_evidence import opened
from test_core_windows import issues, records

WEBKIT = 13_290_000_000_000_000           # 2022-02-22 in microseconds since 1601
PRTIME = 1_645_526_400_000_000            # the same, in microseconds since 1970


def chrome_history(path, wal=False):
    conn = sqlite3.connect(path)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER,
                                received_bytes INTEGER, danger_type INTEGER);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
        INSERT INTO urls VALUES (1, 'https://exfil.example.net/upload', 'Upload');
        INSERT INTO visits VALUES (1, 1, 13290000000000000, 0, 805306369);
        INSERT INTO downloads VALUES (1, 'C:\\Users\\bob\\Downloads\\tool.exe', 13290000000000000, 13290000005000000, 4096, 0);
        INSERT INTO downloads_url_chains VALUES (1, 0, 'http://203.0.113.9/r'), (1, 1, 'http://203.0.113.9/tool.exe');
    """)
    if wal:
        conn.execute("INSERT INTO urls VALUES (2, 'https://late.example.org/', 'Only in the log')")
        conn.execute("INSERT INTO visits VALUES (2, 2, 13290000009000000, 0, 1)")
        conn.commit()
        return conn
    conn.commit()
    conn.close()
    return None


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data)


def parse(parser, data, lineage, along=None):
    name = lineage.rsplit("/", 1)[-1]
    return list(parser.parse(src(data), ParseContext(lineage, name, along or {})))


LINEAGE = "root:k/C/Users/bob/AppData/Local/Google/Chrome/User Data/Default/History"


def test_chromium_visits_and_downloads_are_typed_with_webkit_times(tmp_path):
    db = tmp_path / "History"
    chrome_history(db)
    data = db.read_bytes()
    assert registry.choose(data[:4096], "History").parser.name == "chromium_history"
    found = parse(ChromiumHistoryParser(), data, LINEAGE)
    assert issues(found) == []
    visit, download = records(found)
    assert visit.record_ref == "visit:1" and download.record_ref == "download:1"
    assert (visit.fields["url"], visit.fields["user"], visit.fields["browser"], visit.fields["transition_core"]) == (
        "https://exfil.example.net/upload", "bob", "chrome", 1)
    assert download.fields["url"] == "http://203.0.113.9/tool.exe"      # the end of the redirect chain
    got = normalize.default().apply(visit.fields, "browser")
    assert (got.event_type, got.columns["domain"], got.columns["actor_account"]) == ("web_visit", "exfil.example.net", "bob")
    assert [(t.field, t.format) for t in got.times] == [("visit_time", "webkit")]
    got = normalize.default().apply(download.fields, "browser")
    assert got.event_type == "file_downloaded" and got.columns["file_path"] == "C:\\Users\\bob\\Downloads\\tool.exe"


def test_a_write_ahead_log_beside_the_database_is_read_with_it_and_nothing_is_left_behind(tmp_path):
    db = tmp_path / "History"
    live = chrome_history(db, wal=True)
    try:
        main, log = db.read_bytes(), (tmp_path / "History-wal").read_bytes()
    finally:
        live.close()
    without = parse(ChromiumHistoryParser(), main, LINEAGE)
    with_log = parse(ChromiumHistoryParser(), main, LINEAGE, {"-wal": src(log)})
    assert "https://late.example.org/" not in [r.fields.get("url") for r in records(without)]
    assert "https://late.example.org/" in [r.fields.get("url") for r in records(with_log)]
    # the log as a stream of its own is claimed and gives nothing
    parser = ChromiumHistoryParser()
    assert parser.sniff(log[:4096], "History-wal") > 0
    assert parse(parser, log, LINEAGE + "-wal") == [] or issues(parse(parser, log, LINEAGE + "-wal")) == [
        ("database_companion", "info", 0)]
    assert parser.companions("History") == {"-wal": "History-wal", "-journal": "History-journal"}


def test_the_copy_is_read_only_and_a_write_is_refused(tmp_path):
    db = tmp_path / "x.db"
    chrome_history(db)
    data = db.read_bytes()
    with opened(src(data), {}) as conn:
        assert conn.execute("SELECT count(*) FROM urls").fetchone() == (1,)
        for sql in ("INSERT INTO urls VALUES (9, 'x', 'y')", "ATTACH DATABASE ':memory:' AS other",
                    "PRAGMA journal_mode = DELETE", "CREATE TABLE z (a)"):
            with pytest.raises(sqlite3.DatabaseError):
                conn.execute(sql)
    assert db.read_bytes() == data


def test_firefox_visits_and_downloads(tmp_path):
    db = tmp_path / "places.sqlite"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript(f"""
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
            CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
            INSERT INTO moz_places VALUES (1, 'http://203.0.113.9/tool.exe', NULL);
            INSERT INTO moz_historyvisits VALUES (1, 0, 1, {PRTIME}, 7);
            INSERT INTO moz_anno_attributes VALUES (1, 'downloads/destinationFileURI');
            INSERT INTO moz_annos VALUES (1, 1, 1, 'file:///home/bob/Downloads/tool.exe', {PRTIME});
        """)
    found = records(parse(FirefoxPlacesParser(), db.read_bytes(),
                          "root:u/[root]/home/bob/.mozilla/firefox/x.default/places.sqlite"))
    visit, download = found
    assert (visit.fields["visit_date"], visit.fields["browser"], visit.fields["user"]) == (PRTIME, "firefox", "bob")
    assert download.fields["target_path"] == "home/bob/Downloads/tool.exe"
    got = normalize.default().apply(download.fields, "browser")
    assert [(t.field, t.format) for t in got.times] == [("date_added", "epoch_us")]


def test_timeline_activities_name_their_application(tmp_path):
    db = tmp_path / "ActivitiesCache.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript("""
            CREATE TABLE Activity (Id BLOB, AppId TEXT, ActivityType INTEGER, StartTime INTEGER, EndTime INTEGER,
                                   LastModifiedTime INTEGER, Payload TEXT, PlatformDeviceId TEXT);
            INSERT INTO Activity VALUES (x'0102', '[{"application":"Microsoft.Windows.Explorer","platform":"afs_crossplatform"},
                {"application":"{6D809377-6AF0-444B-8957-A3773F02200E}\\\\7-Zip\\\\7zFM.exe","platform":"x_exe_path"}]',
                5, 1645526400, 1645526460, 1645526460, '{"displayText":"secret.7z","appDisplayName":"7-Zip"}', 'dev');
        """)
    (activity,) = records(parse(ActivitiesCacheParser(), db.read_bytes(),
                                "root:k/C/Users/bob/AppData/Local/ConnectedDevicesPlatform/L.bob/ActivitiesCache.db"))
    f = activity.fields
    assert (f["application"], f["display"], f["start"], f["user"]) == (
        "{6D809377-6AF0-444B-8957-A3773F02200E}\\7-Zip\\7zFM.exe", "secret.7z", 1645526400, "bob")
    assert activity.record_ref == "activity:0102"


def test_a_damaged_database_is_one_loss_and_not_a_crash():
    found = parse(ChromiumHistoryParser(), b"SQLite format 3\x00" + b"\xff" * 4000, LINEAGE)
    assert records(found) == [] and [i[0] for i in issues(found)] == ["database_unreadable"]
