"""Records that held evidence and had no event type have one (2026-11-30, docs/spec/05_DESIGN_SPEC.md 6.1.2):
Velociraptor's Prefetch, collected files and detection hits; UAC's systemctl, environment and last; the
macOS preferences of Wi-Fi, the login window, Finder, Bluetooth and the firewall. Each says what it is
(an event type and its evidence class), when (a time and its kind), of what (the standard fields), and
in a sentence (docs/design/EVIDENCE_HANDLING.md). A row that lacks the columns of its kind stays
untyped, and the keys of a preference file no kind reads stay one record a key."""
import plistlib
from datetime import datetime

import orjson

from casestrata.core import ids as lineages
from casestrata.core import normalize, timeliner
from casestrata.core.parsers import ParseContext, registry
from casestrata.core.parsers import linux_more as lm
from casestrata.core.parsers import macos as mac
from casestrata.core.parsers import velociraptor as vr
from test_core_browsers import parse, src
from test_core_windows import records

NORM = normalize.default()
VR = "root:v/results"
UAC = "root:u/uac-web01-linux-20221022123456/live_response"
MAC = "root:u/[root]"


def typed(fields, artifact):
    got = NORM.apply(fields, artifact)
    return got, NORM.evidence_of(got.event_type)


def times(got):
    return [(t.field, t.kind, t.raw) for t in got.times]


# --- Velociraptor (artifacts/definitions: Windows/Forensics/Prefetch, Generic/Collectors/File, Generic/Detection) ---

PREFETCH = {"Executable": "EVIL.EXE", "ExecutablePath": "C:\\Users\\bob\\Downloads\\evil.exe", "RunCount": 3,
            "Hash": "0X1A2B3C4D", "PrefetchFileName": "EVIL.EXE-1A2B3C4D.pf",
            "LastRunTimes": ["2023-03-14T10:22:31Z", "2023-03-13T09:00:00Z"], "FileSize": 4096}
# CopiedOnTimestamp is VQL's now(): seconds since 1970, a number (vql/functions: time.Now().Unix())
UPLOAD = {"CopiedOnTimestamp": 1678867200, "SourceFile": "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
          "DestinationFile": "C/Windows/System32/winevt/Logs/Security.evtx", "FileSize": 20975616,
          "SourceFileSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "Created": "2022-01-05T03:00:00Z", "Changed": "2023-03-15T07:59:00Z", "Modified": "2023-03-15T07:59:00Z",
          "LastAccessed": "2023-03-15T07:59:00Z"}
MATCH = {"Created": "2023-03-14T10:20:00Z", "Changed": "2023-03-14T10:20:00Z", "LastAccessed": "2023-03-14T10:22:31Z",
         "Modified": "2023-03-14T10:20:00Z", "Size": 1024, "SourceFile": "C:\\Users\\bob\\Downloads\\evil.exe"}
YARA_FILE = {"OSPath": "C:\\Users\\bob\\Downloads\\evil.exe", "Size": 1024, "Mtime": "2023-03-14T10:20:00Z",
             "Atime": "2023-03-14T10:22:31Z", "Ctime": "2023-03-14T10:20:00Z", "Btime": "2023-03-14T10:20:00Z",
             "Rule": "Mimikatz_Strings", "Tags": ["hacktool", "credential"], "Meta": {}, "YaraString": "gentilkiwi",
             "HitOffset": 4096}
YARA_PROCESS = {"ProcessName": "rundll32.exe", "ExePath": "C:\\Windows\\System32\\rundll32.exe",
                "CommandLine": "rundll32.exe C:\\Users\\bob\\AppData\\Local\\Temp\\x.dll,Start", "Pid": 4321,
                "Rule": "CobaltStrike_Beacon", "Tags": [], "YaraString": "beacon.dll", "HitOffset": 1234}


def vr_context(name):
    """The context the engine gives the parser: the ledger spells the "%" of "<artifact>%2F<source>.json" as
    "%25" (ids.py), and the worker hands over the file's name in that spelling (registry.stream_name)."""
    lineage = lineages.canonical_lineage("v", f"results/{name}")
    return ParseContext(lineage, registry.stream_name(lineage), {})


def vr_rows(name, *rows):
    data = b"".join(orjson.dumps(r) + b"\n" for r in rows)
    return [r.fields for r in records(list(vr.VelociraptorParser().parse(src(data), vr_context(name))))]


def test_velociraptor_prefetch_is_a_run_at_each_time_the_file_kept():
    (fields,) = vr_rows("Windows.Forensics.Prefetch.json", PREFETCH)
    got, kind = typed(fields, "velociraptor")
    assert (got.event_code, got.event_type, kind, got.lane) == ("prefetch", "process_executed", "execution", "process")
    assert (got.columns["process_name"], got.columns["process_path"], got.attrs["run_count"]) == \
        ("EVIL.EXE", "C:\\Users\\bob\\Downloads\\evil.exe", 3)
    assert times(got) == [("cs_runs.0", "executed", "2023-03-14T10:22:31Z"), ("cs_runs.1", "executed", "2023-03-13T09:00:00Z")]
    assert got.channel == "Windows.Forensics.Prefetch" and "EVIL.EXE" in got.summary


def test_velociraptor_collected_files_are_presence_and_detection_hits_are_detections():
    copied, matched = vr_rows("Generic.Collectors.File%2FUploads.json", UPLOAD) + \
        vr_rows("Generic.Collectors.File%2FAll Matches Metadata.json", MATCH)
    got, kind = typed(copied, "velociraptor")
    assert (got.event_type, kind, got.columns["file_hash"], got.attrs["file_size"]) == \
        ("file_collected", "presence", UPLOAD["SourceFileSha256"], 20975616)
    assert ("cs_copied", "collected", "2023-03-15T08:00:00Z") in times(got)
    assert ("cs_created", "created", "2022-01-05T03:00:00Z") in times(got)
    when = {t.field: timeliner.resolve(t.raw, timeliner.TimeContext("tool_output"), t.format).ts_us for t in got.times}
    assert when["cs_copied"] == 1678867200 * 10**6
    got, kind = typed(matched, "velociraptor")
    assert (got.channel, got.event_type, got.columns["file_path"]) == \
        ("Generic.Collectors.File/All Matches Metadata", "file_collected", MATCH["SourceFile"])
    on_file, on_process = vr_rows("Generic.Detection.Yara.Glob.json", YARA_FILE) + \
        vr_rows("Windows.Detection.Yara.Process.json", YARA_PROCESS)
    got, kind = typed(on_file, "velociraptor")
    assert (got.event_code, got.event_type, kind, got.lane, got.columns["file_path"]) == \
        ("detection", "security_alert", "detection", "file", YARA_FILE["OSPath"])
    assert (got.attrs["rule_name"], got.attrs["comment"]) == ("Mimikatz_Strings", "hacktool, credential")
    assert {k for _, k, _ in times(got)} == {"modified", "changed", "created", "accessed"}   # the file's, not the scan's
    got, kind = typed(on_process, "velociraptor")
    # a hit in a process's memory: the program the process runs is no file that matched
    assert (got.event_code, got.event_type, kind, got.lane, got.columns["pid"], got.columns["process_name"]) == \
        ("process_detection", "security_alert", "detection", "process", 4321, "rundll32.exe")
    assert (got.columns["process_path"], "file_path" in got.columns, times(got)) == (YARA_PROCESS["ExePath"], False, [])
    assert "프로세스 메모리 rundll32.exe pid 4321" in got.summary


def test_the_file_lists_of_the_kape_and_triage_artifacts_are_told_by_their_source_names():
    # Velocidex/velociraptor-triage-collector templates (Windows.Triage.Targets since 0.75, and the stub that
    # keeps the name Windows.KapeFiles.Targets): All_Matches_Metadata (Type, SourceFile, Size, the four times,
    # Accessor, Data) and Uploads (CopiedOnTimestamp is timestamp(epoch=now()): a time, not a number). The
    # KAPE targets up to 0.74 called the first "All File Metadata"; Windows.Collectors.File is an alias
    # Linux.Triage.UAC (the same project) has "All Matches Metadata" with the same columns
    matched = {**MATCH, "Type": "Glob", "Accessor": "auto", "Data": None}
    assert vr_context("Windows.Triage.Targets%2FUploads.json").name == "Windows.Triage.Targets%252FUploads.json"
    for name in ("Windows.Triage.Targets%2FAll_Matches_Metadata.json", "Windows.KapeFiles.Targets%2FAll_Matches_Metadata.json",
                 "Windows.KapeFiles.Targets%2FAll File Metadata.json", "Windows.Collectors.File%2FAll Matches Metadata.json",
                 "Linux.Triage.UAC%2FAll Matches Metadata.json"):
        (fields,) = vr_rows(name, matched)
        got, kind = typed(fields, "velociraptor")
        assert (got.event_type, kind, got.columns["file_path"], got.attrs["file_size"]) == \
            ("file_collected", "presence", MATCH["SourceFile"], 1024), name
        assert got.channel == name[:-len(".json")].replace("%2F", "/")       # the artifact and its source
        # a renormalization reads the row again from its raw line, by the same name
        again = vr.VelociraptorParser().fields_of(orjson.dumps(matched), vr_context(name))
        assert again["vr_kind"] == "file", name
    copied = {**UPLOAD, "CopiedOnTimestamp": "2023-03-15T08:00:00Z", "Details": {"Hash": {"SHA256": UPLOAD["SourceFileSha256"]}},
              "Upload": {"Path": UPLOAD["DestinationFile"], "Size": UPLOAD["FileSize"]}}
    (fields,) = vr_rows("Windows.Triage.Targets%2FUploads.json", copied)
    got, _ = typed(fields, "velociraptor")
    assert (got.event_type, got.columns["file_hash"]) == ("file_collected", UPLOAD["SourceFileSha256"])
    assert ("cs_copied", "collected", "2023-03-15T08:00:00Z") in times(got)
    # the other sources of a triage artifact are what its rules found: no lists of collected files, though
    # a row of them may name a file
    for name, row in (("Windows.Triage.Targets%2FSearchGlobs.json", {"Glob": "C:\\Users\\*\\NTUSER.DAT", "Rule": "Registry"}),
                      ("Windows.Triage.Targets%2FLnkTargets_Targets.json", {"SourceFile": "C:\\Users\\bob\\x.lnk",
                                                                            "OSPath": "C:\\Tools\\x.exe"}),
                      ("Windows.Triage.Targets%2FPsList_From_Pslist.json", {"Pid": 4, "Name": "System"}),
                      ("Custom.Thing%2FUploads.json", UPLOAD)):
        (fields,) = vr_rows(name, row)
        assert fields["vr_kind"] == "row" and typed(fields, "velociraptor")[0].event_type is None, name


def test_a_velociraptor_row_without_the_columns_of_its_kind_stays_untyped():
    # a detection artifact whose rows say neither rule nor file nor process, a file list with no path,
    # YARA rows that name no rule, and the Detection artifacts that list things rather than hits
    # (artifacts/definitions: MacOS/Detection/Autoruns, MacOS/Detection/InstallHistory, Generic/Detection/Logs)
    rows = vr_rows("Windows.Detection.Something.json", {"Hits": 2}) + \
        vr_rows("Generic.Collectors.File%2FUploads.json", {"FileSize": 10}) + \
        vr_rows("Generic.Detection.Yara.Glob.json", {k: v for k, v in YARA_FILE.items() if k != "Rule"}) + \
        vr_rows("Windows.Detection.Yara.Process.json", {k: v for k, v in YARA_PROCESS.items() if k != "Rule"}) + \
        vr_rows("MacOS.Detection.Autoruns%2FLaunchAgentsDaemons.json",
                {"OSPath": "/Library/LaunchAgents/com.evil.plist", "Mtime": "2023-03-14T10:20:00Z"}) + \
        vr_rows("MacOS.Detection.InstallHistory.json",
                {"DisplayName": "macOS 13.2", "ProcessName": "softwareupdated", "Date": "2023-02-01T00:00:00Z"}) + \
        vr_rows("Generic.Detection.Logs.json", {"Line": "Accepted password for root", "OSPath": "/var/log/auth.log"})
    assert len(rows) == 7
    for fields in rows:
        assert fields["vr_kind"] == "row" and typed(fields, "velociraptor")[0].event_type is None


# --- UAC (artifacts/live_response/system: last, lastb, systemctl, env; process/procfs_information) ------------

LAST_F = ("bob      pts/0        Mon Oct 17 21:03:11 2022 - Mon Oct 17 22:10:05 2022  (01:06)     203.0.113.9\n"
          "alice    pts/1        Tue Oct 18 09:12:44 2022   still logged in                       ws7.corp.example\n"
          "reboot   system boot  Mon Oct 17 20:55:02 2022   still running                         5.15.0-50-generic\n"
          "\n"
          "wtmp begins Mon Oct  3 10:00:01 2022\n")
LAST = "bob      pts/0        203.0.113.9      Mon Oct 17 21:03 - 22:10  (01:06)\n"
LASTB_F = "root     ssh:notty    Mon Oct 17 20:58:01 2022 - Mon Oct 17 20:58:01 2022  (00:00)     198.51.100.23\n"
UNITS = ("  UNIT                     LOAD   ACTIVE SUB     DESCRIPTION\n"
         "  cron.service             loaded active running Regular background program processing daemon\n"
         "\u25cf evil.service             loaded failed failed  System Update Helper\n"
         "\n"
         "LOAD   = Reflects whether the unit definition was properly loaded.\n")
UNIT_FILES = ("UNIT FILE                 STATE           VENDOR PRESET\n"
              "evil.service              enabled         enabled\n"
              "tmp.mount                 static          -\n")
# systemctl list-timers --all (UAC: systemctl_list-timers_--all.txt). A timer that never ran has "n/a", newer
# systemd "-"
TIMERS = ("NEXT                        LEFT          LAST                        PASSED       UNIT            ACTIVATES\n"
          "Sun 2022-10-23 00:00:00 UTC 11h left      Sat 2022-10-22 00:00:01 UTC 12h ago      logrotate.timer logrotate.service\n"
          "Sat 2022-10-22 12:40:00 KST 5min left     Sat 2022-10-22 12:30:00 KST 4min 56s ago evil.timer      evil.service\n"
          "n/a                         n/a           n/a                         n/a          once.timer      once.service\n"
          "-                           -             Fri 2022-10-21 03:10:00 UTC 1 day 9h ago gone.timer      gone.service\n"
          "\n"
          "4 timers listed.\n")
# from systemd 254 LEFT has no " left" (systemctl-list-units.c: TABLE_TIMESTAMP_LEFT); a timer that is overdue
# has "ago" there; ACTIVATES is "-" (older: "n/a") when the timer starts nothing, and can name several units
TIMERS_254 = ("NEXT                             LEFT LAST                              PASSED UNIT            ACTIVATES\n"
              "Sat 2022-10-22 12:40:00 KST      5min Sat 2022-10-22 12:30:00 KST 4min 56s ago evil.timer      evil.service\n"
              "Sat 2022-10-22 13:00:00 +03     25min -                                      - new.timer       new.service\n"
              "Sat 2022-10-22 12:30:00 KST  4min ago Fri 2022-10-21 12:30:00 +0530    1 day ago late.timer      a.service, b.service\n"
              "-                                   - Fri 2022-10-21 03:10:00 UTC 1 day 9h ago gone.timer      -\n"
              "\n"
              "4 timers listed.\n")
ENV = "LD_PRELOAD=/tmp/.x/libhook.so\nHISTFILE=/dev/null\n"
ENVIRON = "SSH_CONNECTION=203.0.113.9 51514 10.0.0.5 22\n"


def uac_rows(name, text):
    return [r.fields for r in records(parse(lm.UacLiveParser(), text.encode(), f"{UAC}/{name}"))]


def test_last_and_lastb_are_logins_at_their_own_times_with_where_they_came_from():
    bob, alice, boot, begins = uac_rows("system/last_-a_-F.txt", LAST_F)
    got, kind = typed(bob, "uac_live")
    assert (got.event_type, kind, got.columns["target_account"], got.columns["src_ip"], got.columns["outcome"]) == \
        ("logon", "logon", "bob", "203.0.113.9", "success")
    assert times(got) == [("login_at", "event", "2022-10-17T21:03:11")]
    assert (got.attrs["tty"], got.attrs["session_end"], got.attrs["session_length"]) == \
        ("pts/0", "Mon Oct 17 22:10:05 2022", "01:06")
    got, _ = typed(alice, "uac_live")
    assert (got.attrs["workstation"], got.attrs["session_end"], "src_ip" in got.columns) == \
        ("ws7.corp.example", "still logged in", False)
    got, kind = typed(boot, "uac_live")
    assert (got.event_type, kind, got.attrs["description"]) == ("system_startup", "other", "5.15.0-50-generic")
    assert begins["kind"] == "line"
    (plain,) = uac_rows("system/last.txt", LAST)        # no year: the BSD syslog form, dated by the file's day
    got, _ = typed(plain, "uac_live")
    assert (times(got), got.columns["src_ip"]) == ([("login_at", "event", "Oct 17 21:03:00")], "203.0.113.9")
    (failed,) = uac_rows("system/lastb_-a_-F.txt", LASTB_F)
    got, _ = typed(failed, "uac_live")
    assert (got.event_type, got.columns["outcome"], got.columns["src_ip"], got.columns["target_account"]) == \
        ("logon", "failure", "198.51.100.23", "root")


# UAC runs last -f on each wtmp file and lastb -f on each btmp file it finds (artifacts/live_response/system/
# last.yaml, lastb.yaml); the output ends with the file's own name (util-linux last.c: "%s begins %s")
LAST_ROTATED = ("bob      pts/0        Sat Oct  1 08:00:00 2022 - Sat Oct  1 09:00:00 2022  (01:00)     203.0.113.9\n"
                "\n"
                "wtmp.1 begins Sat Oct  1 00:00:01 2022\n")
LASTB_ROTATED = "\nbtmp-20221001 begins Sat Oct  1 00:00:01 2022\n"
# last of macOS (adv_cmds) and FreeBSD: a boot, a shutdown and the clock changes in the user column
LAST_BSD = ("bob        ttys000  10.0.0.9               Mon Oct 17 21:03 - 22:10  (01:06)\n"
            "reboot time                                Mon Oct 17 20:55\n"
            "shutdown time                              Mon Oct 17 20:50\n"
            "old time                                   Mon Oct 17 20:40\n"
            "new time                                   Mon Oct 17 20:41\n"
            "boot time                                  Mon Oct 17 20:30\n")


def test_the_lines_of_last_that_are_no_login_stay_lines():
    login, end = uac_rows("system/last_-a_-F_-f_var_log_wtmp.1.txt", LAST_ROTATED)
    assert (login["kind"], typed(login, "uac_live")[0].columns["src_ip"], end["kind"]) == ("login", "203.0.113.9", "line")
    assert [f["kind"] for f in uac_rows("system/lastb_-a_-F_-f_var_log_btmp-20221001.txt", LASTB_ROTATED)] == ["line"]
    found = uac_rows("system/last.txt", LAST_BSD)
    assert [f["kind"] for f in found] == ["login", "boot", "line", "line", "line", "boot"]
    assert {typed(f, "uac_live")[0].event_type for f in found if f["kind"] == "boot"} == {"system_startup"}
    assert typed(found[0], "uac_live")[0].columns["target_account"] == "bob"


def test_systemctl_units_unit_files_and_environment_variables_are_the_state_at_collection():
    found = uac_rows("system/systemctl_list-units.txt", UNITS)
    units = [typed(f, "uac_live") for f in found if f["kind"] == "unit"]
    assert [(g.attrs["service_name"], g.attrs["status"], k) for g, k in units] == \
        [("cron.service", "active running", "collection_state"), ("evil.service", "failed failed", "collection_state")]
    assert units[1][0].event_type == "service_listed" and units[1][0].attrs["description"] == "System Update Helper"
    assert times(units[0][0]) == [("collected_at", "collected", "2022-10-22T12:34:56")]
    files = [typed(f, "uac_live") for f in uac_rows("system/systemctl_list-unit-files.txt", UNIT_FILES)
             if f["kind"] == "unit_file"]
    assert [(g.event_type, k, g.attrs["service_name"], g.attrs["enabled"]) for g, k in files] == \
        [("service_configured", "configuration", "evil.service", "enabled"),
         ("service_configured", "configuration", "tmp.mount", "static")]
    preload, history = uac_rows("system/env.txt", ENV)
    got, kind = typed(preload, "uac_live")
    assert (got.event_type, kind, got.attrs["object_name"]) == ("environment_listed", "collection_state", "LD_PRELOAD")
    (ssh,) = uac_rows("process/proc/1234/environ.txt", ENVIRON)
    got, _ = typed(ssh, "uac_live")
    assert (got.columns["pid"], got.attrs["object_name"]) == (1234, "SSH_CONNECTION")


def test_systemd_timers_are_scheduled_tasks_with_the_time_each_last_ran():
    found = uac_rows("system/systemctl_list-timers_--all.txt", TIMERS)
    assert [f["kind"] for f in found] == ["line", "timer", "timer", "timer", "timer", "line"]
    logrotate, evil, once, gone = [typed(f, "uac_live") for f in found if f["kind"] == "timer"]
    got, kind = evil
    assert (got.event_type, kind, got.lane, got.attrs["task_name"], got.attrs["service_name"]) == \
        ("task_registered", "configuration", "process", "evil.timer", "evil.service")
    # the wall clock of the host unless the line says UTC; and that the timer was there, at collection
    assert times(got) == [("last_run", "executed", "2022-10-22T12:30:00"), ("collected_at", "collected", "2022-10-22T12:34:56")]
    assert got.attrs["schedule"] == "Sat 2022-10-22 12:40:00 KST" and "evil.timer" in got.summary
    assert times(logrotate[0])[0] == ("last_run", "executed", "2022-10-22T00:00:01Z")
    assert [k for _, k, _ in times(once[0])] == ["collected"] and "schedule" not in once[0].attrs   # never ran
    assert times(gone[0])[0] == ("last_run", "executed", "2022-10-21T03:10:00Z") and "schedule" not in gone[0].attrs
    found = uac_rows("system/systemctl_list-timers_--all.txt", TIMERS_254)
    assert [f["kind"] for f in found] == ["line", "timer", "timer", "timer", "timer", "line"]
    evil, new, late, gone = [typed(f, "uac_live")[0] for f in found if f["kind"] == "timer"]
    assert (evil.attrs["task_name"], evil.attrs["schedule"], times(evil)[0]) == \
        ("evil.timer", "Sat 2022-10-22 12:40:00 KST", ("last_run", "executed", "2022-10-22T12:30:00"))
    assert (new.attrs["task_name"], new.attrs["schedule"], [k for _, k, _ in times(new)]) == \
        ("new.timer", "Sat 2022-10-22 13:00:00 +03", ["collected"])                   # scheduled, never ran
    # an offset the line gives is the time's own; several units are all named
    assert (times(late)[0], late.attrs["service_name"]) == \
        (("last_run", "executed", "2022-10-21T12:30:00+05:30"), "a.service, b.service")
    assert (gone.attrs["task_name"], "service_name" in gone.attrs) == ("gone.timer", False)   # starts nothing


# --- macOS preferences (mac_apt plugins; NIST mSCP firewall rules) ---------------------------------------

def plist_rows(path, value, fmt=plistlib.FMT_XML):
    return [r.fields for r in records(parse(mac.MacPlistParser(), plistlib.dumps(value, fmt=fmt), f"{MAC}/{path}"))]


KNOWN = {"wifi.network.ssid.CorpGuest": {"SSID": b"CorpGuest", "SupportedSecurityTypes": "WPA2 Personal",
                                         "AddedAt": datetime(2022, 9, 1, 8, 0, 0),
                                         "JoinedByUserAt": datetime(2022, 10, 20, 9, 30, 0),
                                         "JoinedBySystemAt": datetime(2022, 10, 21, 8, 15, 0)}}
AIRPORT = {"KnownNetworks": {"wifi.ssid.436f66666565": {"SSIDString": "CoffeeShop", "SecurityType": "Open",
                                                       "LastConnected": datetime(2022, 10, 19, 14, 0, 0)}},
           "Version": 2200}
LOGINWINDOW = {"lastUserName": "bob", "lastUser": "loggedIn", "autoLoginUser": "bob"}
VOLUME_MADE = 687_916_800.0     # seconds since 2001: 2022-10-20T00:00:00Z
FINDER = {"FXRecentFolders": [{"name": "exfil", "file-bookmark": b"book\x00\x00"}],
          "FXDesktopVolumePositions": {f"SANDISK_{VOLUME_MADE.hex()}": {"x": 1, "y": 2}},
          "GoToFieldHistory": ["/Volumes/SANDISK/"]}
BLUETOOTH = {"DeviceCache": {"aa-bb-cc-dd-ee-ff": {"Name": "Bob's Phone", "Manufacturer": "Apple",
                                                   "LastNameUpdate": datetime(2022, 10, 20, 10, 0, 0)},
                             "11-22-33-44-55-66": {"displayName": "Speaker"}},
             "PairedDevices": ["aa-bb-cc-dd-ee-ff"]}
# macOS 12 on (the MacOS.Network.Bluetooth artifact of the Velociraptor exchange): keyed by the address
MOBILE_BLUETOOTH = {"aa:bb:cc:dd:ee:ff": {"Name": "Bob\u2019s AirPods", "DefaultName": "AirPods Pro", "DeviceIdVendor": 76,
                                          "DeviceIdProduct": 8206, "LastSeenTime": 1666260000},
                    "11:22:33:44:55:66": {"DefaultName": "Keyboard K380"},
                    "22:33:44:55:66:77": {"UserNameKey": "Car Kit", "LastSeenTime": 687916800},
                    "SomeSetting": {"Enabled": True}}
ALF = {"globalstate": 0, "stealthenabled": 1, "exceptions": [{"path": "/usr/libexec/xyz", "state": 3}]}


def test_macos_preferences_that_say_what_happened_on_the_mac_are_typed():
    (net,) = plist_rows("Library/Preferences/com.apple.wifi.known-networks.plist", KNOWN, plistlib.FMT_BINARY)
    got, kind = typed(net, "macos_plist")
    assert (got.event_type, kind, got.attrs["network_profile"], got.attrs["security_type"]) == \
        ("network_joined", "network", "CorpGuest", "WPA2 Personal")
    assert times(got) == [("added", "first_seen", "2022-09-01T08:00:00Z"), ("joined_user", "last_seen", "2022-10-20T09:30:00Z"),
                          ("joined_system", "last_seen", "2022-10-21T08:15:00Z")]
    found = plist_rows("Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist", AIRPORT)
    (net,) = [f for f in found if f["kind"] == "wifi_network"]
    assert typed(net, "macos_plist")[0].attrs["network_profile"] == "CoffeeShop"
    assert [f["key"] for f in found if f["kind"] == "preference"] == ["Version"]     # the rest stays as it was
    found = plist_rows("Library/Preferences/com.apple.loginwindow.plist", LOGINWINDOW)
    (last,) = [f for f in found if f["kind"] == "last_user"]
    got, kind = typed(last, "macos_plist")
    assert (got.event_type, kind, got.columns["target_account"], got.attrs["comment"], got.times) == \
        ("last_logged_on", "logon", "bob", "loggedIn", ())
    assert [f["key"] for f in found if f["kind"] == "preference"] == ["autoLoginUser"]
    found = plist_rows("Users/bob/Library/Preferences/com.apple.finder.plist", FINDER)
    folder = typed(next(f for f in found if f["kind"] == "recent_folder"), "macos_plist")
    volume = typed(next(f for f in found if f["kind"] == "volume"), "macos_plist")
    assert (folder[0].event_type, folder[1], folder[0].attrs["object_name"], folder[0].columns["actor_account"]) == \
        ("folder_opened", "access", "exfil", "bob")
    assert (volume[0].event_type, volume[1], volume[0].attrs["object_name"]) == ("volume_mounted", "device", "SANDISK")
    assert times(volume[0]) == [("created_us", "created", 1_666_224_000_000_000)]
    devices = {g.attrs["device_id"]: g for g in (typed(f, "macos_plist")[0] for f in
               plist_rows("Library/Preferences/com.apple.Bluetooth.plist", BLUETOOTH) if f["kind"] == "bluetooth_device")}
    phone, speaker = devices["aa-bb-cc-dd-ee-ff"], devices["11-22-33-44-55-66"]   # plistlib sorts the keys
    assert (phone.event_type, phone.attrs["status"], speaker.attrs["status"], phone.attrs["manufacturer"]) == \
        ("bluetooth_device_known", "yes", "no", "Apple")
    assert times(phone) == [("name_updated", "last_seen", "2022-10-20T10:00:00Z")] and speaker.attrs["object_name"] == "Speaker"
    found = plist_rows("Library/Bluetooth/Library/Preferences/com.apple.MobileBluetooth.devices.plist", MOBILE_BLUETOOTH)
    # the devices in the order of their keys (plistlib sorts them); a key that is no address is no device
    assert [f["kind"] for f in found] == ["bluetooth_device", "bluetooth_device", "bluetooth_device", "preference"]
    assert found[-1]["key"] == "SomeSetting"
    keyboard, car, pods = [typed(f, "macos_plist") for f in found if f["kind"] == "bluetooth_device"]
    got, kind = pods
    assert (got.event_type, kind, got.attrs["device_id"], got.attrs["object_name"], got.attrs["description"]) == \
        ("bluetooth_device_known", "device", "aa:bb:cc:dd:ee:ff", "Bob\u2019s AirPods", "AirPods Pro")
    # LastSeenTime is seconds since 1970 (mac_apt, Velociraptor): 2022-10-20T10:00:00Z
    assert (times(got), "time_desc" in got.attrs) == ([("last_seen", "last_seen", "2022-10-20T10:00:00Z")], False)
    # the numbers of the vendor and the product are no names: they stay in the entry as it was, searchable
    assert "manufacturer" not in got.attrs and '"DeviceIdVendor":76' in got.attrs["message"].replace(" ", "")
    assert (keyboard[0].attrs["object_name"], "description" in keyboard[0].attrs, keyboard[0].times) == \
        ("Keyboard K380", False, ())
    # a number that is no time since 1970 of such a Mac (it would be 1991) is kept as it is
    assert (car[0].attrs["object_name"], car[0].attrs["time_desc"], car[0].times) == ("Car Kit", "687916800", ())
    found = plist_rows("Library/Preferences/com.apple.alf.plist", ALF)
    settings = {f["key"]: typed(f, "macos_plist") for f in found if f["kind"] == "firewall_setting"}
    assert {k: (g.event_type, c, g.attrs["enabled"]) for k, (g, c) in settings.items()} == \
        {"globalstate": ("firewall_setting_configured", "configuration", "no"),
         "stealthenabled": ("firewall_setting_configured", "configuration", "yes")}
    assert [f["key"] for f in found if f["kind"] == "preference"] == ["exceptions"]   # per-app entries: no kind yet
