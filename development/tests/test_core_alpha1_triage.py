"""The first alpha test with a real case (2026-12-01), whole system disks: an image of a Windows C:
drive put 141,702 files into the ledger (the component store, the packaged apps, every DLL of the
system), and reading them would have taken seven hours.

A collection made with a triage tool holds a few hundred files. The image of a system disk (its root
has ``Windows`` and ``Users``) is now read as such a collection is: what a triage tool takes, the
folders of the users for what was put or run there, and every folder at the root that is not the
system's. The rest is not read, and that is said with how many files it was; the whole disk is
something asked for (``casestrata ingest --full-disk``).
"""
from __future__ import annotations

import hashlib
import re
from contextlib import closing
from pathlib import Path

import pytest

import disk_build as d
from casestrata.core import cli, connect, control
from casestrata.core.accessor import archive, disk, triage
from casestrata.core.accessor.source import SpooledSource
from casestrata.core.accessor.spool import Spool
from casestrata.core.store import casedir

KAPE = Path(__file__).parent / "collections" / "kape.txt"
MEMORY = ("hiberfil.sys", "pagefile.sys")       # gigabytes of memory nothing here reads: left on the disk


def kape_paths() -> list[str]:
    lines = [line.strip() for line in KAPE.read_text(encoding="utf-8").splitlines()]
    return [line[2:].replace("%3A", ":") for line in lines if line.startswith("C/")]


def test_everything_a_triage_collection_takes_is_in_the_scope():
    paths = kape_paths()
    assert len(paths) > 70
    left = [path for path in paths if not triage.keep(path) and path.lower() not in MEMORY]
    assert left == []
    assert not any(triage.keep(name) for name in MEMORY)


@pytest.mark.parametrize("path", [
    "Windows/WinSxS/amd64_netfx4-system.web_b03f5f7f11d50a3a_4.0.9600.16384_none_x/System.Web.dll",
    "Windows/WinSxS/x86_microsoft-windows-i..ents_31bf3856ad364e35/netrtl64.inf",
    "Program Files/WindowsApps/Microsoft.Microsoft3DViewer_7.2105.4012.0_x64__8wekyb3d8bbwe/Assets/Archive.zip",
    "Windows/System32/kernel32.dll", "Windows/System32/en-US/bootmgr.exe.mui", "Windows/System32/catroot/{F750E6C3}/x.cat",
    "Windows/SysWOW64/ntdll.dll", "Windows/servicing/Packages/x.mum", "Windows/assembly/GAC_MSIL/x/x.dll",
    "Windows/Fonts/arial.ttf", "Windows/Logs/CBS/CBS.log",
    "Program Files/Common Files/microsoft shared/ink/tipskins.dll", "Program Files (x86)/Internet Explorer/iexplore.exe",
    "ProgramData/Microsoft/Windows Defender/Definition Updates/{A1}/mpengine.dll",
    "Users/beth/AppData/Local/Packages/Microsoft.Windows.Cortana_cw5n1h2txyewy/LocalState/x.dat",
    "Users/beth/AppData/Local/Google/Chrome/User Data/Default/Cache/f_000001",
    "Users/beth/AppData/Local/Microsoft/Windows/INetCache/IE/ABCD/page.htm",
    "System Volume Information/{3808876b-c176-4e48-b7ae-04046e6cc752}", "Recovery/WindowsRE/Winre.wim",
    "pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr",
    # what the run on the real images of the case still read (2026-12-02): programs of the system kept in a
    # profile, what the shell keeps of its looks, hives no triage takes, the recovery image
    "Users/Admin/AppData/Local/Microsoft/OneDrive/20.143.0716.0003/FileSyncShell64.dll",
    "Users/Admin/AppData/Local/Microsoft/OneDrive/20.143.0716.0003/images/darkTheme/cloud.svg",
    "Users/Admin/AppData/Local/Microsoft/OneDrive/20.143.0716.0003/OneDriveSetup.exe",
    "Users/Admin/AppData/Local/Microsoft/OneDrive/Update/OneDriveSetup.exe",
    "Users/Admin/AppData/Local/Microsoft/Windows/WinX/Group3/01 - Command Prompt.lnk",
    "Users/Admin/AppData/Local/Microsoft/Windows/PowerShell/CommandAnalysis/PowerShell_AnalysisCacheIndex",
    "Users/Admin/AppData/Local/Microsoft/Media Player/Sync Playlists/en-US/0000A0C8/01_Music_auto_rated_at_5_stars.wpl",
    "Users/Admin/AppData/Roaming/SomeApp/resources/icon.png", "Users/Admin/AppData/Local/SomeApp/fonts/a.ttf",
    "Users/Admin/Desktop/desktop.ini", "Users/Admin/NTUSER.DAT{53b39e88-18c4-11ea-a811-000d3aa4692b}.TM.blf",
    "Users/Admin/NTUSER.DAT{53b39e88-18c4-11ea-a811-000d3aa4692b}.TMContainer00000000000000000001.regtrans-ms",
    "Windows/ServiceProfiles/LocalService/AppData/Local/FontCache/~FontCache-S-1-5-18.dat",
    "Windows/ServiceProfiles/LocalService/AppData/Local/~FontCache-FontFace.dat",
    "Windows/System32/config/COMPONENTS", "Windows/System32/config/DRIVERS", "Windows/System32/config/BBI",
    "Windows/System32/config/ELAM", "Windows/System32/config/TxR/{a}.TxR.0.regtrans-ms",
    "Windows/System32/config/SYSTEM.SAV", "Windows/System32/config/Journal/x",
    "Recovery/WindowsRE/Winre.wim", "Boot/bg-BG/bootmgr.exe.mui", "Boot/memtest.exe", "EFI/Microsoft/Boot/bootmgfw.efi",
])
def test_the_system_itself_is_outside_the_scope(path):
    assert triage.keep(path) is False


@pytest.mark.parametrize("path", [
    "FileShare/Secret/Szechuan Sauce.txt",                      # a folder at the root that is not the system's
    "Temp/run.bat", "PerfLogs/Admin/x.exe", "loot.zip",
    "Users/Administrator/Downloads/coreupdater.exe", "Users/beth/Desktop/SECRET_beth.lnk",
    "Users/beth/Documents/Beth_Secret.txt", "Users/beth/AppData/Local/Temp/payload.ps1",
    "Users/beth/AppData/Roaming/Microsoft/Windows/Recent/Beth_Secret.lnk", "Users/beth/NTUSER.DAT",
    "Users/Default/NTUSER.DAT", "Users/beth/.ssh/known_hosts",
    "Windows/Temp/dropper.exe", "Windows/System32/config/SYSTEM", "Windows/System32/winevt/Logs/Security.evtx",
    "Windows/NTDS/ntds.dit", "Windows/SYSVOL/domain/scripts/logon.bat", "Windows/Tasks/At1.job",
    "ProgramData/coreupdater.exe", "ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk",
    "$MFT", "$Extend/$UsnJrnl:$J", "$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC123.txt",
    "inetpub/wwwroot/shell.aspx", "Windows/System32/LogFiles/HTTPERR/httperr1.log",
    # beside what is left out above: the logs and settings of OneDrive, what was put into a profile, the hives
    "Users/Admin/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncEngine-2020-09-18.odl",
    "Users/Admin/AppData/Local/Microsoft/OneDrive/settings/Personal/global.ini",
    "Users/Admin/AppData/Local/Microsoft/OneDrive/setup/logs/Install_2020-09-17.log",
    "Users/Admin/AppData/Roaming/evil/payload.exe", "Users/Admin/AppData/Local/Temp/drop/logo.png",
    "Users/Admin/Pictures/Portal_gun.png", "Users/Admin/Documents/desktop.png", "Users/Admin/Desktop/note.ini",
    "Users/Admin/AppData/Local/Microsoft/Windows/UsrClass.dat", "Users/Admin/NTUSER.DAT.LOG1",
    "Users/Admin/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
    "Users/Admin/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
    "Users/Admin/AppData/Local/Microsoft/Windows/PowerShell/StartupProfileData-NonInteractive",
    "Users/Admin/AppData/Local/Microsoft/Terminal Server Client/Cache/Cache0000.bin",
    "Windows/ServiceProfiles/NetworkService/NTUSER.DAT",
    "Windows/ServiceProfiles/LocalService/AppData/Local/Temp/x.exe",
    "Windows/System32/config/systemprofile/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/a.lnk",
    "Windows/System32/config/SAM", "Windows/System32/config/SECURITY", "Windows/System32/config/SOFTWARE.LOG1",
    "Windows/System32/config/DEFAULT", "Windows/System32/config/RegBack/SYSTEM", "Boot/BCD", "Boot/BCD.LOG",
    "EFI/Microsoft/Boot/BCD",
])
def test_what_an_investigation_reads_is_in_the_scope(path):
    assert triage.keep(path) is True


def src(data: bytes) -> SpooledSource:
    return SpooledSource(hashlib.sha256(data).digest(), len(data), data=data)


def system_disk() -> bytes:
    n = d.Ntfs()
    windows, users, share = n.folder("Windows"), n.folder("Users"), n.folder("FileShare")
    system32 = n.folder("System32", windows)
    n.file("SYSTEM", b"regf" + bytes(600), n.folder("config", system32))
    n.file("kernel32.dll", b"MZ" + bytes(300), system32)
    beth = n.folder("beth", users)
    n.file("notes.txt", b"the sauce is in the share\n", n.folder("Desktop", beth))
    n.file("Szechuan Sauce.txt", b"secret\n", share)
    sxs = n.folder("amd64_x", n.folder("WinSxS", windows))
    for number in range(15):                  # the builder's file table is small: the files above come first
        n.file(f"netrtl{number}.inf", b"[Version]\r\nSignature=x\r\n", sxs)
    return n.build()


def listed(image: bytes, **options) -> tuple[list[str], list[disk.Note]]:
    files, notes = [], []
    for found in disk.walk(src(d.mbr(image)), "c-drive.dd", **options):
        if isinstance(found, disk.FileEntry):
            files.append(found.path)
        elif isinstance(found, disk.Note):
            notes.append(found)
    return sorted(files), notes


def of_the_system(files: list[str]) -> list[str]:
    return [f for f in files if "WinSxS" in f or f.endswith("kernel32.dll")]


def test_the_image_of_a_system_disk_is_read_as_a_triage_collection_and_says_what_it_left():
    everything, _ = listed(system_disk(), whole=True)
    files, notes = listed(system_disk())
    assert "p1/Windows/System32/config/SYSTEM" in files and "p1/Users/beth/Desktop/notes.txt" in files
    assert "p1/FileShare/Szechuan Sauce.txt" in files and "p1/$MFT" in files
    assert of_the_system(files) == [] and len(of_the_system(everything)) == 16
    assert sorted(set(everything) - set(files)) == sorted(of_the_system(everything))    # those, and nothing else
    (note,) = [n for n in notes if n.reason == triage.SKIPPED]
    outside, total = map(int, re.match(r"p1: (\d+) of (\d+) files", note.detail).groups())
    assert note.severity == "info" and outside == len(of_the_system(everything)) and total > outside
    assert "--full-disk" in note.detail


def test_the_whole_disk_is_read_when_that_is_asked_for():
    files, notes = listed(system_disk(), whole=True)
    assert len(of_the_system(files)) == 16 and "p1/Windows/System32/kernel32.dll" in files
    assert not [n for n in notes if n.reason == triage.SKIPPED]


def test_the_boot_and_the_recovery_partition_of_a_system_disk_are_read_as_it_is():
    """Beside the C: drive in the image: the loader and the recovery image (hundreds of megabytes) are
    the system's. The store of the loader's settings is a hive, and is read."""
    n = d.Ntfs()
    boot = n.folder("Boot")
    n.file("BCD", b"regf" + bytes(600), boot)
    n.file("bootmgr.exe.mui", b"MZ" + bytes(300), n.folder("bg-BG", boot))
    n.file("Winre.wim", b"MSWIM" + bytes(900), n.folder("WindowsRE", n.folder("Recovery")))
    n.file("bootmgr", b"x" * 50)
    files, notes = listed(n.build())
    assert "p1/Boot/BCD" in files and "p1/$MFT" in files
    assert not [f for f in files if f.endswith((".mui", ".wim", "bootmgr"))]
    (note,) = [x for x in notes if x.reason == triage.SKIPPED]
    assert note.detail.startswith("p1: 3 of ")
    assert triage.system_disk({"boot", "bootmgr", "$mft", "system volume information"})
    assert triage.system_disk({"recovery", "$mft"}) and triage.system_disk({"efi"})
    assert not triage.system_disk({"boot", "projects"}) and not triage.system_disk({"$mft", "$logfile"})


def test_a_disk_that_is_no_system_disk_is_read_whole():
    """A data disk, a USB stick, the volume of a collection: no ``Windows`` beside ``Users`` at its root."""
    n = d.Ntfs()
    n.file("kernel32.dll", b"MZ" + bytes(300), n.folder("System32", n.folder("Windows")))
    n.file("report.docx", b"x" * 100, n.folder("Projects"))
    files, notes = listed(n.build())
    assert "p1/Windows/System32/kernel32.dll" in files and "p1/Projects/report.docx" in files
    assert not [x for x in notes if x.reason == triage.SKIPPED]


def test_the_listing_of_an_archive_passes_the_choice_on(tmp_path):
    casedir.create(tmp_path / "case", "case-0001")
    spool = Spool(tmp_path / "case")
    source = src(d.mbr(system_disk()))

    def members(**options):
        budget = archive.Budget.for_spool(spool)
        return [m.lineage for m in archive.members(archive.IMAGE, source, "root:kape/c-drive.dd", spool, budget, **options)
                if isinstance(m, archive.Member)]
    assert not [m for m in members() if "WinSxS" in m]
    assert len([m for m in members(whole_disk=True) if "WinSxS" in m]) == 15


def test_the_whole_disk_is_asked_for_with_the_ingest(tmp_path, monkeypatch):
    from casestrata.core.accessor import roots

    case = tmp_path / "case"
    casedir.create(case, "case-0001")
    (tmp_path / "ev").mkdir()
    with closing(connect.open_evidence(case, "engine")) as evidence:
        roots.register_root(evidence, case, tmp_path / "ev", "kape", source_class="collection", approval_uid="apr_1")
    assert cli.main(["ingest", str(case), "kape"]) == 0
    assert cli.main(["ingest", str(case), "kape", "--full-disk"]) == 0
    with closing(connect.open_control(case)) as conn:
        asked = sorted((job.params or {}).get("full_disk") is True for job in control.list_jobs(conn))
    assert asked == [False, True]


# --- the start of a worker ------------------------------------------------------------------------

def test_the_mapping_files_are_read_by_the_fast_loader_where_there_is_one():
    """A worker is started for every stream and reads the six hundred mapping files first: with the
    loader written in Python that was half a second a stream, the larger part of what reading the
    4,000 small files of a system disk took. The same data, and a key given twice is refused as before."""
    import yaml

    from casestrata.core import normalize

    if not yaml.__with_libyaml__:
        pytest.skip("this PyYAML has no C loader")
    assert issubclass(normalize._Loader, yaml.CSafeLoader)
    assert yaml.load("a: 1\nb: [x, 'y']\n", Loader=normalize._Loader) == {"a": 1, "b": ["x", "y"]}   # noqa: S506
    with pytest.raises(yaml.YAMLError, match="key given twice"):
        yaml.load("a: 1\na: 2\n", Loader=normalize._Loader)   # noqa: S506
