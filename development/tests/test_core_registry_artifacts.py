"""What a hive's values mean (design spec 6.1.1, Phase F2 to F4): ShimCache, BAM, UserAssist, Amcache,
services, USB devices, autoruns, the task cache, network profiles, installed programs, SAM accounts,
MRU lists and ShellBags, read from hives written here from the public descriptions of their layout."""
import struct

import pytest

from casestrata.core import normalize
from casestrata.core.parsers import registry_artifacts as ra
from casestrata.core.parsers.windows_registry import RegistryParser
import reg_build as rb
from test_core_windows import issues, parsed, records

FT = 133_000_000_000_000_000          # a FILETIME in 2022
FT2 = FT + 36_000_000_000             # an hour later


def ft(value: int = FT) -> bytes:
    return struct.pack("<Q", value)


def utf16(text: str) -> bytes:
    return (text + "\x00").encode("utf-16-le")


def shim_win10(paths: list[tuple[str, int]]) -> bytes:
    out = struct.pack("<I", 0x34) + b"\x00" * 0x30
    for path, stamp in paths:
        name = path.encode("utf-16-le")
        body = struct.pack("<H", len(name)) + name + ft(stamp) + struct.pack("<I", 0)
        out += b"10ts" + b"\x00" * 4 + struct.pack("<I", len(body)) + body
    return out


def shim_win7_x64(paths: list[tuple[str, int]]) -> bytes:
    header = struct.pack("<II", 0xBADC0FEE, len(paths)) + b"\x00" * 0x78
    entries, strings = b"", b""
    base = 0x80 + 48 * len(paths)
    for path, stamp in paths:
        name = path.encode("utf-16-le")
        entries += struct.pack("<HHIQQIIQQ", len(name), len(name) + 2, 0, base + len(strings), stamp, 0, 0, 0, 0)
        strings += name + b"\x00\x00"
    return header + entries + strings


def by_kind(found: list) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for record in records(found):
        out.setdefault(record.fields["kind"], []).append(record.fields)
    return out


def control_set(*keys: rb.Key) -> rb.Key:
    return rb.key("ROOT", [rb.key("Select", values=[rb.dword("Current", 1)]),
                           rb.key("ControlSet001", [rb.key("Control", [
                               rb.key("ComputerName", [rb.key("ComputerName", values=[rb.sz("ComputerName", "WS01")])]),
                               *[k for k in keys if k.name in ("Session Manager", "Windows")]]),
                               *[k for k in keys if k.name not in ("Session Manager", "Windows")]]),
                           rb.key("MountedDevices", values=[rb.binary(r"\DosDevices\E:", utf16(r"_??_USBSTOR#Disk&Ven_SanDisk#4C53#{53f56307}"))])])


def system_hive() -> bytes:
    bam_values = [rb.binary(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe", ft() + b"\x00" * 16),
                  rb.dword("Version", 1), rb.binary(r"\Device\HarddiskVolume3\tool.exe", b"\x00" * 24)]
    props = rb.key("Properties", [rb.key("{83da6326-97a6-4088-9453-a1923f573b29}", [
        rb.key("0064", values=[rb.binary("", ft())]), rb.key("0066", values=[rb.binary("", ft(FT2))])])])
    tree = control_set(
        rb.key("Session Manager", [rb.key("AppCompatCache", values=[rb.binary("AppCompatCache", shim_win10(
            [(r"C:\Users\bob\evil.exe", FT), (r"C:\Windows\notepad.exe", FT2)]))])]),
        rb.key("Windows", values=[rb.binary("ShutdownTime", ft(FT2))]),
        rb.key("Services", [
            rb.key("bam", [rb.key("State", [rb.key("UserSettings", [rb.key("S-1-5-21-1-2-3-1001", values=bam_values)])])]),
            rb.key("EvilSvc", [rb.key("Parameters", values=[rb.sz("ServiceDll", r"C:\Windows\evil.dll")])],
                   values=[rb.sz("ImagePath", r"%SystemRoot%\System32\svchost.exe -k netsvcs"), rb.dword("Start", 2),
                           rb.dword("Type", 32), rb.sz("ObjectName", "LocalSystem")])]),
        rb.key("Enum", [rb.key("USBSTOR", [rb.key("Disk&Ven_SanDisk&Prod_Cruzer", [rb.key("4C530001&0", [props],
            values=[rb.sz("FriendlyName", "SanDisk Cruzer USB Device")])])])]))
    return rb.hive(tree)


def test_a_system_hive_gives_the_shimcache_bam_services_devices_and_shutdown():
    found = parsed(RegistryParser(), system_hive(), "SYSTEM")
    kinds = by_kind(found)
    assert [(e["path"], e["position"], e["modified"]) for e in kinds["shimcache"]] == [
        (r"C:\Users\bob\evil.exe", 0, FT), (r"C:\Windows\notepad.exe", 1, FT2)]
    # a value with no time (zeros) and the Version value give nothing
    assert [(e["kind"], e["path"], e["sid"], e["last_run"]) for e in kinds["bam"]] == [
        ("bam", r"\Device\HarddiskVolume3\Windows\System32\cmd.exe", "S-1-5-21-1-2-3-1001", FT)]
    (service,) = kinds["service"]
    assert (service["service"], service["start"], service["service_type"], service["account"]) == ("EvilSvc", 2, 32, "LocalSystem")
    assert kinds["service_dll"] == [{**kinds["service_dll"][0], "service": "EvilSvc", "dll": r"C:\Windows\evil.dll"}]
    (device,) = kinds["usb_device"]
    assert (device["device"], device["serial"], device["friendly_name"]) == (
        "Disk&Ven_SanDisk&Prod_Cruzer", "4C530001&0", "SanDisk Cruzer USB Device")
    assert [(k, e["time"]) for k in ("usb_first_install", "usb_last_arrival") for e in kinds[k]] == [
        ("usb_first_install", FT), ("usb_last_arrival", FT2)]
    assert kinds["shutdown"][0]["shutdown"] == FT2
    assert kinds["mounted_device"][0]["mount"] == r"\DosDevices\E:"
    assert kinds["mounted_device"][0]["device"].startswith("_??_USBSTOR#Disk&Ven_SanDisk")
    # every interpreted record is beside its key, with the key's host and a reference of its own
    refs = [r.record_ref for r in records(found) if r.fields["kind"] == "shimcache"]
    assert refs == [r"key:\ControlSet001\Control\Session Manager\AppCompatCache#1",
                    r"key:\ControlSet001\Control\Session Manager\AppCompatCache#2"]
    assert all(r.fields.get("host") == "WS01" for r in records(found))


def test_the_shimcache_of_windows_7_is_read_and_an_unknown_one_said_once():
    hive = rb.hive(control_set(rb.key("Session Manager", [rb.key("AppCompatCache", values=[rb.binary(
        "AppCompatCache", shim_win7_x64([(r"C:\a.exe", FT), (r"\??\C:\b.exe", FT2)]))])])))
    kinds = by_kind(parsed(RegistryParser(), hive, "SYSTEM"))
    assert [(e["path"], e["modified"]) for e in kinds["shimcache"]] == [(r"C:\a.exe", FT), (r"\??\C:\b.exe", FT2)]
    odd = rb.hive(control_set(rb.key("Session Manager", [rb.key("AppCompatCache", values=[rb.binary(
        "AppCompatCache", b"\xef\xbe\xad\xde" + b"\x00" * 200)])])))
    found = parsed(RegistryParser(), odd, "SYSTEM")
    assert "shimcache" not in by_kind(found) and ("shimcache_format_unknown", "info", 0) in issues(found)


def userassist_data(count: int, stamp: int) -> bytes:
    data = bytearray(72)
    struct.pack_into("<III", data, 4, count, 3, 60_000)
    struct.pack_into("<Q", data, 60, stamp)
    return bytes(data)


def shell(kind: int, body: bytes) -> bytes:
    return struct.pack("<H", len(body) + 3) + bytes([kind]) + body


def folder_item(name: str) -> bytes:
    long = name.encode("utf-16-le") + b"\x00\x00"
    ext = struct.pack("<HHI", 0, 9, 0xBEEF0004) + b"\x00" * (0x2E - 8) + long + b"\x00\x00"
    ext = struct.pack("<H", len(ext)) + ext[2:]
    head = b"\x00" + struct.pack("<IIH", 0, 0, 0x10) + name[:8].upper().encode() + b"\x00"
    if len(head) % 2:
        head += b"\x00"
    return shell(0x31, head + ext)


MY_COMPUTER = shell(0x1F, b"\x50" + bytes.fromhex("e04fd020ea3a6910a2d808002b30309d"))
DRIVE_C = shell(0x2F, b"C:\\" + b"\x00" * 19)


def test_a_user_hive_gives_userassist_run_keys_and_most_recently_used_lists():
    explorer = rb.key("Explorer", [
        rb.key("UserAssist", [rb.key("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", [rb.key("Count", values=[
            rb.binary(ra.rot13(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe"), userassist_data(7, FT)),
            rb.binary(ra.rot13("UEME_CTLSESSION"), b"\x00" * 72)])])]),
        rb.key("RunMRU", values=[rb.sz("a", "cmd\\1"), rb.sz("b", "powershell -nop\\1"), rb.sz("MRUList", "ba")],
               last_write=FT2),
        rb.key("RecentDocs", values=[rb.binary("0", utf16("secret.docx") + b"\x14\x00junk"),
                                     rb.binary("1", utf16("plan.pdf")),
                                     rb.binary("MRUListEx", struct.pack("<III", 1, 0, 0xFFFFFFFF))], last_write=FT),
        rb.key("TypedPaths", values=[rb.sz("url1", r"\\fileserver\share"), rb.sz("url2", r"C:\temp")])])
    windows = rb.key("Windows", [
        rb.key("CurrentVersion", [explorer, rb.key("Run", values=[rb.sz("Updater", r"C:\Users\bob\AppData\up.exe")])]),
        rb.key("Shell", [rb.key("BagMRU", [rb.key("0", values=[rb.binary("0", DRIVE_C)])],
                                values=[rb.binary("0", MY_COMPUTER)])])])
    tree = rb.key("ROOT", [rb.key("Software", [rb.key("Microsoft", [windows])])])
    kinds = by_kind(parsed(RegistryParser(), rb.hive(tree, name="\\??\\C:\\Users\\bob\\ntuser.dat"), "NTUSER.DAT"))
    (assist,) = kinds["userassist"]
    assert (assist["path"], assist["run_count"], assist["focus_count"], assist["last_run"]) == (
        r"System32\cmd.exe", 7, 3, FT)
    (run,) = kinds["autorun"]
    assert (run["name"], run["command"]) == ("Updater", r"C:\Users\bob\AppData\up.exe")
    mru = {(e["list"], e["position"]): e for e in kinds["mru"]}
    assert mru[("runmru", 0)]["entry"] == "powershell -nop" and mru[("runmru", 0)]["when"] == FT2
    assert mru[("runmru", 1)]["entry"] == "cmd" and "when" not in mru[("runmru", 1)]
    assert [mru[("recentdocs", i)]["entry"] for i in (0, 1)] == ["plan.pdf", "secret.docx"]
    assert mru[("typedpaths", 0)]["entry"] == r"\\fileserver\share"
    assert [e["path"] for e in kinds["shellbag"]] == ["My Computer", "C:\\"]


def test_shellbags_build_each_folder_from_its_parents():
    bags = rb.key("BagMRU", [rb.key("0", [rb.key("0", [rb.key("0", values=[rb.binary("0", folder_item("Downloads"))])],
                                                 values=[rb.binary("0", folder_item("Users"))])],
                                    values=[rb.binary("0", DRIVE_C), rb.binary("1", shell(0x99, b"\x00" * 8))])],
                       values=[rb.binary("0", MY_COMPUTER)])
    tree = rb.key("ROOT", [rb.key("Local Settings", [rb.key("Software", [rb.key("Microsoft", [rb.key("Windows", [
        rb.key("Shell", [bags])])])])])])
    found = parsed(RegistryParser(), rb.hive(tree), "UsrClass.dat")
    # a shell item of a kind nobody described is kept by its type, and said once
    assert [e["path"] for e in by_kind(found)["shellbag"]] == [
        "My Computer", "C:\\", r"My Computer\<0x99>", r"C:\Users", r"C:\Users\Downloads"]
    assert ("shell_item_unknown", "info", 0) in issues(found)


def test_software_gives_task_cache_network_profiles_and_installed_programs():
    dynamic = struct.pack("<I", 3) + ft() + ft(FT2) + b"\x00" * 8
    created = struct.pack("<8H", 2022, 3, 3, 2, 15, 9, 30, 0)   # year, month, weekday, day, hour, ...
    nt = rb.key("Windows NT", [rb.key("CurrentVersion", [
        rb.key("Schedule", [rb.key("TaskCache", [rb.key("Tasks", [rb.key("{1111}", values=[
            rb.sz("Path", r"\Updater"), rb.binary("DynamicInfo", dynamic)])])])]),
        rb.key("NetworkList", [rb.key("Profiles", [rb.key("{2222}", values=[
            rb.sz("ProfileName", "CoffeeShop"), rb.dword("Category", 0), rb.binary("DateCreated", created)])])]),
        rb.key("Winlogon", values=[rb.sz("Shell", "explorer.exe, evil.exe"), rb.sz("Other", "x")])])])
    uninstall = rb.key("Uninstall", [rb.key("Tool", values=[rb.sz("DisplayName", "AnyDesk"), rb.sz("Publisher", "philandro"),
                                                         rb.sz("InstallDate", "20220302")])])
    tree = rb.key("ROOT", [rb.key("Microsoft", [nt, rb.key("Windows", [rb.key("CurrentVersion", [uninstall])])])])
    kinds = by_kind(parsed(RegistryParser(), rb.hive(tree, name="\\REGISTRY\\MACHINE\\SOFTWARE"), "SOFTWARE"))
    (task,) = kinds["task_cache"]
    assert (task["task"], task["registered"], task["last_run"]) == (r"\Updater", FT, FT2)
    (profile,) = kinds["network_profile"]
    assert (profile["profile_name"], profile["category"], profile["first_connected"]) == (
        "CoffeeShop", "public", "2022-03-02T15:09:30.000")
    assert [(e["name"], e["command"]) for e in kinds["autorun"]] == [("Shell", "explorer.exe, evil.exe")]
    (program,) = kinds["installed_program"]
    assert (program["program"], program["publisher"], program["install_date"]) == ("AnyDesk", "philandro", "20220302")


def test_sam_users_and_amcache_files():
    f = bytearray(0x50)
    struct.pack_into("<Q", f, 0x08, FT)
    struct.pack_into("<Q", f, 0x18, FT2)
    struct.pack_into("<I", f, 0x30, 1001)
    struct.pack_into("<H", f, 0x38, 0x0011)    # ACB flags: disabled, normal account
    struct.pack_into("<HH", f, 0x40, 2, 9)
    name = "bob".encode("utf-16-le")
    v = bytearray(0xCC + 0x10 + len(name))
    struct.pack_into("<II", v, 0x0C, 0x10, len(name))
    v[0xCC + 0x10:] = name
    sam = rb.key("ROOT", [rb.key("SAM", [rb.key("Domains", [rb.key("Account", [rb.key("Users", [
        rb.key("000003E9", values=[rb.binary("F", bytes(f)), rb.binary("V", bytes(v))])])])])])])
    (user,) = by_kind(parsed(RegistryParser(), rb.hive(sam, name="\\SAM"), "SAM"))["sam_user"]
    assert (user["user"], user["rid"], user["logon_count"], user["failed_logons"], user["disabled"],
            user["last_logon"], user["password_set"]) == ("bob", 1001, 9, 2, True, FT, FT2)
    sha = "a" * 40
    amcache = rb.key("ROOT", [rb.key("Root", [rb.key("InventoryApplicationFile", [rb.key("evil.exe|1234", values=[
        rb.sz("LowerCaseLongPath", r"c:\users\bob\evil.exe"), rb.sz("FileId", "0000" + sha), rb.dword("Size", 4096),
        rb.sz("Publisher", "")])])])])
    (file,) = by_kind(parsed(RegistryParser(), rb.hive(amcache), "Amcache.hve"))["amcache_file"]
    assert (file["path"], file["sha1"], file["size"]) == (r"c:\users\bob\evil.exe", sha, 4096)
    assert "publisher" not in file      # an empty value is no value


@pytest.mark.parametrize("kind, fields, code, times", [
    ("shimcache", {"path": r"C:\x\evil.exe", "position": 0, "modified": FT}, "shimcache", [("modified", "modified")]),
    ("bam", {"path": r"\Device\HarddiskVolume3\x.exe", "sid": "S-1-5-21-1", "last_run": FT}, "bam", [("last_run", "executed")]),
    ("amcache_file", {"path": r"c:\x.exe", "sha1": "a" * 40}, "amcache_file", [("last_write", "first_seen")]),
    ("mru", {"list": "runmru", "position": 1, "entry": "cmd"}, "mru", []),
])
def test_interpreted_records_are_typed_events_and_shimcache_is_no_execution(kind, fields, code, times):
    got = normalize.default().apply({"hive": "system", "key": r"\x", "kind": kind, "last_write": FT, **fields}, "registry")
    assert got.event_code == code and [(t.field, t.kind) for t in got.times] == times
    assert got.event_type != "process_executed" or kind != "shimcache"


def test_the_shell_item_names_and_the_path_they_make():
    assert ra.shell_item(MY_COMPUTER[2:])[0] == "My Computer"
    assert ra.shell_item(DRIVE_C[2:])[0] == "C:\\"
    assert ra.shell_item(folder_item("Program Files")[2:])[0] == "Program Files"
    assert ra.join(["My Computer", "C:\\", "Users", "bob"]) == r"C:\Users\bob"
    assert ra.join(["Desktop", "work"]) == r"Desktop\work"
    assert ra.known_folder(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe") == r"System32\cmd.exe"
    assert ra.systemtime(struct.pack("<8H", 2022, 13, 0, 1, 0, 0, 0, 0)) is None
    assert ra.filetime(b"\x00" * 8) is None and ra.filetime(b"\xff" * 8) is None


def test_a_key_named_like_a_meaning_ref_does_not_clash_with_it():
    # "Run#1" beside "Run": the first meaning of Run is <ref of Run>#1, the ref the key Run#1 would take
    current = rb.key("CurrentVersion", [rb.key("Run", values=[rb.sz("Updater", r"C:\up.exe")]),
                                        rb.key("Run#1", values=[rb.sz("x", "y")])])
    tree = rb.key("ROOT", [rb.key("Software", [rb.key("Microsoft", [rb.key("Windows", [current])])])])
    found = records(parsed(RegistryParser(), rb.hive(tree, name=r"\??\C:\Users\bob\ntuser.dat"), "NTUSER.DAT"))
    refs = [r.record_ref for r in found]
    assert len(refs) == len(set(refs))
    assert any(r.fields.get("kind") == "autorun" for r in found)
