"""The registry kinds of Phase F10 (design spec 6.1.1): the host's identity, remote access and credential
settings, Defender exclusions, more persistence, more execution traces and more user activity; and
Windows 11's Program Compatibility Assistant files. Hives are written here with reg_build."""
import struct

from casestrata.core import normalize
from casestrata.core.parsers import ParseContext
from casestrata.core.parsers.windows_more import PcaParser
from casestrata.core.parsers.windows_registry import RegistryParser
import reg_build as rb
from test_core_registry_artifacts import FT, by_kind, ft, utf16
from test_core_windows import parsed, records

NORM = normalize.default()


def kinds_of(found) -> dict[str, list[dict]]:
    return by_kind(found)


def typed(fields: dict) -> tuple[str | None, str | None]:
    got = NORM.apply(fields, "registry")
    return got.event_type, NORM.evidence_of(got.event_type)


def system() -> bytes:
    rules = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=4444|App=C:\\x\\evil.exe|Name=Evil|"
    tree = rb.key("ROOT", [rb.key("Select", values=[rb.dword("Current", 1)]), rb.key("ControlSet001", [
        rb.key("Control", [
            rb.key("ComputerName", [rb.key("ComputerName", values=[rb.sz("ComputerName", "WS01")])]),
            rb.key("Terminal Server", values=[rb.dword("fDenyTSConnections", 0)]),
            rb.key("SecurityProviders", [rb.key("WDigest", values=[rb.dword("UseLogonCredential", 1)])]),
            rb.key("Lsa", values=[rb.multi_sz("Security Packages", ["kerberos", "msv1_0", "mimilib"]),
                                  rb.multi_sz("Notification Packages", ["scecli", "evilpw"])]),
            rb.key("Session Manager", [rb.key("AppCertDlls", values=[rb.sz("x", "C:\\x\\cert.dll")])]),
            rb.key("Print", [rb.key("Monitors", [rb.key("EvilMon", values=[rb.sz("Driver", "evilmon.dll")])])])]),
        rb.key("Services", [
            rb.key("Tcpip", [rb.key("Parameters", [rb.key("Interfaces", [rb.key("{12345678-1234-1234-1234-123456789abc}", values=[
                rb.sz("DhcpIPAddress", "10.0.0.5"), rb.sz("DhcpServer", "10.0.0.1"), rb.dword("LeaseObtainedTime", 1666430000),
                rb.sz("DhcpDomain", "corp.example")])])])]),
            rb.key("LanmanServer", [rb.key("Shares", values=[rb.multi_sz("loot", ["Path=C:\\loot", "Permissions=0"])])]),
            rb.key("SharedAccess", [rb.key("Parameters", [rb.key("FirewallPolicy", [rb.key("FirewallRules", values=[
                rb.sz("{rule-1}", rules)])])])])])])])
    return rb.hive(tree)


def test_system_gives_the_host_its_name_addresses_and_remote_access_settings():
    kinds = kinds_of(parsed(RegistryParser(), system(), "SYSTEM"))
    (name,) = kinds["computer_name"]
    assert name["name"] == "WS01" and typed(name) == ("host_identity", "configuration")
    (nic,) = kinds["network_interface"]
    assert (nic["ip"], nic["dhcp_server"], nic["lease_obtained"]) == ("10.0.0.5", "10.0.0.1", 1666430000)
    got = NORM.apply(nic, "registry")
    assert got.attrs["interface_ip"] == "10.0.0.5" and [t.kind for t in got.times] == ["first_seen"]
    assert kinds["rdp_setting"][0]["rdp_allowed"] == "true" and kinds["wdigest"][0]["use_logon_credential"] == "1"
    (share,) = kinds["share"]
    assert share["share"] == "loot" and "C:\\loot" in share["definition"]
    autoruns = {(a["name"], a["command"]) for a in kinds["autorun"]}
    assert ("Security Packages", "kerberos, msv1_0, mimilib") in autoruns and ("EvilMon", "evilmon.dll") in autoruns
    assert ("x", "C:\\x\\cert.dll") in autoruns
    (rule,) = kinds["firewall_rule"]
    assert (rule["rule"], rule["action"], rule["port"], rule["app"]) == ("Evil", "Allow", "4444", "C:\\x\\evil.exe")


def software() -> bytes:
    tree = rb.key("ROOT", [rb.key("Microsoft", [
        rb.key("Windows NT", [rb.key("CurrentVersion", values=[rb.sz("ProductName", "Windows 10 Pro"), rb.sz("CurrentBuild", "19045"),
                                                               rb.sz("DisplayVersion", "22H2"), rb.dword("InstallDate", 1666000000)])]),
        rb.key("Windows", [rb.key("CurrentVersion", [rb.key("Authentication", [rb.key("LogonUI", values=[
            rb.sz("LastLoggedOnUser", "CORP\\bob"), rb.sz("LastLoggedOnSAMUser", "CORP\\bob")])]),
            rb.key("Explorer", [rb.key("StartupApproved", [rb.key("Run", values=[rb.binary("Updater", b"\x03" + bytes(3) + ft())])])])])]),
        rb.key("Windows Defender", [rb.key("Exclusions", [rb.key("Paths", values=[rb.dword("C:\\x", 0)])])]),
        rb.key("Active Setup", [rb.key("Installed Components", [rb.key("{evil}", values=[rb.sz("StubPath", "C:\\x\\setup.exe")])])])]),
        rb.key("Policies", [rb.key("Microsoft", [rb.key("Windows Defender", values=[rb.dword("DisableAntiSpyware", 1)])])])])
    return rb.hive(tree, name="\\REGISTRY\\MACHINE\\SOFTWARE")


def test_software_gives_the_windows_release_the_last_user_and_defender_exclusions():
    kinds = kinds_of(parsed(RegistryParser(), software(), "SOFTWARE"))
    (os,) = kinds["os_version"]
    assert (os["product"], os["build"], os["install_time"]) == ("Windows 10 Pro", "19045", 1666000000)
    assert typed(os) == ("os_installed", "configuration")
    assert kinds["last_logged_on"][0]["user"] == "CORP\\bob"
    (exclusion,) = kinds["defender_exclusion"]
    assert (exclusion["list"], exclusion["exclusion"]) == ("paths", "C:\\x") and typed(exclusion) == ("antivirus_changed",
                                                                                                    "configuration")
    assert kinds["defender_setting"][0]["setting"] == "DisableAntiSpyware"
    (approved,) = kinds["startup_approved"]
    assert (approved["name"], approved["enabled"], approved["changed"]) == ("Updater", "false", FT)
    assert any(a["command"] == "C:\\x\\setup.exe" for a in kinds["autorun"])


def ntuser() -> bytes:
    office = "[F00000000][T01D8E5C4D2A3B000][O00000000]*C:\\Users\\bob\\Documents\\invoice.docm"
    tree = rb.key("ROOT", [
        rb.key("Software", [
            rb.key("Microsoft", [
                rb.key("Windows NT", [rb.key("CurrentVersion", [rb.key("AppCompatFlags", [rb.key("Compatibility Assistant", [
                    rb.key("Store", values=[rb.binary("C:\\Users\\bob\\x\\evil.exe", b"SACP")])])])])]),
                rb.key("Windows", [rb.key("CurrentVersion", [
                    rb.key("Search", [rb.key("RecentApps", [rb.key("{11111111-2222-3333-4444-555555555555}", values=[
                        rb.sz("AppId", "evil.exe"), rb.sz("AppPath", "C:\\x\\evil.exe"), rb.dword("LaunchCount", 3),
                        rb.qword("LastAccessedTime", FT)])])]),
                    rb.key("Explorer", [rb.key("MountPoints2", [rb.key("##fs01#loot")])])])]),
                rb.key("Terminal Server Client", [rb.key("Default", values=[rb.sz("MRU0", "10.0.0.20")]),
                                                  rb.key("Servers", [rb.key("10.0.0.20", values=[rb.sz("UsernameHint", "CORP\\admin")])])]),
                rb.key("Office", [rb.key("16.0", [rb.key("Word", [
                    rb.key("File MRU", values=[rb.sz("Item 1", office)]),
                    rb.key("Security", [rb.key("Trusted Documents", [rb.key("TrustRecords", values=[
                        rb.binary("%USERPROFILE%/Documents/invoice.docm", ft() + bytes(12) + b"\xff\xff\xff\x7f")])])])])])])]),
            rb.key("Sysinternals", [rb.key("PsExec", values=[rb.dword("EulaAccepted", 1)])]),
            rb.key("Classes", [rb.key("CLSID", [rb.key("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", [
                rb.key("InprocServer32", values=[rb.sz("", "C:\\x\\hijack.dll")])])])])]),
        rb.key("Network", [rb.key("Z", values=[rb.sz("RemotePath", "\\\\fs01\\loot"), rb.sz("UserName", "CORP\\bob")])])])
    return rb.hive(tree, name="\\??\\C:\\Users\\bob\\ntuser.dat")


def test_ntuser_gives_execution_traces_remote_desktop_servers_drives_and_office_files():
    kinds = kinds_of(parsed(RegistryParser(), ntuser(), "NTUSER.DAT"))
    (store,) = kinds["pca_store"]
    assert store["path"] == "C:\\Users\\bob\\x\\evil.exe" and typed(store) == ("process_executed", "execution")
    (recent,) = kinds["recent_app"]
    assert (recent["path"], recent["run_count"], recent["last_run"]) == ("C:\\x\\evil.exe", 3, FT)
    assert kinds["sysinternals_eula"][0]["tool"] == "PsExec"
    servers = {(r["server"], r.get("user")) for r in kinds["rdp_server"]}
    assert servers == {("10.0.0.20", None), ("10.0.0.20", "CORP\\admin")}
    assert all(typed(r) == ("rdp_client_connect", "network") for r in kinds["rdp_server"])
    assert kinds["mount_point"][0]["mount"] == "##fs01#loot"
    (drive,) = kinds["mapped_drive"]
    assert (drive["letter"], drive["remote"], drive["user"]) == ("Z", "\\\\fs01\\loot", "CORP\\bob")
    (office,) = kinds["office_mru"]
    assert office["entry"] == "C:\\Users\\bob\\Documents\\invoice.docm" and office["opened"] == 0x01D8E5C4D2A3B000
    (trusted,) = kinds["trusted_document"]
    assert (trusted["macros_enabled"], trusted["trusted"]) == ("true", FT)
    (com,) = kinds["com_server"]
    assert com["server"] == "C:\\x\\hijack.dll" and typed(com) == ("com_server_registered", "configuration")


def test_usrclass_gives_muicache_and_the_users_com_servers():
    tree = rb.key("ROOT", [
        rb.key("Local Settings", [rb.key("Software", [rb.key("Microsoft", [rb.key("Windows", [rb.key("Shell", [rb.key("MuiCache", values=[
            rb.sz("C:\\x\\evil.exe.FriendlyAppName", "Evil Tool"), rb.sz("C:\\x\\evil.exe.ApplicationCompany", "Evil Inc")])])])])])]),
        rb.key("CLSID", [rb.key("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", [rb.key("InprocServer32", values=[rb.sz("", "C:\\x\\hijack.dll")])])])])
    kinds = kinds_of(parsed(RegistryParser(), rb.hive(tree, name="\\??\\C:\\Users\\bob\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat"),
                            "UsrClass.dat"))
    (mui,) = kinds["muicache"]
    assert (mui["path"], mui["description"]) == ("C:\\x\\evil.exe", "Evil Tool") and typed(mui) == ("process_executed", "execution")
    assert kinds["com_server"][0]["clsid"] == "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"


def test_the_pca_files_of_windows_11_are_programs_that_ran():
    launch = "C:\\Users\\bob\\x\\evil.exe|2022-10-22 10:11:12.123\r\n".encode("utf-16")
    found = records(parsed(PcaParser(), launch, "PcaAppLaunchDic.txt"))
    assert [(r.fields["path"], r.fields["time"]) for r in found] == [("C:\\Users\\bob\\x\\evil.exe", "2022-10-22T10:11:12.123")]
    got = NORM.apply(found[0].fields, "pca")
    # UTC by the format, not an offset the file wrote: the Timeliner's second basis (design spec 6.4)
    from casestrata.core import timeliner
    (when,) = got.times
    assert (when.format, timeliner.resolve(when.raw, timeliner.TimeContext("original"), when.format).tz_basis) == \
        ("utc", "utc_by_format")
    assert (got.event_type, NORM.evidence_of(got.event_type), got.columns["process_name"]) == ("process_executed", "execution",
                                                                                              "evil.exe")
    general = b"2022-10-22 10:11:12.123|2|%USERPROFILE%\\x\\evil.exe|Evil Tool|Evil Inc|1.0.0|0006abc|0\n"
    (row,) = records(parsed(PcaParser(), general, "PcaGeneralDb0.txt"))
    assert (row.fields["description"], row.fields["vendor"], row.fields["exit_code"]) == ("Evil Tool", "Evil Inc", "0")
    assert PcaParser().line("junk", ParseContext("x", "PcaGeneralDb0.txt", {}), {"log": "pcageneraldb0.txt"}) is None
