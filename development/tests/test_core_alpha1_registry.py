"""The first alpha test with a real case (2026-12-01), registry hives: the SYSTEM (12 MB) and SOFTWARE
(44 to 65 MB) hives of two real machines all ended in ``time_limit``, and with them went the host
names, the time zones, the services, ShimCache and the Run keys.

Every key of a hive was a record, read in Python one by one: hundreds of thousands of them in a real
SOFTWARE hive, of which the investigation reads a few thousand. A SYSTEM or SOFTWARE hive is now read
where its meaning is (the subtrees the interpreter reads, ``registry_artifacts.SCOPES``); the whole
hive key by key is something asked for (``CASESTRATA_REGISTRY_FULL=1``). And a parser whose records
are many for its bytes has the time they take.
"""
from __future__ import annotations

import struct

import pytest

import reg_build as rb
from casestrata.core.ingest import supervisor
from casestrata.core.parsers import ParseIssue
from casestrata.core.parsers import registry_artifacts
from casestrata.core.parsers.windows_registry import FULL, RegistryParser
from test_core_registry_artifacts import FT, by_kind, system_hive
from test_core_registry_more import ntuser, software, system
from test_core_windows import parsed, records, system_tree

SOFTWARE = "\\REGISTRY\\MACHINE\\SOFTWARE"


def keys(found) -> list[str]:
    return [r.fields["key"] for r in records(found) if r.fields["kind"] == "key"]


def meanings(found) -> list[tuple]:
    return sorted((r.fields["kind"], r.fields["key"], repr(sorted((k, repr(v)) for k, v in r.fields.items())))
                  for r in records(found) if r.fields["kind"] != "key")


def notes(found) -> dict[str, ParseIssue]:
    return {i.reason: i for i in found if isinstance(i, ParseIssue)}


def big_software(classes: int = 300) -> bytes:
    """A SOFTWARE hive as a real one is: a few keys the investigation reads, and a great many it does not."""
    tree = rb.key("ROOT", [
        rb.key("Classes", [rb.key("CLSID", [rb.key(f"{{{n:08x}-0000-0000-0000-000000000000}}", [
            rb.key("InprocServer32", values=[rb.sz("", f"C:\\Windows\\System32\\lib{n}.dll")])]) for n in range(classes)])]),
        rb.key("Microsoft", [
            rb.key("Windows", [rb.key("CurrentVersion", [
                rb.key("Run", values=[rb.sz("Updater", "C:\\Users\\Public\\coreupdater.exe")]),
                rb.key("Uninstall", [rb.key("7-Zip", values=[rb.sz("DisplayName", "7-Zip 19.00")])]),
                rb.key("SideBySide", [rb.key("Winners", [rb.key(f"x86_assembly_{n}") for n in range(50)])])])]),
            rb.key("Windows NT", [rb.key("CurrentVersion", [
                rb.key("Winlogon", values=[rb.sz("Userinit", "C:\\Windows\\system32\\userinit.exe,")]),
                rb.key("Fonts", values=[rb.sz("Arial", "arial.ttf")])],
                values=[rb.sz("ProductName", "Windows Server 2012 R2"), rb.sz("CurrentBuild", "9600")])])]),
        rb.key("WOW6432Node", [rb.key("Microsoft", [rb.key("Windows", [rb.key("CurrentVersion", [
            rb.key("Run", values=[rb.sz("Old", "C:\\x\\old.exe")])])])])])])
    return rb.hive(tree, name=SOFTWARE)


def test_a_software_hive_is_read_where_its_meaning_is_and_not_key_by_key(monkeypatch):
    monkeypatch.delenv(FULL, raising=False)
    found = parsed(RegistryParser(), big_software(), "SOFTWARE")
    read = keys(found)
    assert not [k for k in read if k.startswith(("\\Classes", "\\Microsoft\\Windows\\CurrentVersion\\SideBySide"))]
    assert "\\Microsoft\\Windows NT\\CurrentVersion\\Fonts" not in read
    assert len(read) < 20                                             # of more than 650 keys
    kinds = by_kind(found)
    assert {(a["name"], a["command"]) for a in kinds["autorun"]} == {
        ("Updater", "C:\\Users\\Public\\coreupdater.exe"), ("Old", "C:\\x\\old.exe"),
        ("Userinit", "C:\\Windows\\system32\\userinit.exe,")}
    assert kinds["installed_program"][0]["program"] == "7-Zip 19.00" and kinds["os_version"][0]["build"] == "9600"
    said = notes(found)["registry_scope"]
    assert said.severity == "info" and not said.lost and FULL in said.sample    # it is said, and how to have the rest


def test_the_whole_hive_key_by_key_is_something_asked_for(monkeypatch):
    monkeypatch.setenv(FULL, "1")
    found = parsed(RegistryParser(), big_software(40), "SOFTWARE")
    read = keys(found)
    assert len([k for k in read if k.startswith("\\Classes\\CLSID\\{")]) == 80
    assert "\\Microsoft\\Windows NT\\CurrentVersion\\Fonts" in read and "registry_scope" not in notes(found)


@pytest.mark.parametrize("hive, name", [(system, "SYSTEM"), (system_hive, "SYSTEM"), (software, "SOFTWARE"),
                                        (big_software, "SOFTWARE")], ids=["system", "system-2", "software", "software-big"])
def test_what_a_hive_means_comes_out_the_same_either_way(monkeypatch, hive, name):
    """Every record the interpreter gives of the whole hive, it gives of the subtrees too: with their
    keys, their references and their fields."""
    monkeypatch.setenv(FULL, "1")
    whole = parsed(RegistryParser(), hive(), name)
    monkeypatch.delenv(FULL)
    scoped = parsed(RegistryParser(), hive(), name)
    assert meanings(scoped) == meanings(whole) and meanings(whole)
    by_ref = {r.record_ref: r.fields for r in records(whole)}
    assert all(by_ref[r.record_ref] == r.fields for r in records(scoped))      # the same record under the same reference
    assert set(keys(scoped)) <= set(keys(whole))


def test_the_time_zone_and_the_name_of_the_machine_are_still_on_a_system_hive(monkeypatch):
    monkeypatch.delenv(FULL, raising=False)
    found = parsed(RegistryParser(), rb.hive(system_tree(zone="Korea Standard Time", name="CITADEL-DC01")), "SYSTEM")
    assert [r.fields["time_zone"] for r in records(found) if r.fields["kind"] == "time_zone"] == ["Korea Standard Time"]
    assert {r.fields.get("host") for r in records(found)} == {"CITADEL-DC01"}
    kinds = by_kind(parsed(RegistryParser(), system_hive(), "SYSTEM"))
    assert kinds["service"] and kinds["shimcache"]


def test_the_shimcache_of_server_2012_r2_is_read(monkeypatch):
    """The domain controller of the real case: the value's first word is 0, not the 0x80 the reader looked
    for, and its entries begin at 0x80 with ``10ts``. It was "format unknown" and gave nothing."""
    monkeypatch.delenv(FULL, raising=False)
    value = bytes(0x80)
    for path in ("SYSVOL\\Windows\\System32\\coreupdater.exe", "SYSVOL\\Windows\\System32\\cmd.exe"):
        name = path.encode("utf-16-le")
        body = struct.pack("<H", len(name)) + name + struct.pack("<H", 0) + bytes(8) + struct.pack("<Q", FT) + bytes(4)
        value += b"10ts" + bytes(4) + struct.pack("<I", len(body)) + body
    tree = rb.key("ROOT", [rb.key("Select", values=[rb.dword("Current", 1)]), rb.key("ControlSet001", [rb.key("Control", [
        rb.key("Session Manager", [rb.key("AppCompatCache", values=[rb.binary("AppCompatCache", value)])])])])])
    found = parsed(RegistryParser(), rb.hive(tree), "SYSTEM")
    assert [(e["path"], e["position"], e["modified"]) for e in by_kind(found)["shimcache"]] == [
        ("SYSVOL\\Windows\\System32\\coreupdater.exe", 0, FT), ("SYSVOL\\Windows\\System32\\cmd.exe", 1, FT)]
    assert "shimcache_format_unknown" not in notes(found)


def test_the_subtrees_named_are_all_there_is_to_interpret():
    """A scope is a path below the hive's root (for SYSTEM, below its current control set), lower case,
    none inside another."""
    for kind, scopes in registry_artifacts.SCOPES.items():
        assert scopes and all(s.startswith("\\") and s == s.lower() and not s.endswith("\\") for s in scopes), kind
        assert not [(a, b) for a in scopes for b in scopes if a != b and b.startswith(a + "\\")], kind


def test_a_users_hive_is_read_whole(monkeypatch):
    monkeypatch.delenv(FULL, raising=False)
    found = parsed(RegistryParser(), ntuser(), "NTUSER.DAT")
    assert "registry_scope" not in notes(found) and "\\" in keys(found)       # from its root


def test_a_parser_of_many_records_in_few_bytes_has_the_time_they_take():
    limits = supervisor.Limits()
    plain = limits.seconds_for(12_845_056, "text")
    assert plain == limits.seconds_for(12_845_056) and plain < 70                # as before: a minute and a little
    assert limits.seconds_for(12_845_056, "registry") >= 300                     # the 67 seconds a real SYSTEM hive had
    assert limits.seconds_for(68_681_728, "registry") >= 600
    assert limits.seconds_for(20_987_904, "ese") >= 300
