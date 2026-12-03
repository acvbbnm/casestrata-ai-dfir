"""Patch 3-1, what of a system disk is read and what the text parser leaves alone.

    the Linux triage also reads /usr/local/bin, /usr/local/sbin, /var/backups and /var/mail (small, and
      where a tool put by hand, a copy of the password files and local mail are); /var/lib stays outside
    the tree of a Linux system starts at a partition of an image or at the [root] folder of a UAC
      collection, not at the top of any archive or of any collection: a user's tools.zip is read
    the boot partition of a RHEL, Fedora or Alpine system is told as one, its loader's settings are read,
      and what the kernel's build left under /boot is no text whatever follows its name
    of a Windows disk the crash dumps and the keys of OpenSSH are read
    setup information, MOF and XSL files are left alone where the system keeps its own, not everywhere
"""
from __future__ import annotations

import pytest

import disk_build as d
from casestrata.core.accessor import disk, triage
from casestrata.core.parsers import registry
from casestrata.core.parsers.cloud import CloudTrailParser
from casestrata.core.parsers.text import TextParser
from test_core_alpha2_linux import KERNEL, listed

LOG = b"2020-09-19 03:21:46 connection from 194.61.24.102\r\n2020-09-19 03:21:48 logon failed\r\n"
INF = b"[version]\r\nSignature=$chicago$\r\n[DefaultInstall]\r\nUnRegisterOCXs=x\r\n[x]\r\n%11%\\scrobj.dll,NI,http://203.0.113.7/a.sct\r\n"


def chosen(head: bytes, lineage: str):
    return registry.choose(head, registry.stream_name(lineage), lineage=lineage).parser


# --- the Linux triage ----------------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "usr/local/bin/backdoor", "usr/local/sbin/implant", "usr/local/bin/sub/run.sh", "var/backups/shadow.bak",
    "var/backups/passwd.bak", "var/mail/root", "var/mail/www-data"])
def test_the_linux_triage_reads_where_tools_backups_and_mail_are_put(path):
    assert triage.keep_linux(path), path


@pytest.mark.parametrize("path", [
    "usr/local/lib/python3.10/site.py", "usr/local/share/man/man1/x.1", "usr/local/include/x.h", "usr/local/binx/y",
    "usr/bin/ls", "usr/sbin/sshd", "var/lib/dpkg/status", "var/lib/docker/overlay2/x/diff/bin/sh", "var/mailer/x",
    "var/backupsx/y"])
def test_the_linux_triage_still_leaves_the_rest_of_usr_and_var_lib(path):
    assert not triage.keep_linux(path), path


@pytest.mark.parametrize("path", ["xen.sh", "xenon.log", "dtbs_note.txt", "intel-ucode-notes.txt", "modloop-x"])
def test_a_file_someone_put_at_the_root_is_read_whatever_a_boot_partition_calls_its_own(path):
    """The names of what other distributions keep in /boot (the Xen hypervisor, the device trees, the
    microcode) tell a boot partition. A file at the top of a root file system that begins like one of them
    is someone's file: only the kernel's own links there (/vmlinuz, /initrd.img) are left."""
    assert triage.keep_linux(path), path


@pytest.mark.parametrize("path", ["vmlinuz", "vmlinuz.old", "initrd.img", "initrd.img.old", "swapfile"])
def test_the_links_of_the_kernel_at_the_root_are_still_left(path):
    assert not triage.keep_linux(path), path


@pytest.mark.parametrize("names", [
    {"vmlinuz-lts", "initramfs-lts", "system.map-lts", "config-lts", "modloop-lts", "extlinux.conf", "ldlinux.sys",
     "ldlinux.c32", "libutil.c32", "menu.c32", "boot", "dtbs-lts"},                                   # Alpine
    {"vmlinuz-5.14.0-70.el9.x86_64", "initramfs-5.14.0-70.el9.x86_64.img", "system.map-5.14.0-70.el9.x86_64",
     "config-5.14.0-70.el9.x86_64", "symvers-5.14.0-70.el9.x86_64.gz", "loader", "grub2", "efi", "lost+found",
     ".vmlinuz-5.14.0-70.el9.x86_64.hmac"},                                                            # RHEL 9
    {"vmlinuz-linux", "initramfs-linux.img", "intel-ucode.img", "amd-ucode.img", "grub", "lost+found"},  # Arch
    {"vmlinuz-5.10.0-8-amd64", "initrd.img-5.10.0-8-amd64", "xen-4.14-amd64.gz", "xen-4.14-amd64.config", "grub"},
])
def test_the_boot_partition_of_other_distributions_is_told_as_one(names):
    assert triage.linux_disk(names) == "boot"


def test_a_volume_with_a_kernel_and_someones_files_is_still_no_boot_partition():
    assert triage.linux_disk({"vmlinuz-lts", "extlinux.conf", "music"}) is None
    assert triage.linux_disk({"extlinux.conf", "dtbs"}) is None           # no kernel


@pytest.mark.parametrize("path", ["loader/entries/8a1c-5.14.0-70.el9.x86_64.conf", "extlinux.conf", "grub2/grub.cfg",
                                  "extlinux/extlinux.conf", "loader/loader.conf"])
def test_the_loader_settings_of_a_boot_partition_are_read(path):
    assert triage.keep_linux(path, boot=True), path
    assert triage.keep_linux("boot/" + path), path                        # and of /boot of a root file system


@pytest.mark.parametrize("path", ["vmlinuz-lts", "initramfs-lts", "system.map-lts", "config-lts", "modloop-lts",
                                  "loader/entries/readme.txt", "loader/entries/sub/x.conf", "ldlinux.c32",
                                  "intel-ucode.img", "dtbs-lts/x.dtb"])
def test_the_rest_of_a_boot_partition_is_still_left(path):
    assert not triage.keep_linux(path, boot=True), path
    assert not triage.keep_linux("boot/" + path), path


def test_an_alpine_boot_partition_gives_its_loader_settings_alone():
    boot = d.ext4({"vmlinuz-lts": b"\x1f\x8b" + bytes(500), "System.map-lts": b"ffffffff81000000 T _text\n" * 40,
                   "config-lts": b"CONFIG_64BIT=y\n" * 40, "modloop-lts": b"hsqs" + bytes(300),
                   "extlinux.conf": b"LABEL lts\n  LINUX vmlinuz-lts\n  APPEND root=/dev/sda3\n",
                   "ldlinux.c32": b"\x7fELF" + bytes(100)})
    files, rest = listed(d.mbr(boot))
    assert files == ["p1/extlinux.conf"]
    (note,) = [r for r in rest if isinstance(r, disk.Note) and r.reason == triage.SKIPPED]
    assert note.detail.startswith("p1: 5 of 6 files")


# --- the Windows triage --------------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "Windows/MEMORY.DMP", "Windows/Minidump/091920-8203-01.dmp", "ProgramData/ssh/sshd_config",
    "ProgramData/ssh/administrators_authorized_keys", "ProgramData/ssh/logs/sshd.log", "ProgramData/ssh/ssh_host_rsa_key.pub"])
def test_the_crash_dumps_and_the_ssh_folder_of_a_windows_disk_are_read(path):
    assert triage.keep(path) is True, path


@pytest.mark.parametrize("path", ["Windows/memory.dmp.old/x", "Windows/explorer.exe", "ProgramData/sshx/y.dat",
                                  "Windows/MinidumpX/a.dmp", "pagefile.sys", "hiberfil.sys"])
def test_what_is_beside_them_is_still_left(path):
    assert triage.keep(path) is False, path


# --- the text parser: where the tree of a system starts ------------------------------------------------

@pytest.mark.parametrize("lineage", [
    "root:kape/C/Users/kim/Downloads/tools.zip!lib/notes.txt", "root:kape/C/Users/kim/Downloads/tools.zip!usr/share/readme.txt",
    "root:kape/web.dd!p1/tmp/kit.tar.gz!lib/run.log", "root:kape/web.dd!p1/home/kim/www.tgz!var/cache/sess.log",
    "root:uac/web01.tar.gz!lib/app.log", "root:logs/lib/app.log", "root:logs/usr/share/app/app.log",
    "root:logs/var/cache/app.log", "root:webroot/config-1.2.3.php", "root:kape/C/Users/kim/pack.zip!config-1.2.3.txt",
    "root:kape/web.dd!p1/home/kim.lee/p2/lib/notes.log", "root:kape/C/Users/kim/site.backup/p1/lib/notes.log"])
def test_a_folder_of_an_archive_or_of_a_collection_called_like_a_system_folder_is_read(lineage):
    assert not TextParser().not_for(registry.path_of(lineage)), lineage
    parser = chosen(LOG, lineage)
    assert parser is not None and parser.name == "text"


@pytest.mark.parametrize("lineage", [
    "root:kape/web.dd!p1/lib/modules/3.13.0/modules.dep", "root:kape/Webserver.E01!p2/usr/share/doc/bash/README",
    "root:kape/disk.vmdk!p1/var/cache/apt/sources.txt", "root:kape/disk.raw!p3/usr/include/stdio.h",
    "root:kape/disk.001!p1/lib64/x.conf", "root:kape/web.vhdx!p1/usr/lib/python3/os.py",
    "root:uac/web01.tar.gz![root]/lib/udev/rules.d/60-x.rules", "root:uac/web01/[root]/usr/share/doc/readme",
    f"root:kape/web.dd!p1/boot/System.map-{KERNEL}", f"root:kape/web.dd!p1/config-{KERNEL}",
    "root:uac/web01/[root]/boot/config-5.14.0-70.el9.x86_64"])
def test_the_tree_of_a_system_starts_at_a_partition_or_at_the_root_folder_of_a_uac_collection(lineage):
    assert TextParser().not_for(registry.path_of(lineage)), lineage
    assert chosen(LOG, lineage) is None


def test_the_text_parser_knows_an_image_by_the_names_the_disk_reader_does():
    assert TextParser.IMAGES == disk.NAMES            # a copy: a parser imports nothing of the accessor


@pytest.mark.parametrize("lineage", [
    "root:kape/alpine.dd!p3/boot/System.map-lts", "root:kape/alpine.dd!p3/boot/config-virt",
    "root:kape/alpine.dd!p3/boot/config-lts", "root:uac/web01/[root]/boot/System.map-linux",
    "root:kape/arch.dd!p2/boot/abi-lts"])
def test_what_a_kernel_build_left_under_boot_is_no_text_whatever_follows_its_name(lineage):
    assert TextParser().not_for(registry.path_of(lineage)), lineage


@pytest.mark.parametrize("lineage", [
    "root:kape/alpine.dd!p3/config-backup.txt", "root:kape/alpine.dd!p3/boot/grub/config-notes.txt",
    "root:kape/alpine.dd!p3/home/kim/boot/config-lts", "root:kape/alpine.dd!p3/boot/extlinux.conf",
    "root:kape/alpine.dd!p3/config-lts"])           # at the root of a partition a name needs the kernel's version
def test_a_name_that_only_looks_like_a_kernels_file_is_read(lineage):
    assert not TextParser().not_for(registry.path_of(lineage)), lineage


# --- the text parser: setup information, MOF and XSL ---------------------------------------------------

@pytest.mark.parametrize("lineage", [
    "root:kape/C/Users/kim/AppData/Local/Temp/cmstp.inf", "root:kape/E01!p2/Users/Public/evil.xsl",
    "root:kape/E01!p2/Windows/Temp/persist.mof", "root:kape/E01!p2/ProgramData/x/setup.inf",
    "root:kape/E01!p2/Temp/a.XSL", "root:kape/tools/driver.inf", "root:kape/E01!p2/Windows/Tasks/x.inf"])
def test_a_setup_a_mof_and_an_xsl_file_someone_put_somewhere_is_read(lineage):
    assert TextParser().sniff(INF, registry.stream_name(lineage)) > 0
    parser = chosen(INF, lineage)
    assert parser is not None and parser.name == "text", lineage


@pytest.mark.parametrize("lineage", [
    "root:kape/E01!p2/Windows/INF/netrtl64.inf", "root:kape/C/Windows/inf/usbstor.INF",
    "root:kape/E01!p2/Windows/System32/DriverStore/FileRepository/net1ic64.inf_amd64_x/net1ic64.inf",
    "root:kape/E01!p2/Windows/System32/wbem/cimwin32.mof", "root:kape/E01!p2/Windows/SysWOW64/wbem/en-US/x.mof",
    "root:kape/E01!p2/Windows/System32/wbem/xsl-mappings.xsl", "root:kape/E01!p2/Windows/Microsoft.NET/Framework64/v4.0.30319/x.mof",
    "root:kape/E01!p2/Windows/WinSxS/amd64_x/netrtl64.inf"])
def test_the_systems_own_setup_mof_and_xsl_files_are_still_no_logs(lineage):
    assert chosen(INF, lineage) is None, lineage


def test_the_cloudtrail_parser_says_it_reads_copies_apart():
    """Its version went up with what it reads (a copy of an event is one issue, not a second event):
    a file read before is told from one read now."""
    assert CloudTrailParser.version == "2"
