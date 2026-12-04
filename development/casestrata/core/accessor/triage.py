"""What of a system disk is read (the alpha test of 2026-12-01; decision record 004 says an image's files
are read as a collection's are).

The image of a Windows system disk holds well over a hundred thousand files, most of them the system
itself: the component store, the packaged apps, every library and language file. A triage collection
(KAPE's ``!SANS_Triage``) takes a few hundred. ``keep`` says of a path below the root of such a disk
whether it is in the scope that is read:

    the file system's own files ($MFT, $LogFile, $UsnJrnl, the recycle bin)
    what a triage tool takes of Windows: event logs, the hives (SAM, SECURITY, SOFTWARE, SYSTEM,
      DEFAULT, their logs and backups), Prefetch, AppCompat, SRUM, tasks, the WMI repository, the log
      folders, NTDS and SYSVOL of a domain controller, Windows\\Temp, the profiles of the services
    of ProgramData: Defender, error reports, the search index, the start-up folder, remote access tools,
      and programs or scripts put right into it
    of a profile (a user's, a service's): the hives, recent files, browser profiles, and what was put
      on the desktop, downloaded or run from a temporary folder. Not: caches and packaged apps, the
      programs the system keeps in a profile (OneDrive), what the shell keeps of its looks, and
      below AppData (outside Temp) the pictures, fonts and translations of programs
    every folder at the root that is not the system's (C:\\FileShare, C:\\Temp, C:\\inetpub): data and
      tools live there

The boot and the recovery partition beside the C: drive are the system's too: of them the store of the
loader's settings (BCD, a hive) is read and nothing else.

What is outside is the system as it was installed. It is still named in ``$MFT`` (every file of the
disk is a row there); its content is not read, and how many files that was is said (``SKIPPED``).
The second pass of 2026-12-02 is from the two images of the case of the alpha test: read with the
first scope they still gave 5,500 files, two thirds of them a program in the profiles.

A Linux system disk has a scope of its own (``linux_disk``, ``keep_linux``, further down).
"""
from __future__ import annotations

SKIPPED = "skipped_os_triage"

SYSTEM_ROOT = ("windows", "users")            # a disk whose root has both is a system disk
# a partition whose root has nothing but these (and the file system's own files) is the boot or the
# recovery partition of a system disk
BOOT_ROOT = frozenset({"boot", "recovery", "efi", "bootmgr", "bootmgr.efi", "bootnxt", "bootsect.bak",
                       "system volume information"})
BOOT_MARKS = ("boot", "recovery", "efi")
BCD = ("boot/bcd", "efi/microsoft/boot/bcd")  # the loader's settings: a hive (and its logs)
NOT_READ_ROOTS = ("system volume information", "recovery", "boot", "msocache", "config.msi", "$windows.~bt",
                  "$windows.~ws", "windows.old", "$sysreset", "efi")
NOT_READ_FILES = ("pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr", "bootnxt", "bootsect.bak")
WINDOWS = (
    "system32/winevt/logs/", "prefetch/", "appcompat/", "system32/sru/", "system32/tasks/",
    "tasks/", "system32/logfiles/", "system32/wbem/repository/", "system32/drivers/etc/", "system32/dhcp/",
    "system32/dns/", "system32/grouppolicy/", "ntds/", "sysvol/", "temp/", "debug/", "panther/",
    "system32/wdi/logfiles/", "system32/bits", "pla/",
    "minidump/",                # the small dumps of a crash (patch 3-1); the full one is Windows\MEMORY.DMP
)
MEMORY_DUMP = "memory.dmp"
CONFIG = "system32/config/"
HIVES = ("sam", "security", "software", "system", "default")
HIVE_ENDS = ("", ".log", ".log1", ".log2")
PROFILES = ("serviceprofiles/", CONFIG + "systemprofile/")     # profiles below Windows: read as a user's
PROGRAMDATA = (
    "microsoft/windows defender/support/", "microsoft/windows defender/scans/history/",
    "microsoft/windows defender/quarantine/", "microsoft/windows/wer/", "microsoft/search/data/",
    "microsoft/network/downloader/", "microsoft/windows/start menu/programs/startup/", "microsoft/windows/powershell/",
    "microsoft/diagnosis/eventtranscript/",
    "ssh/",                     # OpenSSH for Windows: its settings, the administrators' keys, its logs (patch 3-1)
)
REMOTE_TOOLS = ("teamviewer", "anydesk", "screenconnect", "connectwise", "splashtop", "logmein", "atera", "rustdesk",
                "ammyy", "radmin", "vnc", "ultravnc", "tightvnc", "realvnc", "dameware", "bomgar", "supremo", "ngrok")
NOT_OF_A_PROFILE = (
    "/appdata/local/packages/", "/appdata/local/microsoft/windowsapps/", "/appdata/local/microsoft/windows/inetcache/",
    "/appdata/local/microsoft/windows/temporary internet files/", "/node_modules/", "/site-packages/",
    # what the shell keeps of its looks, and caches no one reads a trace from
    "/appdata/local/microsoft/windows/winx/", "/appdata/local/microsoft/windows/caches/",
    "/appdata/local/microsoft/windows/safety/", "/appdata/local/microsoft/windows/powershell/commandanalysis/",
    "/appdata/local/microsoft/media player/", "/appdata/local/fontcache/",
    "/appdata/local/microsoft/teams/current/", "/appdata/local/microsoft/teams/previous/",
    "/appdata/local/microsoft/teams/stage/",
)
ONEDRIVE = "/appdata/local/microsoft/onedrive/"        # the program itself is in the profile, a thousand files
OF_ONEDRIVE = (ONEDRIVE + "logs/", ONEDRIVE + "settings/", ONEDRIVE + "setup/logs/")
TEMP = "/appdata/local/temp/"
# Below AppData, outside Temp: what a program brought of its looks and its languages
RESOURCES = (".png", ".svg", ".gif", ".ico", ".bmp", ".cur", ".ttf", ".otf", ".woff", ".woff2", ".qml", ".qmltypes",
             ".qmlc", ".mui", ".adml", ".admx", ".css", ".map", ".wpl", ".xbf", ".pri", ".nls", ".cat", ".manifest",
             ".winmd", ".wav", ".mp3")
# In a profile, wherever: the settings of a folder's looks, the transaction files beside a hive (its
# .LOG files are read with it; these no triage takes and nothing reads), the cache of the fonts
NOT_NAMES = ("desktop.ini",)
NOT_ENDS = (".regtrans-ms", ".blf")
NOT_STARTS = ("~fontcache-",)
BROWSERS = ("/user data/", "/firefox/", "/mozilla/", "/opera", "/brave")
BROWSER_CACHES = ("/cache/", "/code cache/", "/gpucache/", "/service worker/", "/cache2/", "/shadercache/", "/crashpad/")
PROGRAMS = (".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
            ".wsf", ".hta", ".jar", ".py", ".lnk")


# --- Linux (the second alpha test, 2026-12-02) ----------------------------------------------------------
# The image of a Linux server: of its boot partition every file was read, and the kernel's symbol table,
# its ABI list and its build settings came in as 105,500 lines of text. A Linux system disk is read as a
# triage tool reads one: what happened on it and what was put on it, not the system as it was installed.

LINUX_ROOT = ("etc", "var")                      # a root with both, and usr or bin, is that of a Linux system
LINUX_PROGRAMS = ("usr", "bin")
# what the kernel's build leaves in /boot, by the start of its name
KERNEL_FILES = ("vmlinuz", "vmlinux", "initrd", "initramfs", "system.map", "abi-", "config-", "memtest", "symvers",
                "retpoline-")
# What tells a boot partition beside those, by the start of its name (patch 3-1): the processor's microcode
# (Arch, Alpine), Alpine's modules image, the device trees of an ARM board, the Xen hypervisor. Of a boot
# partition only: at the top of a root file system a file that begins like one of these (xen.sh,
# dtbs_note.txt) is someone's file, and only the kernel's own links there (/vmlinuz, /initrd.img) are left.
BOOT_FILES = KERNEL_FILES + ("intel-ucode", "amd-ucode", "modloop-", "dtbs", "xen")
LINUX_LOADER = ("grub/grub.cfg", "grub2/grub.cfg", "grub/menu.lst", "extlinux/extlinux.conf", "loader/loader.conf",
                "extlinux.conf")                        # Alpine keeps it in /boot itself
LOADER_ENTRIES = "loader/entries/"                      # RHEL, Fedora: one .conf for each kernel that boots
LINUX_BOOT_NAMES = frozenset({"grub", "grub2", "efi", "extlinux", "loader", "lost+found", "extlinux.conf",
                              "ldlinux.sys", "boot"})   # Alpine: /boot/boot is a link to /boot
BOOT_MODULES = (".c32",)                                # what syslinux puts beside its settings
# folders of the root that are the system's: of them only what is named below is read
LINUX_SYSTEM = frozenset({"usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "boot", "var", "proc", "sys", "dev",
                          "run", "snap", "lost+found"})
# of /var: the logs, the web root, the scheduled jobs, the temporary folder, and (patch 3-1) the copies of the
# password files and the local mail. /var/lib is the package manager's and the databases': --full-disk. Of it
# only Docker's folder of each container (patch 9-1): its log (json-file) and its settings, what the containers
# facet (lin.containers) looks for; the Kubernetes logs (/var/log/pods, /var/log/containers) are below log/
LINUX_VAR = ("log/", "www/", "spool/cron/", "spool/at/", "spool/anacron/", "tmp/", "backups/", "mail/",
             "lib/docker/containers/")
# of /usr: where a program put by hand goes (patch 3-1); small on a server, and where a planted tool is
LINUX_USR = ("local/bin/", "local/sbin/")
# in a home, /opt or /srv: what a program fetched or built for itself, by the thousand
LINUX_CACHES = ("/.cache/", "/node_modules/", "/site-packages/", "/dist-packages/", "/__pycache__/", "/.npm/",
                "/.cargo/registry/", "/.m2/repository/")
LINUX_NOT_READ_FILES = ("swapfile", "swap.img")


def linux_disk(top_names: set[str]) -> str | None:
    """What a root with these names (lower case) is of a Linux system: ``"root"`` (its root file system),
    ``"boot"`` (the partition of the kernel and the loader beside it), or None for any other volume."""
    if all(name in top_names for name in LINUX_ROOT) and any(name in top_names for name in LINUX_PROGRAMS):
        return "root"
    named = {name for name in top_names if name not in (".", "..")}
    kernel = any(name.startswith(("vmlinuz", "vmlinux")) for name in named)
    of_boot = all(name in LINUX_BOOT_NAMES or name.startswith(BOOT_FILES) or name.startswith(".")
                  or name.endswith(BOOT_MODULES) for name in named)
    return "boot" if kernel and of_boot else None


def _loader(path: str) -> bool:
    """Whether ``path`` (below /boot, lower case) is a file of the loader's settings."""
    if path in LINUX_LOADER:
        return True
    entry = path[len(LOADER_ENTRIES):] if path.startswith(LOADER_ENTRIES) else ""
    return bool(entry) and "/" not in entry and entry.endswith(".conf")


def keep_linux(path: str, boot: bool = False) -> bool:
    """Whether the file at ``path`` (below the root of a Linux system disk, ``/`` between the names) is read.
    With ``boot`` the root is that of the boot partition: the loader's settings alone.

    Read: the logs (/var/log), the settings (/etc), the homes (/home, /root), the web root (/var/www), the
    scheduled jobs (/var/spool/cron, at, anacron), the temporary folders (/tmp, /var/tmp), /opt and /srv,
    what was put by hand (/usr/local/bin, /usr/local/sbin), the copies of the password files (/var/backups),
    the local mail (/var/mail), the folders of Docker's containers (/var/lib/docker/containers), the loader's
    settings, and every folder at the root that is not the system's.
    Not read: the programs and libraries (/usr, /bin, /sbin, /lib), the kernel and what its build left in
    /boot, the caches (/var/cache), the rest of /var/lib (the package manager's files, the images' layers) and
    what is no file of the disk (/proc, /sys, /dev, /run)."""
    low = path.lower().replace("\\", "/").lstrip("/")
    if boot:
        return _loader(low)
    top, slash, rest = low.partition("/")
    if not slash:                                   # a file at the root: someone put it there
        return top not in LINUX_NOT_READ_FILES and not top.startswith(KERNEL_FILES)
    if top == "boot":
        return _loader(rest)
    if top == "var":
        return rest.startswith(LINUX_VAR)
    if top == "usr":
        return rest.startswith(LINUX_USR)
    if top in LINUX_SYSTEM:
        return False
    if top == "etc":
        return True
    # a home, /tmp, /opt, /srv, a folder of the root that is not the system's (data and tools live there)
    return not any(part in "/" + rest for part in LINUX_CACHES)


def system_disk(top_names: set[str]) -> bool:
    """Whether a root with these names (lower case) is that of a Windows system disk: of its C: drive,
    or of the boot or the recovery partition beside it."""
    if all(name in top_names for name in SYSTEM_ROOT):
        return True
    named = {name for name in top_names if not name.startswith("$") and name != "."}    # "." is the root itself
    return bool(named) and named <= BOOT_ROOT and any(mark in named for mark in BOOT_MARKS)


def _remote_tool(path: str) -> bool:
    return any(tool in part for part in path.split("/")[:-1] for tool in REMOTE_TOOLS)


def _of_a_profile(below: str) -> bool:
    """Whether a file of a profile is read: ``below`` is its path in lower case, from a ``/`` on."""
    name = below.rsplit("/", 1)[-1]
    if name in NOT_NAMES or name.endswith(NOT_ENDS) or name.startswith(NOT_STARTS):
        return False
    if any(part in below for part in NOT_OF_A_PROFILE):
        return False
    if ONEDRIVE in below:
        return any(part in below for part in OF_ONEDRIVE)
    if "/appdata/" in below and TEMP not in below and name.endswith(RESOURCES):
        return False
    # a browser's cache is the pages it fetched, by the thousand; its history and its cookies are beside it
    return not (any(b in below for b in BROWSERS) and any(c in below for c in BROWSER_CACHES))


def keep(path: str) -> bool:
    """Whether the file at ``path`` (below the root of a system disk, ``/`` between the names) is read."""
    low = path.lower().replace("\\", "/").lstrip("/")
    top, slash, rest = low.partition("/")
    if top.startswith("$") and top not in NOT_READ_ROOTS:
        return True                                   # the file system's own files, the recycle bin
    if not slash:
        return top.split(":", 1)[0] not in NOT_READ_FILES     # a file at the root: someone put it there
    if top in NOT_READ_ROOTS:
        return any(low == bcd or (low.startswith(bcd + ".") and low.endswith(HIVE_ENDS[1:])) for bcd in BCD)
    if top == "windows":
        if rest.startswith(PROFILES):
            return _of_a_profile("/" + rest)
        if rest.startswith(CONFIG):
            inner = rest[len(CONFIG):]
            if inner.startswith("regback/"):
                return True
            base, dot, end = inner.partition(".")
            return "/" not in inner and base in HIVES and dot + end in HIVE_ENDS
        if rest.startswith(WINDOWS):
            return True
        if rest.startswith("inf/setupapi") and rest.endswith(".log"):
            return True
        if rest == MEMORY_DUMP:
            return True                                                   # the memory of the machine as it crashed
        return "/" not in rest and rest.endswith((".log", ".txt"))        # Windows\setupact.log, WindowsUpdate.log
    if top in ("program files", "program files (x86)"):
        return _remote_tool(rest)
    if top == "programdata":
        if rest.startswith(PROGRAMDATA) or _remote_tool(rest):
            return True
        # a program or a script put into ProgramData itself, or one folder down
        return rest.count("/") <= 1 and rest.endswith(PROGRAMS)
    if top == "users":
        return _of_a_profile("/" + rest)
    return True                                       # a folder of the root that is not the system's
