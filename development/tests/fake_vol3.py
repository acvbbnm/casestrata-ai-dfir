"""A stand-in for Volatility 3 (tests/test_core_sprint2b_tools.py): ``fake_vol3.py SEEN -q -r json -f INPUT PLUGIN``
prints what ``vol -q -r json -f INPUT PLUGIN`` prints, a JSON list of rows (a tree plugin's children under
``__children``), for the plugins it knows, and adds what it was started with to SEEN (a JSON list).

``-h`` prints a version line. A plugin named in ``vol3_fail.txt`` beside SEEN (comma separated) exits with 1 after
printing an error (the engine passes the program no variables of its own: a file is how a test says it);
``windows.dlllist`` prints rows that are no list (a dict), as a broken renderer would; ``windows.handles`` prints an
empty list.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROWS = {
    "windows.pslist": [
        {"PID": 4, "PPID": 0, "ImageFileName": "System", "Offset(V)": 1, "Threads": 100, "Handles": None,
         "SessionId": None, "Wow64": False, "CreateTime": "2026-11-20T01:00:00+00:00", "ExitTime": None,
         "File output": "Disabled",
         "__children": [{"PID": 4242, "PPID": 4, "ImageFileName": "evil.exe", "Offset(V)": 2, "Threads": 3,
                         "Handles": None, "SessionId": 1, "Wow64": False, "CreateTime": "2026-11-20T02:00:00+00:00",
                         "ExitTime": None, "File output": "Disabled", "__children": []}]}],
    "windows.cmdline": [{"PID": 4242, "Process": "evil.exe", "Args": "evil.exe -connect 198.51.100.9:4444",
                         "__children": []}],
    "windows.netscan": [{"Offset": 3, "Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 49999,
                         "ForeignAddr": "198.51.100.9", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 4242,
                         "Owner": "evil.exe", "Created": "2026-11-20T02:00:05+00:00", "__children": []}],
    "windows.malfind": [{"PID": 4242, "Process": "evil.exe", "Start VPN": 1835008, "End VPN": 1900543, "Tag": "VadS",
                         "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 16, "PrivateMemory": 1,
                         "File output": "Disabled", "Hexdump": "4d 5a", "Disasm": "dec ebp", "__children": []}],
    "windows.svcscan": [{"Offset": 4, "Order": 1, "PID": 4243, "Start": "SERVICE_AUTO_START",
                         "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_OWN_PROCESS", "Name": "evilsvc",
                         "Display": "Evil Service", "Binary": "C:\\Windows\\Temp\\evil.exe", "__children": []}],
    "windows.dlllist": {"not": "a list"},
    "windows.handles": [],                  # a plugin that ended well and found nothing
}


def main(argv: list[str]) -> int:
    if "-h" in argv:
        print("Volatility 3 Framework 0.0.0-stand-in")
        return 0
    seen, *args = argv
    calls = json.loads(Path(seen).read_text(encoding="utf-8")) if Path(seen).exists() else []
    path = Path(args[args.index("-f") + 1])
    plugin = args[-1]
    calls.append({"argv": args, "input": str(path), "size": path.stat().st_size, "plugin": plugin,
                  "cwd": os.getcwd(), "env_names": sorted(os.environ)})
    Path(seen).write_text(json.dumps(calls), encoding="utf-8")
    fail = Path(seen).with_name("vol3_fail.txt")
    if fail.exists() and plugin in fail.read_text(encoding="utf-8").split(","):
        sys.stderr.write(f"Unsatisfied requirement: plugins.{plugin}.kernel\n")
        return 1
    if plugin not in ROWS:
        sys.stderr.write(f"vol: error: invalid choice: '{plugin}'\n")
        return 2
    print(json.dumps(ROWS[plugin]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
