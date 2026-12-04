"""A stand-in for 7-Zip (tests/test_core_sprint3_tools.py): ``fake_7z.py SEEN x -y -bd -p -o<FOLDER> INPUT`` extracts
two members into FOLDER as ``7z x`` does (a text file and an executable, under folders), and adds what it was started
with to SEEN (a JSON list). ``--help`` prints 7-Zip's banner.

``7z_mode.txt`` beside SEEN says more: ``password`` extracts the text member, prints 7-Zip's wrong password error and
exits 2; ``junction`` puts a junction to ``outside`` beside SEEN among the members; ``broken`` exits 2 having
extracted nothing; ``long`` adds a member whose path is past 260 characters (a long folder and a long name).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

BANNER = "7-Zip 23.01 (x64) : Copyright (c) 1999-2023 Igor Pavlov : 2023-06-20"
MEMBERS = (("docs/report.txt", b"quarterly numbers, sent to 203.0.113.7\n"),
           ("tools/agent.exe", b"MZ\x90\x00" + bytes(range(256)) * 8))
LONG_FOLDER = "d" * 150
LONG_NAME = "n" * 120 + ".txt"


def main(argv: list[str]) -> int:
    if argv == ["--help"]:
        print(f"\n{BANNER}\n\nUsage: 7z <command> [<switches>...] <archive_name>")
        return 0
    seen, *args = argv
    calls = json.loads(Path(seen).read_text(encoding="utf-8")) if Path(seen).exists() else []
    calls.append({"argv": args, "cwd": os.getcwd(), "env_names": sorted(os.environ)})
    Path(seen).write_text(json.dumps(calls), encoding="utf-8")
    assert args[0] == "x" and "-p" in args, args
    folder = Path(next(a for a in args if a.startswith("-o"))[2:])
    given = Path(args[-1])
    assert given.is_file(), given
    mode_file = Path(seen).with_name("7z_mode.txt")
    mode = mode_file.read_text(encoding="utf-8").strip() if mode_file.exists() else ""
    print(f"\n{BANNER}\n\nExtracting archive: {given}")
    if mode == "broken":
        print("ERROR: Can not open the file as archive")
        return 2
    for name, data in MEMBERS[:1] if mode == "password" else MEMBERS:
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if mode == "password":
        print("ERROR: Wrong password : tools/agent.exe\n\nSub items Errors: 1")
        return 2
    if mode == "long":
        deep = "\\\\?\\" + os.path.abspath(str(folder / LONG_FOLDER))
        os.makedirs(deep, exist_ok=True)
        with open(deep + "\\" + LONG_NAME, "wb") as handle:
            handle.write(b"a member with a long name\n")
    if mode == "junction":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(folder / "docs" / "link"),
                        str(Path(seen).with_name("outside"))], check=True, capture_output=True)
    print("Everything is Ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
