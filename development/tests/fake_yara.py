"""A stand-in for yara(1) (tests/test_core_sprint2b_tools.py): ``fake_yara.py SEEN -w -m -g -e -s RULES... INPUT``
prints what yara prints with those flags for each rule file whose text names a string found in INPUT: a rule file
here is ``rule NAME { strings: $a = "TEXT" condition: $a }`` (one rule, one string). What it was started with is
written to SEEN.

``--version`` prints a version line. A rule file holding ``syntax error`` makes it exit with 1, as yara does.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

RULE = re.compile(r'rule\s+(\w+)(?:\s*:\s*([\w ]+))?\s*\{\s*strings:\s*\$(\w+)\s*=\s*"([^"]+)"', re.S)


def main(argv: list[str]) -> int:
    if "--version" in argv:
        print("4.5.0-stand-in")
        return 0
    seen, *args = argv
    paths = [a for a in args if not a.startswith("-")]
    *rules, given = paths
    data = Path(given).read_bytes()
    Path(seen).write_text(json.dumps({"argv": args, "rules": rules, "input": given, "cwd": os.getcwd(),
                                      "env_names": sorted(os.environ)}), encoding="utf-8")
    for rule in rules:
        text = Path(rule).read_text(encoding="utf-8")
        if "syntax error" in text:
            sys.stderr.write(f"{rule}(1): error: syntax error, unexpected identifier\n")
            return 1
        for name, tags, sid, needle in RULE.findall(text):
            at = data.find(needle.encode())
            if at < 0:
                continue
            tag = ",".join(tags.split()) if tags else ""
            print(f'default:{name} [{tag}] [source="{Path(rule).name}"] {given}')
            print(f"0x{at:x}:${sid}: {needle}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
