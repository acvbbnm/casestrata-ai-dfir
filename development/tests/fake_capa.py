"""A stand-in for capa (tests/test_core_sprint3_tools.py): ``fake_capa.py SEEN -j INPUT`` prints capa's JSON result
document for INPUT (its SHA-256 in meta.sample): two rules that matched, one with ATT&CK and MBC, and a library rule
(``lib``), and writes what it was started with to SEEN. ``--version`` prints a version line.

``capa_mode.txt`` beside SEEN says more: ``none`` no rule matched; ``fail`` exits 14 as capa does on a file it does
not read.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if argv == ["--version"]:
        print("capa v7.4.0")
        return 0
    seen, *args = argv
    Path(seen).write_text(json.dumps({"argv": args, "cwd": os.getcwd(), "env_names": sorted(os.environ)}),
                          encoding="utf-8")
    assert args[0] == "-j", args
    given = Path(args[-1])
    mode_file = Path(seen).with_name("capa_mode.txt")
    mode = mode_file.read_text(encoding="utf-8").strip() if mode_file.exists() else ""
    if mode == "fail":
        sys.stderr.write("ERROR: Input file does not appear to be a supported file.\n")
        return 14
    rules = {} if mode == "none" else {
        "inject thread": {"meta": {"name": "inject thread", "namespace": "host-interaction/process/inject",
                                   "attack": [{"parts": ["Defense Evasion", "Process Injection"],
                                               "tactic": "Defense Evasion", "technique": "Process Injection",
                                               "subtechnique": "", "id": "T1055"}],
                                   "mbc": [{"parts": ["Defense Evasion", "Process Injection"],
                                            "objective": "Defense Evasion", "behavior": "Process Injection",
                                            "method": "", "id": "E1055"}],
                                   "scopes": {"static": "function", "dynamic": "unsupported"}},
                          "source": "rule: ...", "matches": [[{"type": "absolute", "value": 4096}, {}],
                                                              [{"type": "absolute", "value": 8192}, {}]]},
        "contain loop": {"meta": {"name": "contain loop", "namespace": "internal/limitation", "lib": True},
                         "source": "", "matches": [[{"type": "absolute", "value": 1}, {}]]},
        "receive data": {"meta": {"name": "receive data", "namespace": "communication", "attack": [], "mbc": []},
                         "source": "", "matches": [[{"type": "absolute", "value": 12288}, {}]]},
    }
    digest = hashlib.sha256(given.read_bytes()).hexdigest()
    print(json.dumps({"meta": {"version": "7.4.0", "sample": {"sha256": digest, "path": str(given)},
                               "analysis": {"format": "pe", "arch": "amd64", "os": "windows"}},
                      "rules": rules}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
