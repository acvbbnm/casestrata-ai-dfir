"""Evaluates rules for the engine in a process of its own (``core/ingest/ruleguard.py``).

A rule's pattern runs on what an attacker wrote, and Python cannot stop a match that does not end.
When records are read, the worker that parses a stream evaluates the rules, and the engine ends a
worker that takes too long. When the engine itself matches stored events again (``rescan_rules``,
``reinterpret``), it asks this process and ends it when an answer does not come.

It opens no database and reads no evidence: it is given views (what a rule sees of an event) and
answers with the rules each matches.

    standard input   one line of JSON: {"norm": <hash>, "rules": <hash>, "dirs": [<folder>, ...]}
                     then a line for each batch: [<view>, ...]
    standard output  {"ready": true} once the rules are loaded and are the engine's
                     then a line for each batch: [[[<rule uid>, [<field>, ...]], ...], ...]

How it ends: 0 when standard input ends, 2 when the first line cannot be served (no such rules, other
rules than the engine's). Anything else is for the engine to read as a process that died.
"""
from __future__ import annotations

import json
import os
import sys
from typing import BinaryIO

from casestrata.core import normalize
from casestrata.core import rules as rule_engine

EXIT_OK = 0
EXIT_REQUEST = 2

_PACKAGE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # the casestrata folder
# Loads the package from the folder it is given and from nowhere else, as a worker does (core/worker.py).
BOOT = (
    "import importlib.util, sys\n"
    "spec = importlib.util.spec_from_file_location(\n"
    "    'casestrata', sys.argv[1] + '/__init__.py', submodule_search_locations=[sys.argv[1]])\n"
    "package = importlib.util.module_from_spec(spec)\n"
    "sys.modules['casestrata'] = package\n"
    "spec.loader.exec_module(package)\n"
    "from casestrata.core.rules import serve\n"
    "raise SystemExit(serve._entry())\n"
)


def command() -> list[str]:
    """The command line that starts the process: ``-I``, and the package the engine itself runs."""
    return [sys.executable, "-I", "-c", BOOT, _PACKAGE]


def main(stdin: BinaryIO, stdout: BinaryIO) -> int:
    try:
        hello = json.loads(stdin.readline())
        normalizer = normalize.default()
        ruleset = rule_engine.builtin(normalizer, [str(d) for d in hello["dirs"]])
    except (ValueError, KeyError, TypeError, normalize.MappingError, rule_engine.RuleError) as exc:
        print(f"rules: {exc}", file=sys.stderr)
        return EXIT_REQUEST
    if normalizer.norm_hash.hex() != hello.get("norm") or ruleset.sha256.hex() != hello.get("rules"):
        print("rules: the engine names other rules than this process has", file=sys.stderr)
        return EXIT_REQUEST
    stdout.write(b'{"ready":true}\n')
    stdout.flush()
    for line in stdin:
        views = json.loads(line)
        found = [[[uid, list(fields)] for uid, fields in ruleset.explain(view)] for view in views]
        stdout.write(json.dumps(found).encode("ascii") + b"\n")
        stdout.flush()
    return EXIT_OK


def _entry() -> int:
    """What ``BOOT`` calls in the process."""
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    private = os.fdopen(os.dup(1), "wb")       # the answers have descriptor 1 to themselves, as a worker's frames
    os.dup2(2, 1)
    return main(sys.stdin.buffer, private)
