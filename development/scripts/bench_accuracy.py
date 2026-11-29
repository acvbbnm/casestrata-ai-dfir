"""Run the engine layer of the analysis accuracy bench (docs/spec/05_DESIGN_SPEC.md 17.3).

    py -3.13 scripts/bench_accuracy.py [--out report.json]

Builds every case of ``casestrata.core.accuracy.CASES`` in a temporary folder, judges it, and prints
the report. Exits 1 when the gate fails (a wrong ``absent``, or a right one not found).

    py -3.13 scripts/bench_accuracy.py --ai CASE [CASE ...] --key key.json [--out report.json]

The AI layer: scores the case folders an AI worked (the same case run N times) against the answer
key and reports mean and variance of each metric (``casestrata.core.accuracy_ai``). No pass mark.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from casestrata.core import accuracy, accuracy_ai  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="also write the report here as JSON")
    parser.add_argument("--ai", nargs="+", type=Path, help="case folders an AI worked (the AI layer)")
    parser.add_argument("--key", type=Path, help="the answer key of the AI layer")
    args = parser.parse_args(argv)
    if args.ai:
        if not args.key:
            parser.error("--ai needs --key")
        key = accuracy_ai.load_key(args.key)
        body = json.dumps(accuracy_ai.summarize([accuracy_ai.score_run(c, key) for c in args.ai]),
                          ensure_ascii=False, indent=2)
        print(body)
        if args.out:
            args.out.write_text(body, encoding="utf-8")
        return 0
    with tempfile.TemporaryDirectory(prefix="cs-accuracy-") as folder:
        report = accuracy.run(Path(folder))
    body = json.dumps(report.to_json(), ensure_ascii=False, indent=2)
    print(body)
    if args.out:
        args.out.write_text(body, encoding="utf-8")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
