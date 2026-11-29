"""``casestrata``: the command line of the core (docs/spec/04_ARCHITECTURE_API_FUNCTIONS.md 4.4).

    casestrata init CASE                       make a case folder and set its approval passphrase
    casestrata root add CASE PATH --label L    register a folder or file as an evidence root (passphrase)
    casestrata ingest CASE ROOT                ask for a registered root (label or number) to be ingested
    casestrata engine CASE [--once]            run the engine: it does what was asked for
    casestrata jobs CASE [JOB]                 what was asked for and how it went
    casestrata verify-seals CASE [--head MAC]  check the approval chain (passphrase); exit 3 when forged
    casestrata seal-head CASE                  the head of the approval chain, to write down elsewhere

``root add`` and ``ingest`` only put a request into the queue; the engine process does the work,
so it goes on when this command has returned. An error is one line on standard error, the code
first, and the exit code of its kind (design spec 11).

The passphrase is never an argument, an environment variable or a file (design spec 10.1). At a
terminal it is asked with ``getpass``; from a pipe it is the first line of standard input. A person
at this command line who gives it is the human who registers a root: the request carries the ID of
the signed approval.
"""
from __future__ import annotations

import argparse
import codecs
import getpass
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import closing

from casestrata.core import connect, control, decide, digest, seal
from casestrata.core.accessor import roots
from casestrata.core.errors import EXIT_INTEGRITY, EXIT_OK, CaseStrataError
from casestrata.core.ingest import engine
from casestrata.core.store import casedir


def _ask(prompt: str) -> str:
    """The passphrase: ``getpass`` at a terminal, the first line of standard input from a pipe."""
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass(prompt)
    line = sys.stdin.readline() if sys.stdin is not None else ""
    if not line:
        raise CaseStrataError("E_INVALID_PARAMS", "암호구는 터미널이나 표준 입력으로 받습니다")
    return line.rstrip("\r\n")


def _new_passphrase() -> str:
    first = seal.check_passphrase(_ask("approval passphrase (12+ characters): "))
    if sys.stdin is not None and sys.stdin.isatty() and _ask("again: ") != first:
        raise CaseStrataError("E_INVALID_PARAMS", "두 암호구가 다릅니다")
    return first


def _init(args: argparse.Namespace) -> int:
    passphrase = None if args.passphrase_later else _new_passphrase()
    print(casedir.create(args.case, args.case_uid))
    if passphrase is not None:
        with closing(connect.open_analysis(args.case, "viewer")) as analysis, connect.immediate(analysis):
            seal.create_key(analysis, passphrase)
    return EXIT_OK


def _root_add(args: argparse.Namespace) -> int:
    proposal = decide.root_proposal(os.path.abspath(args.path), args.label, query_export=args.query_export)
    with closing(connect.open_analysis(args.case, "viewer")) as analysis:
        key = seal.open_key(analysis, _ask("approval passphrase: "))
        with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
                closing(connect.open_control(args.case)) as conn:
            view = digest.review(evidence, analysis, "evidence_root", args.label, "authorize",
                                 proposal=proposal)["view_digest"]
            _approval, job = decide.register_root(conn, evidence, analysis, key, proposal, view)
    print(job.job_uid)
    return EXIT_OK


def _verify_seals(args: argparse.Namespace) -> int:
    with closing(connect.open_analysis(args.case, "viewer")) as analysis, \
            closing(connect.open_evidence(args.case, "viewer")) as evidence:
        ring = seal.keyring(analysis, _ask("approval passphrase: "))
        found = digest.verify_seals(evidence, analysis, ring, expected_head=args.head)
    for row in found["rows"]:
        print("\t".join([str(row["seq"]), row["approval_uid"], row["target_kind"], row["target_id"], row["decision"],
                         row["status"], row["reason"] or "-"]))
    for item in found["unapproved"]:
        print(f"unapproved\t{item['kind']}\t{item['label']}\t{item['approval_uid']}")
    print(f"head\t{found['head']['seq']}\t{found['head']['mac']}")
    if found["expected_head_found"] is False:
        print("the head written down is not in the chain: rows were cut off the end", file=sys.stderr)
    return EXIT_OK if found["intact"] else EXIT_INTEGRITY


def _export(args: argparse.Namespace) -> int:
    from casestrata.core import case_export
    manifest = case_export.export(args.case, args.out)
    print(f"{args.out}\tgeneration={manifest['generation']}\thead={manifest['chain_head']['seq']}:"
          f"{manifest['chain_head']['mac']}")
    return EXIT_OK


def _verify_export(args: argparse.Namespace) -> int:
    from casestrata.core import case_export
    found = case_export.verify(args.package, expected_head=args.head)
    for problem in found["problems"]:
        print(f"problem\t{problem}")
    head = found["manifest"]["chain_head"]
    print(f"head\t{head['seq']}\t{head['mac']}")
    return EXIT_OK if found["intact"] else EXIT_INTEGRITY


def _seal_head(args: argparse.Namespace) -> int:
    with closing(connect.open_analysis(args.case, "viewer")) as analysis:
        head = seal.head(analysis)
    print(f"{head['seq']}\t{head['mac']}")
    return EXIT_OK


def _migrate(args: argparse.Namespace) -> int:
    """Bring a case made by an earlier version up to this one's schema. The analysis database is
    backed up first; nothing is done to a case already current."""
    from casestrata.core.store import migrate
    done = migrate.migrate(args.case)
    for step in done:
        print(f"{step.database}	{step.from_version}->{step.to_version}" + (f"	backup {step.backup}" if step.backup else ""))
    if not done:
        print("current")
    return EXIT_OK


def _ingest(args: argparse.Namespace) -> int:
    with closing(connect.open_evidence(args.case, "viewer")) as evidence:
        known = roots.list_roots(evidence)
    match = [root for root in known if args.root in (root.label, str(root.root_id))]
    if not match:
        raise CaseStrataError("E_ROOT_NOT_REGISTERED", detail={"root": args.root})
    with closing(connect.open_control(args.case)) as conn:
        job = control.request(conn, "ingest", {"root_id": match[0].root_id}, requested_by="human")
    print(job.job_uid)
    return EXIT_OK


def _engine(args: argparse.Namespace) -> int:
    try:
        ran = engine.Engine(args.case, workers=args.workers).run(once=args.once)
    except (OSError, sqlite3.Error) as exc:  # the engine stopped; the job it was doing has failed with this code
        raise CaseStrataError("E_STORAGE", detail={"error": f"{type(exc).__name__}: {exc}"}) from exc
    except KeyboardInterrupt:  # how an engine is stopped: the next one goes on with what this one was doing
        print("the engine was stopped", file=sys.stderr)
        return EXIT_OK
    if not ran:  # not an error: the case has its engine
        print("another engine is running this case", file=sys.stderr)
    return EXIT_OK


def _jobs(args: argparse.Namespace) -> int:
    with closing(connect.open_control(args.case)) as conn:
        if args.job is None:
            for job in reversed(control.list_jobs(conn, limit=args.limit)):
                print("\t".join([job.job_uid, job.type, job.state, job.stage or "-", job.error_code or "-"]))
            return EXIT_OK
        job = control.get(conn, args.job)
        print(json.dumps({"job_uid": job.job_uid, "type": job.type, "state": job.state, "stage": job.stage,
                          "params": job.params, "result": job.result, "error_code": job.error_code,
                          "error_detail": job.error_detail}, ensure_ascii=False, indent=2))
        for event in control.events(conn, job.job_uid):
            print(f"{event.at}\t{event.level}\t{event.message}")
    return EXIT_OK


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="casestrata", description="CaseStrata")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="make a case folder")
    init.add_argument("case")
    init.add_argument("--case-uid")
    init.add_argument("--passphrase-later", action="store_true",
                      help="set the approval passphrase on the viewer's first screen instead")
    init.set_defaults(run=_init)

    root = commands.add_parser("root", help="evidence roots").add_subparsers(dest="action", required=True)
    add = root.add_parser("add", help="ask for a folder or file to be registered as an evidence root")
    add.add_argument("case")
    add.add_argument("path")
    add.add_argument("--label", required=True)
    add.add_argument("--query-export", action="store_true", help="the files are query results exported from an EDR or SIEM")
    add.set_defaults(run=_root_add)

    ingest = commands.add_parser("ingest", help="ask for a registered root to be ingested")
    ingest.add_argument("case")
    ingest.add_argument("root", help="label or number of the root")
    ingest.set_defaults(run=_ingest)

    run = commands.add_parser("engine", help="run the engine of the case")
    run.add_argument("case")
    run.add_argument("--once", action="store_true", help="stop when the queue is empty")
    run.add_argument("--workers", type=int)
    run.set_defaults(run=_engine)

    jobs = commands.add_parser("jobs", help="what was asked for and how it went")
    jobs.add_argument("case")
    jobs.add_argument("job", nargs="?")
    jobs.add_argument("--limit", type=int, default=20)
    jobs.set_defaults(run=_jobs)

    view = commands.add_parser("viewer", help="serve the viewer's read paths on 127.0.0.1")
    view.add_argument("case")
    view.add_argument("--port", type=int, default=0)
    view.set_defaults(run=_viewer)

    seals = commands.add_parser("verify-seals", help="check the approval chain; exit 3 when a row is forged")
    seals.add_argument("case")
    seals.add_argument("--head", help="the chain head written down earlier (its mac)")
    seals.set_defaults(run=_verify_seals)

    out = commands.add_parser("export", help="write the case package (the three databases and a manifest)")
    out.add_argument("case")
    out.add_argument("out")
    out.set_defaults(run=_export)

    check = commands.add_parser("verify-export", help="check a case package; exit 3 when it does not match")
    check.add_argument("package")
    check.add_argument("--head", help="the chain head written down earlier (its mac)")
    check.set_defaults(run=_verify_export)

    upgrade = commands.add_parser("migrate", help="bring a case made by an earlier version to this schema "
                                                  "(the analysis database is backed up first)")
    upgrade.add_argument("case")
    upgrade.set_defaults(run=_migrate)

    head = commands.add_parser("seal-head", help="the head of the approval chain")
    head.add_argument("case")
    head.set_defaults(run=_seal_head)

    mcp = commands.add_parser("mcp", help="serve the case to an AI over MCP (stdio, or --http on 127.0.0.1)")
    mcp.add_argument("case")
    mcp.add_argument("--http", action="store_true", help="HTTP on its own port with a bearer token made per run")
    mcp.add_argument("--port", type=int, default=0)
    mcp.add_argument("--no-viewer", action="store_true", help="do not start the shared screen")
    mcp.add_argument("--no-browser", action="store_true", help="start the shared screen without opening a browser")
    mcp.set_defaults(run=_mcp)
    return parser


def _viewer(args: argparse.Namespace) -> int:
    from casestrata.core import viewer
    return viewer.main([args.case, "--port", str(args.port)])


def _mcp(args: argparse.Namespace) -> int:
    from casestrata.core import mcp_server
    return mcp_server.main([args.case, *(["--http", "--port", str(args.port)] if args.http else []),
                            *(["--no-viewer"] if args.no_viewer else []), *(["--no-browser"] if args.no_browser else [])])


def _json_escape(error: UnicodeError) -> tuple[str, int]:
    """Write what the encoding cannot hold as JSON writes it: ``\\uXXXX``, a pair of them beyond
    the first 65,536 code points. Inside JSON that is the same character; elsewhere it can be read."""
    if not isinstance(error, UnicodeEncodeError):
        raise error
    out = []
    for char in error.object[error.start:error.end]:
        point = ord(char)
        if point > 0xFFFF:
            point -= 0x10000
            out.append(f"\\u{0xD800 + (point >> 10):04x}\\u{0xDC00 + (point & 0x3FF):04x}")
        else:
            out.append(f"\\u{point:04x}")
    return "".join(out), error.end


codecs.register_error("casestrata.json", _json_escape)


def _never_fail_to_print() -> None:
    """Output that goes to a file or a pipe is in the encoding of the locale (cp949 on a Korean
    Windows), which cannot show every name an evidence folder holds. Such a character is written
    as JSON escapes it, not left to end the command (``_json_escape``)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="casestrata.json")


def main(argv: Sequence[str] | None = None) -> int:
    _never_fail_to_print()
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except CaseStrataError as exc:
        code, line = exc.to_cli()
        print(line, file=sys.stderr)
        return code
    except OSError as exc:   # a file the command could not read or write: one line, as any other error
        code, line = CaseStrataError("E_STORAGE", "파일을 읽거나 쓰지 못했습니다",
                                     {"path": None if exc.filename is None else str(exc.filename),
                                      "os_error": exc.strerror or type(exc).__name__}).to_cli()
        print(line, file=sys.stderr)
        return code


if __name__ == "__main__":
    raise SystemExit(main())
