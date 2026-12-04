"""``casestrata``: the command line of the core (docs/spec/04_ARCHITECTURE_API_FUNCTIONS.md 4.4).

    casestrata init CASE                       make a case folder and set its approval passphrase
    casestrata root add CASE PATH --label L    register a folder or file as an evidence root (passphrase)
    casestrata ingest CASE ROOT [--full-disk]  ask for a registered root (label or number) to be ingested;
                                               the image of a system disk is read as a triage collection is
                                               unless every file of it is asked for
    casestrata tool CASE TOOL STREAM [--sandbox docker]
                                               ask for an external tool (hayabusa, evtxecmd, mftecmd, plaso,
                                               tshark, vol3, yara) to be run on a copy of one original stream;
                                               the engine runs the program named in CASESTRATA_TOOL_<PROGRAM>,
                                               or in a container of CASESTRATA_TOOL_<TOOL>_IMAGE
    casestrata enrich export CASE -o OUT.json [--item KIND:VALUE] [--preview]
                                               write the request file of the case's public indicators (SHA-256,
                                               public addresses, public domains) for a TI lookup made elsewhere
                                               (passphrase); nothing else of the case leaves
    casestrata enrich import CASE RESPONSE.json
                                               take a TI answer file in (passphrase), as reference beside the
                                               evidence
    casestrata org-scope CASE [--domain D] [--cidr C] [--tenant-domain GUID=D] [--show]
                                               what the organisation owns: never sent to a TI lookup, and the
                                               domain written beside a tenant's GUID (passphrase to declare)
    casestrata seal CASE [--ack SECTION:LINE:CODE=REASON] [--submission] [--receipt-out OUT.json]
                                               seal the report (passphrase); a mismatch of its citations seals
                                               only when let stand with a reason
    casestrata export-receipt CASE OUT.json [--sha256 SHA]
                                               the receipt of a seal, to keep outside the case folder
    casestrata record-custody CASE --action acquired|handed_over --target T --at TIME --handed-by A
                               --received-by B [--receipt-ref R] [--note N]
                                               who took or handed the evidence over (passphrase)
    casestrata engine CASE [--once]            run the engine: it does what was asked for
    casestrata jobs CASE [JOB] [--cancel]      what was asked for and how it went; ask a job to stop
    casestrata viewer CASE [--port N] [--engine]
                                               serve the person's screens on 127.0.0.1; with --engine the
                                               viewer runs the engine when jobs wait
    casestrata app WORKSPACE [--app-window]    the cases of a folder: open one, or make one (its viewer
                                               runs its engine)
    casestrata use [CASE]                      make a case the current one (or print it)
    casestrata mcp CASE|--current [--http]     serve the case to an AI over MCP
    casestrata migrate CASE                    bring a case of an earlier version to this schema
    casestrata verify-seals CASE [--head MAC] [--receipt RECEIPT.json]
                                               check the approval chain (passphrase); exit 3 when a row is
                                               forged, the head is not the one given, a root or a
                                               declaration has no approval, or a seal's receipt does not hold
    casestrata verify-originals CASE           read every original that was read once more and compare its
                                               SHA-256 with the ledger; exit 3 when one changed, is
                                               missing or cannot be read (with --strict also when files
                                               were added under a root or never read)
    casestrata seal-head CASE                  the head of the approval chain, to write down elsewhere
    casestrata export CASE OUT.zip             write the case package (the three databases and a manifest)
    casestrata verify-export ZIP [--head MAC] [--passphrase]
                                               check a package: hashes, each database, every row of the
                                               approval chain (its signatures with --passphrase); exit 3

``root add``, ``ingest`` and ``tool`` only put a request into the queue; the engine process does the work,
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
from typing import Any

from casestrata.core import connect, control, decide, digest, ids, seal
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


def _read_receipt(path_text: str) -> Any:
    from casestrata.core import local_path
    path = local_path.checked(path_text, setting="--receipt", kind="file")
    with open(path, "rb") as handle:
        data = handle.read(64 * 1024 + 1)
    try:
        return json.loads(data.decode("utf-8")) if len(data) <= 64 * 1024 else None
    except (UnicodeDecodeError, ValueError):
        return None                                  # no receipt: said as one that does not hold


def _verify_seals(args: argparse.Namespace) -> int:
    from casestrata.core import report
    receipt = _read_receipt(args.receipt) if args.receipt else None
    with closing(connect.open_analysis(args.case, "viewer")) as analysis, \
            closing(connect.open_evidence(args.case, "viewer")) as evidence:
        ring = seal.keyring(analysis, _ask("approval passphrase: "))
        found = digest.verify_seals(evidence, analysis, ring, expected_head=args.head)
        held = report.check_receipt(evidence, analysis, receipt) if args.receipt else None
    if held is not None:                             # a receipt kept outside the case (patch 9-3)
        for name in ("receipt_ok", "case_ok", "expected_head_found", "receipt_snapshot_ok"):
            print(f"receipt\t{name}\t{held[name]}")
        if not held["intact"]:
            print("the receipt does not hold: the case is not the one sealed, or was put back to before the seal",
                  file=sys.stderr)
            found["intact"] = False
    for row in found["rows"]:
        print("\t".join([str(row["seq"]), row["approval_uid"], row["target_kind"], row["target_id"], row["decision"],
                         row["status"], row["reason"] or "-"]))
    for name in ("unapproved", "unverifiable"):
        for item in found[name]:
            print(f"{name}\t{item['kind']}\t{item['label']}\t{item['approval_uid']}\t{item['reason']}")
    print(f"head\t{found['head']['seq']}\t{found['head']['mac']}")
    if found["expected_head_found"] is False:
        print("the head written down is not in the chain: rows were cut off the end", file=sys.stderr)
    return EXIT_OK if found["intact"] else EXIT_INTEGRITY


def _reserve_new(path_text: str, setting: str) -> tuple[str, Any]:
    """A new empty file at ``path_text``, opened for writing: never over a file that is there."""
    from casestrata.core import local_path
    out = local_path.checked(path_text, setting=setting, kind="file", exists=False)
    try:
        return str(out), open(out, "xb")
    except FileExistsError:
        raise CaseStrataError("E_INVALID_PARAMS", "그 자리에 이미 파일이 있습니다",
                              {"setting": setting, "reason": "exists"}) from None


def _write_new(path_text: str, setting: str, data: bytes) -> str:
    """``data`` in a file of its own at ``path_text``: never over a file that is there."""
    out, handle = _reserve_new(path_text, setting)
    with handle:
        handle.write(data)
    return out


def _acks(given: list[str]) -> list[dict[str, Any]]:
    out = []
    for text in given:
        where, sep, reason = text.partition("=")
        section, _, rest = where.partition(":")
        line, _, code = rest.partition(":")
        if not sep or not section or not line or not code:
            raise CaseStrataError("E_INVALID_PARAMS", "--ack는 SECTION:LINE:CODE=REASON 꼴입니다", {"argument": "--ack"})
        out.append({"section": section, "line": line, "code": code, "reason": reason})
    return out


def _seal(args: argparse.Namespace) -> int:
    """The report sealed as it stands, after what a person is shown of it: the mismatches of its citations, and for
    a submission what is left open."""
    from casestrata.core import decide, report
    acks = _acks(args.ack)
    # the receipt's place is taken before the seal (the re-review of patch 9-3: a file already there failed the
    # command after the report was sealed, and a person who ran it again sealed twice). Nothing sealed, nothing left.
    reserved, handle = _reserve_new(args.receipt_out, "--receipt-out") if args.receipt_out else (None, None)
    try:
        with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
                closing(connect.open_analysis(args.case, "viewer")) as analysis:
            seen = decide.report_review(evidence, analysis, args.template, ack_checks=acks)
            for item in seen["unacked"]:
                print(f"인용 불일치\t{item.get('section')}:{item.get('line')}:{item.get('code')}\t"
                      f"본문 {item.get('written')} / 증거 {item.get('evidence')}", file=sys.stderr)
            if args.submission:
                for gap in seen["submission_gaps"]:
                    print(f"제출 전 확인\t{json.dumps(gap, ensure_ascii=False)}", file=sys.stderr)
            key = seal.open_key(analysis, _ask("approval passphrase: "))
            approval, sha = decide.seal_report(evidence, analysis, key, seen["view_digest"],
                                               template_id=args.template, ack_checks=acks,
                                               submission=args.submission)
            made = report.seal_receipt(evidence, analysis, sha)
    except BaseException:
        if handle is not None:
            handle.close()
            os.remove(reserved)
        raise
    print(f"{approval.approval_uid}\t{sha}", flush=True)           # sealed: said whatever the receipt's write does
    if handle is not None:
        with handle:
            handle.write((json.dumps(made, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    return EXIT_OK


def _export_receipt(args: argparse.Namespace) -> int:
    from casestrata.core import report
    with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
            closing(connect.open_analysis(args.case, "viewer")) as analysis:
        made = report.seal_receipt(evidence, analysis, args.sha256)
    print(_write_new(args.out, "out", (json.dumps(made, ensure_ascii=False, indent=1) + "\n").encode("utf-8")))
    return EXIT_OK


def _record_custody(args: argparse.Namespace) -> int:
    from casestrata.core import report
    entry = {"action": args.action, "target": args.target, "at": args.at, "handed_by": args.handed_by,
             "received_by": args.received_by, "receipt_ref": args.receipt_ref, "note": args.note}
    entry = {k: v for k, v in entry.items() if v is not None}
    with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
            closing(connect.open_analysis(args.case, "viewer")) as analysis:
        target, proposal = report.custody_proposal(entry)
        print(json.dumps(proposal, ensure_ascii=False), file=sys.stderr)
        key = seal.open_key(analysis, _ask("approval passphrase: "))
        view = digest.review(evidence, analysis, "ingest_request", target, "authorize", proposal=proposal)["view_digest"]
        done = decide.record_custody(evidence, analysis, key, view, entry)
    print(done["approval_uid"])
    return EXIT_OK


def _verify_originals(args: argparse.Namespace) -> int:
    from casestrata.core import originals
    with closing(connect.open_evidence(args.case, "viewer")) as evidence:
        found = originals.check(evidence)
    for state in ("changed", "missing", "unreadable", "added"):
        for item in found[state]:
            print("\t".join([state, item["root"], item["lineage"], item.get("note") or "-"]))
    for error in found.get("root_errors", ()):     # a root that is gone or cannot be listed fails, strict or not
        print("\t".join(["증거 루트 실패", error["root"], error["state"], error.get("note") or "-"]))
    if found["composition_changed"]:     # on the output a person reads, not only on stderr (patch 9-1)
        print(f"원본 폴더 구성 변경\tadded={found['counts']['added']}\tnot_read={found['counts']['not_read']}")
    print("\t".join(f"{name}={count}" for name, count in found["counts"].items()))
    if found["counts"]["added"]:
        print("files are under a root that were not there when it was read: ingest the root again to read them",
              file=sys.stderr)
    if not found["intact"] or (args.strict and found["composition_changed"]):
        return EXIT_INTEGRITY
    return EXIT_OK


def _export(args: argparse.Namespace) -> int:
    from casestrata.core import case_export
    manifest = case_export.export(args.case, args.out)
    print(f"{args.out}\tgeneration={manifest['generation']}\thead={manifest['chain_head']['seq']}:"
          f"{manifest['chain_head']['mac']}")
    return EXIT_OK


def _verify_export(args: argparse.Namespace) -> int:
    from casestrata.core import case_export
    passphrase = _ask("approval passphrase: ") if args.passphrase else None
    found = case_export.verify(args.package, expected_head=args.head, passphrase=passphrase)
    for problem in found["problems"]:
        print(f"problem\t{problem}")
    head = found["manifest"]["chain_head"]
    print(f"head\t{head['seq']}\t{head['mac']}")
    if found["chain"] is not None:
        chain = found["chain"]
        print(f"chain\t{chain['checked']}\trows={chain['rows']}\tforged={chain['forged']}"
              f"\tunverifiable={chain['unverifiable']}")
        if chain["checked"] == "structure" and not chain["forged"]:
            print("the rows hang together; their signatures were not checked (give --passphrase)", file=sys.stderr)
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
        params: dict[str, object] = {"root_id": match[0].root_id}
        if args.full_disk:      # of the image of a system disk every file, not the triage scope
            params["full_disk"] = True
        job = control.request(conn, "ingest", params, requested_by="human")
    print(job.job_uid)
    return EXIT_OK


def _tool(args: argparse.Namespace) -> int:
    """Ask for an external tool to be run on one stream: by its key (``st:...``) or its lineage. The
    request names the tool and the stream and nothing else: where the program is, is the engine's
    setting (``CASESTRATA_TOOL_<PROGRAM>``), which a person gives it."""
    from casestrata.core.ingest import tools
    found = tools.adapter(args.tool)
    with closing(connect.open_evidence(args.case, "viewer")) as evidence:
        row = tools.target(evidence, found, args.stream)     # refused here as the engine would refuse it
    params: dict[str, object] = {"root_id": row[1], "tool": found.name, "stream": ids.format_cite("st", bytes(row[8]))}
    if args.sandbox:
        params["sandbox"] = args.sandbox
    with closing(connect.open_control(args.case)) as conn:
        job = control.request(conn, "ingest", params, requested_by="human")
    print(job.job_uid)
    return EXIT_OK


def _items(given: Sequence[str] | None) -> list[dict[str, str]] | None:
    """``--item KIND:VALUE``, as many as given; none, the indicators are drawn from the case."""
    if not given:
        return None
    out = []
    for text in given:
        kind, sep, value = text.partition(":")
        if not sep:
            raise CaseStrataError("E_INVALID_PARAMS", "--item은 KIND:VALUE 꼴입니다(sha256, ip, domain)",
                                  {"argument": "--item"})
        out.append({"kind": kind, "value": value})
    return out


def _enrich_export(args: argparse.Namespace) -> int:
    """The request file of a TI lookup: what would leave is said first, then the passphrase lets it leave."""
    from casestrata.core import enrichment, local_path
    from casestrata.core.accessor import overlap
    out = local_path.checked(args.out, setting="-o", kind="file", exists=False)
    only = _items(args.item)
    with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
            closing(connect.open_analysis(args.case, "viewer")) as analysis:
        for root in roots.list_roots(evidence):          # never written among the evidence
            try:
                overlap.check_overlap(root.path, out)
            except CaseStrataError:
                raise CaseStrataError("E_OUTPUT_UNDER_INPUT", "요청 파일을 증거 루트 안에 쓰지 않습니다",
                                      {"setting": "-o", "reason": "under_evidence_root"}) from None
        planned = enrichment.plan(evidence, analysis, only=only, include_dns_only=args.include_dns_only)
        print(json.dumps({**{k: planned[k] for k in ("counts", "considered", "blocked", "blocked_internal_count",
                                                     "not_allowed_count", "over_cap", "warnings", "org_scope")},
                          "held_for_review": len(planned["held_for_review"])}, ensure_ascii=False), file=sys.stderr)
        if args.preview:
            for item in planned["items"]:
                print(f"{item['kind']}\t{item['value']}\t{item['events']}\t{item.get('source_basis', '')}")
            for item in planned["held_for_review"]:
                print(f"보류\t{item['kind']}\t{item['value']}\t{item['events']}\t{item['reason']}")
            return EXIT_OK
        target, proposal = enrichment.export_proposal(planned)
        # the file's place is taken before anything is signed: never over a file that is there, nor through a link
        # put there since, and no approval of a request that was never written
        try:
            handle = open(out, "xb")
        except FileExistsError:
            raise CaseStrataError("E_INVALID_PARAMS", "그 자리에 이미 파일이 있습니다",
                                  {"setting": "-o", "reason": "exists"}) from None
        try:
            with handle:
                key = seal.open_key(analysis, _ask("approval passphrase: "))
                view = digest.review(evidence, analysis, "ingest_request", target, "authorize",
                                     proposal=proposal)["view_digest"]
                approval, data = enrichment.export(evidence, analysis, key, view, only=only,
                                                   include_dns_only=args.include_dns_only)
                handle.write(data)
        except BaseException:
            os.remove(out)
            raise
    print(approval.approval_uid)
    return EXIT_OK


def _org_scope(args: argparse.Namespace) -> int:
    """What the organisation owns (patch 9-3): shown, or declared anew with the passphrase."""
    from casestrata.core import enrichment
    with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
            closing(connect.open_analysis(args.case, "viewer")) as analysis:
        if args.show or not (args.domain or args.cidr or args.tenant_domain):
            print(json.dumps(enrichment.load_org_scope(analysis), ensure_ascii=False, indent=1))
            return EXIT_OK
        tenants = {}
        for given in args.tenant_domain:
            guid, sep, name = given.partition("=")
            if not sep:
                raise CaseStrataError("E_INVALID_PARAMS", "--tenant-domain은 GUID=도메인 꼴입니다",
                                      {"argument": "--tenant-domain"})
            tenants[guid] = name
        target, proposal = enrichment.org_scope_proposal({"domains": args.domain, "cidrs": args.cidr,
                                                          "tenant_domains": tenants})
        print(json.dumps(proposal, ensure_ascii=False), file=sys.stderr)
        key = seal.open_key(analysis, _ask("approval passphrase: "))
        view = digest.review(evidence, analysis, "ingest_request", target, "authorize", proposal=proposal)["view_digest"]
        done = enrichment.declare_org_scope(evidence, analysis, key, view,
                                            {k: proposal[k] for k in ("domains", "cidrs", "tenant_domains")})
    print(done["approval_uid"])
    return EXIT_OK


def _enrich_import(args: argparse.Namespace) -> int:
    """A TI answer file: checked, said, then taken in with the passphrase."""
    from casestrata.core import enrichment, local_path
    path = local_path.checked(args.response, setting="response", kind="file")
    with open(path, "rb") as handle:
        data = handle.read(enrichment.RESPONSE_MAX + 1)
    with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
            closing(connect.open_analysis(args.case, "viewer")) as analysis:
        read = enrichment.read_response(evidence, analysis, data)
        target, proposal = enrichment.import_proposal(read)
        print(json.dumps({k: proposal[k] for k in ("count", "duplicates", "counts", "providers", "request_sha256")},
                         ensure_ascii=False), file=sys.stderr)
        key = seal.open_key(analysis, _ask("approval passphrase: "))
        view = digest.review(evidence, analysis, "ingest_request", target, "authorize", proposal=proposal)["view_digest"]
        approval, count = enrichment.import_results(evidence, analysis, key, data, view)
    print(f"{approval.approval_uid}\t{count}")
    return EXIT_OK


def _extract_sample(args: argparse.Namespace) -> int:
    """A copy of one original for a disassembler: what it is is said first, then the passphrase lets it out."""
    from casestrata.core import sample, sample_export
    with closing(connect.open_evidence(args.case, "viewer")) as evidence, \
            closing(connect.open_analysis(args.case, "viewer")) as analysis:
        sample.destination(args.out, evidence, args.case)          # refused before the passphrase is asked for
        shown = sample_export.review(evidence, analysis, args.stream, args.out, args.case)
        print(json.dumps(shown["proposal"], ensure_ascii=False), file=sys.stderr)
        key = seal.open_key(analysis, _ask("approval passphrase: "))
        made = sample_export.extract(args.case, evidence, analysis, key, shown["view_digest"], args.stream, args.out)
    print(f"{made['approval_uid']}\t{made['file']}")
    return EXIT_OK


def _engine(args: argparse.Namespace) -> int:
    try:
        ran = engine.Engine(args.case, workers=args.workers, rules_dirs=args.rules).run(once=args.once)
    except (OSError, sqlite3.Error) as exc:  # the engine stopped; the job it was doing has failed with this code
        raise CaseStrataError("E_STORAGE", detail={"error": f"{type(exc).__name__}: {exc}"}) from exc
    except KeyboardInterrupt:  # how an engine is stopped: its job is back in the queue for the next one
        print("the engine was stopped", file=sys.stderr)
        return EXIT_OK
    if not ran:  # not an error: the case has its engine
        print("another engine is running this case", file=sys.stderr)
    return EXIT_OK


def _jobs(args: argparse.Namespace) -> int:
    with closing(connect.open_control(args.case)) as conn:
        if args.job is None:
            if args.cancel:
                raise CaseStrataError("E_INVALID_PARAMS", "취소할 작업의 ID를 같이 줍니다", {"argument": "JOB"})
            for job in reversed(control.list_jobs(conn, limit=args.limit)):
                print("\t".join([job.job_uid, job.type, job.state, job.stage or "-", job.error_code or "-"]))
            return EXIT_OK
        if args.cancel:
            # A job that waits is cancelled at once; one that runs is asked to stop, and the engine ends
            # what it has started for it (workers, an external tool, the rules process) when it next
            # looks: every quarter second while it reads or runs a tool, every 200 records while it
            # matches the rules or renormalizes. The other kinds of job (a root registered, the graph,
            # a host's zone) do not look, and run to their end.
            job = control.cancel(conn, args.job)
        else:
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
    ingest.add_argument("--full-disk", action="store_true",
                        help="read every file of a system disk image; by default it is read as a triage collection is "
                             "(logs, hives, user folders, what is not the system) and what was left is counted")
    ingest.set_defaults(run=_ingest)

    tool = commands.add_parser("tool", help="ask for an external tool to be run on a copy of one original stream; "
                                            "its output is ingested as that tool's output (leads and 'present', "
                                            "never 'absent')")
    tool.add_argument("case")
    tool.add_argument("tool", help="hayabusa, evtxecmd, mftecmd, plaso, tshark, vol3 or yara; the engine runs the program "
                                   "whose whole path is in CASESTRATA_TOOL_<PROGRAM> (HAYABUSA, EVTXECMD, MFTECMD, "
                                   "LOG2TIMELINE, PSORT, TSHARK, VOL3 and YARA), and none when that is not set; yara "
                                   "reads the rules whose whole path is in CASESTRATA_YARA_RULES")
    tool.add_argument("stream", help="the stream to run it on: its key (st:...) or its lineage (root:<label>/<path>)")
    tool.add_argument("--sandbox", choices=("process_only", "docker"),
                      help="process_only (the default, or CASESTRATA_TOOL_SANDBOX): the program runs as a process of "
                           "this PC under a memory limit; docker: in a container of the image named in "
                           "CASESTRATA_TOOL_<TOOL>_IMAGE, run by the docker named in CASESTRATA_TOOL_DOCKER, with no "
                           "network, a read-only file system and the copy mounted read-only. Docker that is not there "
                           "is an error, never a run without it")
    tool.set_defaults(run=_tool)

    enrich = commands.add_parser("enrich", help="a TI lookup made elsewhere: the request file out, the answer file in "
                                                "(nothing goes on the network from here)"
                                 ).add_subparsers(dest="action", required=True)
    give = enrich.add_parser("export", help="write the request file: the case's SHA-256 hashes, public addresses and "
                                            "public domains alone (mail addresses, accounts, paths, private addresses "
                                            "and the case's own names never leave); asks for the passphrase")
    give.add_argument("case")
    give.add_argument("-o", "--out", required=True, help="the whole path of the file to write (not there yet, not "
                                                         "under an evidence root)")
    give.add_argument("--item", action="append", metavar="KIND:VALUE",
                      help="only this indicator (sha256, ip or domain); may be given more than once. One of grade "
                           "one or two refuses the whole request")
    give.add_argument("--preview", action="store_true", help="say what would leave, and write nothing")
    give.add_argument("--include-dns-only", action="store_true",
                      help="send as well the names the case has in DNS questions alone (held for review by default)")
    give.set_defaults(run=_enrich_export)

    scope = commands.add_parser("org-scope", help="what the organisation owns (public domains, address blocks, the "
                                                  "domain of a tenant GUID): never sent to a TI lookup; a new "
                                                  "declaration replaces the last and asks for the passphrase")
    scope.add_argument("case")
    scope.add_argument("--domain", action="append", default=[], metavar="D")
    scope.add_argument("--cidr", action="append", default=[], metavar="C")
    scope.add_argument("--tenant-domain", action="append", default=[], metavar="GUID=D")
    scope.add_argument("--show", action="store_true", help="say what is declared now, and write nothing")
    scope.set_defaults(run=_org_scope)
    take = enrich.add_parser("import", help="take a TI answer file in (schema_version 1); asks for the passphrase")
    take.add_argument("case")
    take.add_argument("response", help="the whole path of the answer file")
    take.set_defaults(run=_enrich_import)

    extract = commands.add_parser("extract-sample", help="write a copy of one original file for static analysis "
                                                         "(IDA Pro and the like) as <sha256 16>.bin with a .meta.json; "
                                                         "asks for the passphrase")
    extract.add_argument("case")
    extract.add_argument("stream", help="the original stream, by its key (st:...)")
    extract.add_argument("-o", "--out", required=True, help="the whole path of a folder (not under an evidence root "
                                                            "and not the case folder)")
    extract.set_defaults(run=_extract_sample)

    run = commands.add_parser("engine", help="run the engine of the case")
    run.add_argument("case")
    run.add_argument("--once", action="store_true", help="stop when the queue is empty")
    run.add_argument("--workers", type=int)
    run.add_argument("--rules", action="append", metavar="FOLDER",
                     help="a folder of Sigma rules to read besides the rules shipped, with the folders in it "
                          "(the rules of SigmaHQ as they are laid out); may be given more than once. "
                          "Without it the folders named in CASESTRATA_RULES are read")
    run.set_defaults(run=_engine)

    jobs = commands.add_parser("jobs", help="what was asked for and how it went")
    jobs.add_argument("case")
    jobs.add_argument("job", nargs="?")
    jobs.add_argument("--limit", type=int, default=20)
    jobs.add_argument("--cancel", action="store_true",
                      help="with JOB: cancel it if it waits, ask the engine to stop it if it runs")
    jobs.set_defaults(run=_jobs)

    view = commands.add_parser("viewer", help="serve the person's screens on 127.0.0.1: reading, judging, the report")
    view.add_argument("case")
    view.add_argument("--port", type=int, default=0)
    view.add_argument("--engine", action="store_true",
                      help="run the case's engine when jobs wait and none runs, and stop it with the viewer")
    view.set_defaults(run=_viewer)

    app = commands.add_parser("app", help="the cases of a workspace folder on 127.0.0.1: open one, or make one")
    app.add_argument("workspace")
    app.add_argument("--port", type=int, default=0)
    app.add_argument("--app-window", action="store_true",
                     help="open it in a Microsoft Edge window of its own (the default browser where Edge is not)")
    app.add_argument("--no-browser", action="store_true", help="print the address and open nothing")
    app.set_defaults(run=_app)

    use = commands.add_parser("use", help="make a case the current one, for `casestrata mcp --current`; "
                                          "without CASE, print the current one")
    use.add_argument("case", nargs="?")
    use.set_defaults(run=_use)

    seals = commands.add_parser("verify-seals", help="check the approval chain, and that every root and declaration has its approval; exit 3 when a row is forged, the head is not the one given with --head, or one has none")
    seals.add_argument("case")
    seals.add_argument("--head", help="the chain head written down earlier (its mac)")
    seals.add_argument("--receipt", help="a seal's receipt kept outside the case (export-receipt): exit 3 when it "
                                         "is not whole, of another case, or its seal is not in the chain any more")
    seals.set_defaults(run=_verify_seals)

    sealing = commands.add_parser("seal", help="seal the report as it stands (asks for the passphrase); the "
                                               "mismatches of its citations seal only when each is let stand with "
                                               "--ack")
    sealing.add_argument("case")
    sealing.add_argument("--template", default="kisa")
    sealing.add_argument("--ack", action="append", default=[], metavar="SECTION:LINE:CODE=REASON",
                         help="a mismatch of the citations let stand, with why (4 characters or more)")
    sealing.add_argument("--submission", action="store_true",
                         help="a seal for handing the report in: refused while the cover or a check is left open")
    sealing.add_argument("--receipt-out", metavar="OUT.json", help="write the seal's receipt there as well")
    sealing.set_defaults(run=_seal)

    receipt = commands.add_parser("export-receipt", help="write the receipt of a seal (the latest, or --sha256) to "
                                                         "keep outside the case folder")
    receipt.add_argument("case")
    receipt.add_argument("out", help="the whole path of the file to write (not there yet)")
    receipt.add_argument("--sha256", help="the snapshot whose seal it is")
    receipt.set_defaults(run=_export_receipt)

    custody = commands.add_parser("record-custody", help="record who took or handed the evidence over, when, with "
                                                        "the receipt (asks for the passphrase)")
    custody.add_argument("case")
    custody.add_argument("--action", required=True, choices=("acquired", "handed_over"))
    custody.add_argument("--target", required=True, help="a root's label, a sample's approval, or what was handed")
    custody.add_argument("--at", required=True, help="when, with its zone (2026-12-04T09:00:00+09:00)")
    custody.add_argument("--handed-by", required=True)
    custody.add_argument("--received-by", required=True)
    custody.add_argument("--receipt-ref", help="the number of the receipt or ticket")
    custody.add_argument("--note")
    custody.set_defaults(run=_record_custody)

    originals = commands.add_parser("verify-originals", help="read every original that was read once more and compare "
                                    "its SHA-256 with the ledger; exit 3 when one changed, is missing or cannot be read")
    originals.add_argument("case")
    originals.add_argument("--strict", action="store_true",
                           help="exit 3 as well when the folder is not the one read (files added under a root, or "
                                "files never read)")
    originals.set_defaults(run=_verify_originals)

    out = commands.add_parser("export", help="write the case package (the three databases and a manifest)")
    out.add_argument("case")
    out.add_argument("out")
    out.set_defaults(run=_export)

    check = commands.add_parser("verify-export", help="check a case package; exit 3 when it does not match")
    check.add_argument("package")
    check.add_argument("--head", help="the chain head written down earlier (its mac)")
    check.add_argument("--passphrase", action="store_true",
                       help="ask for the approval passphrase and check every approval's signature with it")
    check.set_defaults(run=_verify_export)

    upgrade = commands.add_parser("migrate", help="bring a case made by an earlier version to this schema "
                                                  "(the analysis database is backed up first)")
    upgrade.add_argument("case")
    upgrade.set_defaults(run=_migrate)

    head = commands.add_parser("seal-head", help="the head of the approval chain")
    head.add_argument("case")
    head.set_defaults(run=_seal_head)

    mcp = commands.add_parser("mcp", help="serve the case to an AI over MCP (stdio, or --http on 127.0.0.1)")
    mcp.add_argument("case", nargs="?")
    mcp.add_argument("--current", action="store_true",
                     help="serve the case `casestrata use` named last: an AI app configured once with this "
                          "follows the person from case to case")
    mcp.add_argument("--http", action="store_true", help="HTTP on its own port with a bearer token made per run")
    mcp.add_argument("--port", type=int, default=0)
    mcp.add_argument("--no-viewer", action="store_true", help="do not start the shared screen")
    mcp.add_argument("--no-browser", action="store_true", help="start the shared screen without opening a browser")
    mcp.add_argument("--isolation", help=argparse.SUPPRESS)   # the agent a viewer starts (agent_runner): its mark
    mcp.set_defaults(run=_mcp)
    return parser


def _viewer(args: argparse.Namespace) -> int:
    from casestrata.core import viewer
    return viewer.main([args.case, "--port", str(args.port), *(["--engine"] if args.engine else [])])


def _mcp(args: argparse.Namespace) -> int:
    from casestrata.core import current, mcp_server
    if args.current == (args.case is not None):
        raise CaseStrataError("E_INVALID_PARAMS", "사건 폴더나 --current 가운데 하나를 줍니다", {"argument": "case"})
    case = str(current.read()) if args.current else args.case
    return mcp_server.main([case, *(["--http", "--port", str(args.port)] if args.http else []),
                            *(["--no-viewer"] if args.no_viewer else []), *(["--no-browser"] if args.no_browser else []),
                            *(["--isolation", args.isolation] if args.isolation else [])])


def _use(args: argparse.Namespace) -> int:
    from casestrata.core import current
    print(current.write(args.case) if args.case is not None else current.read())
    return EXIT_OK


def _app(args: argparse.Namespace) -> int:
    from casestrata.core import workspace
    server = workspace.serve(args.workspace, args.port)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(url, flush=True)
    if not args.no_browser:
        workspace.open_window(url, app_window=args.app_window)
    try:
        import threading
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
    return EXIT_OK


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
