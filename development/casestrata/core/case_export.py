"""Case package export and its check (architecture 4.4: ``casestrata export``, ``verify-export``).

The package is one ZIP: a consistent copy of each of the three databases (SQLite backup API, WAL
included, integrity checked) and ``manifest.json`` with each file's SHA-256 and size, the case UID,
the generation and the approval chain head at the time of export (design spec 10.3). The person who
receives it checks the hashes and that the head is the one written down; the passphrase is not in
the package, so a forged approval in it still shows in ``verify-seals``.

Exporting is a person's act: the CLI runs it; the AI can only ask for it (a waiting ``export`` job).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any

from casestrata.core import CORE_VERSION, connect, seal
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import query as store_query

FORMAT = "casestrata2.case-export"
DATABASES = ("evidence", "analysis", "control")
MEMBER_MAX = 64 * 1024 ** 3


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def export(case_dir: str | os.PathLike[str], out: str | os.PathLike[str]) -> dict[str, Any]:
    """Write the package to ``out`` (refused when it exists or is inside the case folder)."""
    folder = connect.check_case_dir(case_dir)
    target = Path(os.path.abspath(out))
    if target.exists():
        raise CaseStrataError("E_INVALID_PARAMS", "반출 파일이 이미 있습니다", {"path": str(target)})
    if not target.parent.is_dir():
        raise CaseStrataError("E_NOT_FOUND", "반출 폴더가 없습니다. 폴더를 먼저 만드세요", {"path": str(target.parent)})
    real_folder = Path(os.path.realpath(folder))
    real_parent = Path(os.path.realpath(target.parent))
    if real_folder == real_parent or real_folder in real_parent.parents:
        raise CaseStrataError("E_OUTPUT_UNDER_INPUT", "반출 파일은 사건 폴더 밖에 둡니다")
    with closing(connect.open_evidence(folder, "viewer")) as ev, closing(connect.open_analysis(folder, "viewer")) as an:
        generation = store_query.generation(ev)
        head = seal.head(an)
        case_uid = connect.read_format(ev, "evidence")[1]
    with tempfile.TemporaryDirectory(prefix="casestrata-export-") as scratch:
        files: dict[str, dict[str, Any]] = {}
        opened = {"evidence": lambda: connect.open_evidence(folder, "viewer"),
                  "analysis": lambda: connect.open_analysis(folder, "viewer"),
                  "control": lambda: connect.open_control(folder)}
        for name in DATABASES:
            copy = Path(scratch) / f"{name}.sqlite"
            with closing(opened[name]()) as conn:
                connect.backup(conn, copy)
            files[f"{name}.sqlite"] = {"sha256": _sha(copy), "size": copy.stat().st_size}
        manifest = {"format": FORMAT, "version": 1, "case_uid": case_uid, "generation": generation,
                    "chain_head": head, "files": files, "exported_by": f"casestrata {CORE_VERSION}"}
        created = False
        try:
            with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as package:
                created = True
                for name in files:
                    package.write(Path(scratch) / name, name)
                package.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True))
        except FileExistsError:
            raise CaseStrataError("E_INVALID_PARAMS", "반출 파일이 이미 있습니다", {"path": str(target)}) from None
        except OSError as exc:   # a full disk, a folder that went away, no right to write there
            if created:   # half a package is no package
                with contextlib.suppress(OSError):
                    target.unlink()
            raise CaseStrataError("E_STORAGE", "반출 파일을 쓰지 못했습니다",
                                  {"path": str(target), "os_error": exc.strerror or type(exc).__name__}) from None
    return manifest


def verify(package_path: str | os.PathLike[str], *, expected_head: str | None = None) -> dict[str, Any]:
    """Each file against its manifest hash, nothing extra in the package, the chain head as recorded
    in the copied analysis database, and (given) the head written down earlier."""
    problems: list[str] = []
    with zipfile.ZipFile(package_path) as package:
        names = set(package.namelist())
        try:
            manifest = json.loads(package.read("manifest.json"))
        except KeyError as exc:
            raise CaseStrataError("E_INVALID_PARAMS", "패키지에 manifest가 없습니다") from exc
        if manifest.get("format") != FORMAT:
            raise CaseStrataError("E_SCHEMA_UNSUPPORTED", "CaseStrata 사건 패키지가 아닙니다")
        wanted = {f"{db}.sqlite" for db in DATABASES}
        listed = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
        if set(listed) != wanted:   # the three databases, by these names only: nothing else is written out
            problems.append(f"manifest의 파일 목록이 DB 3개가 아닙니다: {sorted(listed)[:5]}")
        extra = names - wanted - {"manifest.json"}
        if extra:
            problems.append(f"패키지에 다른 파일이 있습니다: {sorted(extra)[:5]}")
        with tempfile.TemporaryDirectory(prefix="casestrata-verify-") as scratch:
            for name in sorted(wanted):
                meta = listed.get(name)
                if name not in names or not isinstance(meta, dict):
                    problems.append(f"패키지에 없는 파일: {name}")
                    continue
                info = package.getinfo(name)
                if info.file_size > MEMBER_MAX or info.file_size != meta["size"]:
                    problems.append(f"크기가 다릅니다: {name}")
                    continue
                digest = hashlib.sha256()
                with package.open(name) as member, open(Path(scratch) / name, "wb") as copy:
                    for block in iter(lambda: member.read(1 << 20), b""):
                        digest.update(block)
                        copy.write(block)
                if digest.hexdigest() != meta["sha256"]:
                    problems.append(f"해시가 다릅니다: {name}")
            head = None
            if not problems:
                case_uid = manifest.get("case_uid")
                try:
                    with closing(connect.open_analysis(scratch, "engine", expect_case_uid=case_uid)) as an:
                        head = seal.head(an)
                    with closing(connect.open_evidence(scratch, "viewer", expect_case_uid=case_uid)) as ev:
                        generation = store_query.generation(ev)
                except CaseStrataError as exc:
                    problems.append(f"{exc.code}: 사본이 사건 {case_uid}의 것이 아닙니다")
                else:
                    if head != manifest.get("chain_head"):
                        problems.append("패키지의 체인 머리가 manifest와 다릅니다")
                    if generation != manifest.get("generation"):
                        problems.append("패키지의 세대가 manifest와 다릅니다")
    found = {"manifest": manifest, "problems": problems, "chain_head": head}
    if expected_head is not None:
        found["expected_head_matches"] = (manifest["chain_head"] or {}).get("mac") == expected_head.lower()
        if not found["expected_head_matches"]:
            problems.append("체인 머리가 적어 둔 값과 다릅니다")
    found["intact"] = not problems
    return found
