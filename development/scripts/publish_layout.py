"""Lay out the public main branch of CaseStrata from one commit.

    py scripts/publish_layout.py OUT [--ref HEAD]

OUT must not exist yet. Only committed files are used (``git archive <ref>``), so work in progress in the
working tree is never published. The wheel is built here, from those files alone unpacked into a temporary
folder (``uv build --wheel --offline``), never from the working tree; no wheel built elsewhere is taken.

    OUT/README.md      this repository's README, its links pointed at the published places
    OUT/LICENSE
    OUT/release/       that wheel, requirements.lock, THIRD_PARTY_LICENSES.md, SHA256SUMS.txt, README.md
    OUT/docs/          the 12 deliverable PDFs; OUT/docs/spec/ the 4 specification PDFs
    OUT/development/   every committed file but those in NOT_PUBLISHED and the PDFs (they are in docs/), and
                       the README again with its links pointed from there (``pyproject.toml`` reads it)

NOT_PUBLISHED holds the files for the AI agents that build CaseStrata (rules, settings, hand-over), the
cloud lab (a project of its own), and the records of Evidence Atlas, the earlier program. A relative link in a
published Markdown file that leads to no published file stops the layout.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
# an entry ending in "/" or "-" is a prefix; any other entry is one file
NOT_PUBLISHED = (
    "AGENTS.md", "CLAUDE.md", "DESIGN.md", ".claudeignore", ".claude/", ".codex/", ".calm-design/", ".github/",
    "cloud-lab/", "docs/archive/", "docs/M4_WORKLOG.md", "docs/known-failures.md", "docs/spec/HANDOVER_FOR_AI.md",
    "docs/spec/01_AS_IS_INVENTORY.md", "docs/spec/06_V1_DISPOSITION.md", "docs/decisions/001-",
    "docs/design/DATA_PATHS.md", "docs/design/EVIDENCE_SUPPORT.md",
)
README = "README.md"  # written twice with its links rewritten, never copied as it is
DELIVERABLES, SPEC = "docs/deliverables/", "docs/spec/"
LINK = re.compile(r"\]\(([^)\s]+)\)")
RELEASE_README = """# 배포판

| 파일 | 내용 |
|---|---|
| `{wheel}` | CaseStrata 배포 wheel |
| `requirements.lock` | 실행 의존성, 해시 고정 |
| `THIRD_PARTY_LICENSES.md` | 의존성 라이선스 |
| `SHA256SUMS.txt` | 위 파일들의 SHA-256 |

```powershell
uv venv .venv --python 3.13
uv pip install --python .venv\\Scripts\\python.exe --require-hashes -r requirements.lock
uv pip install --python .venv\\Scripts\\python.exe --no-deps {wheel}
.\\.venv\\Scripts\\casestrata.exe --help
```

사용법은 저장소 첫 화면의 README와 `docs/CaseStrata_12_운영매뉴얼.pdf`에 있다.
"""


def published(path: str) -> bool:
    for entry in NOT_PUBLISHED:
        if entry.endswith(("/", "-")):
            if path.startswith(entry):
                return False
        elif path == entry:
            return False
    return True


def place(path: str) -> str | None:
    """Where a committed file goes in the layout (relative to OUT), or None when it is not published."""
    if path.endswith(".pdf") and path.startswith(DELIVERABLES) and "/" not in path[len(DELIVERABLES):]:
        return "docs/" + path[len(DELIVERABLES):]
    if path.endswith(".pdf") and path.startswith(SPEC) and "/" not in path[len(SPEC):]:
        return "docs/spec/" + path[len(SPEC):]
    if not published(path):
        return None
    return "development/" + path


def relink(readme: str, out: Path, base: str) -> str:
    """The README's relative links (written from the repository root), pointed at where their files are in
    the layout, as seen from the folder ``base`` of OUT the README is written to ("" for OUT itself). A link
    to a file that is not published is an error: the page would show a dead link."""
    missing: list[str] = []

    def one(match: re.Match[str]) -> str:
        target = match.group(1)
        if re.match(r"^[a-z]+:|^#", target):
            return match.group(0)
        path, _, anchor = target.partition("#")
        moved = place(path)
        if moved is None or not (out / moved).exists():
            missing.append(target)
            return match.group(0)
        return f"]({posixpath.relpath(moved, base or '.')}{'#' + anchor if anchor else ''})"

    text = LINK.sub(one, readme)
    if missing:
        raise SystemExit("README links to files that are not published: " + ", ".join(sorted(set(missing))))
    return text


def dead_links(out: Path) -> list[str]:
    """Relative links of the Markdown files in OUT that lead to no file or folder in OUT."""
    dead = []
    for page in sorted(out.rglob("*.md")):
        for target in LINK.findall(page.read_text(encoding="utf-8", errors="replace")):
            path = target.partition("#")[0]
            if not path or re.match(r"^[a-z]+:", path):
                continue
            if not (page.parent / path).exists():
                dead.append(f"{page.relative_to(out).as_posix()} -> {target}")
    return dead


def build_wheel(files: dict[str, bytes], version: str) -> tuple[str, bytes]:
    """The name and bytes of the wheel built from the commit's files alone, unpacked into a temporary folder."""
    with tempfile.TemporaryDirectory(prefix="casestrata-wheel-", ignore_cleanup_errors=True) as work:
        src, dist = Path(work) / "src", Path(work) / "dist"
        for path, data in files.items():
            target = src / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        subprocess.run(["uv", "build", "--wheel", "--offline", "--out-dir", str(dist), str(src)], check=True)
        wheels = sorted(dist.glob("*.whl"))
        if len(wheels) != 1 or f"-{version}-" not in wheels[0].name:
            raise SystemExit(f"expected one wheel of version {version}, got {[w.name for w in wheels]}")
        return wheels[0].name, wheels[0].read_bytes()


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--ref", default="HEAD")
    args = parser.parse_args(argv)
    out: Path = args.out
    if out.exists():
        raise SystemExit(f"{out} exists: give a new folder")
    tar = subprocess.run(["git", "archive", "--format=tar", args.ref], cwd=ROOT, capture_output=True, check=True).stdout
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
        for member in archive:
            if not member.isfile():
                continue
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise SystemExit(f"unexpected path in the archive: {member.name}")
            files[str(name)] = archive.extractfile(member).read()  # type: ignore[union-attr]
    version = re.search(r'^version = "([^"]+)"', files["pyproject.toml"].decode("utf-8"), re.MULTILINE)
    if not version:
        raise SystemExit(f"no version in pyproject.toml at {args.ref}")
    wheel, wheel_bytes = build_wheel(files, version.group(1))
    for path, data in files.items():
        moved = place(path)
        if moved is None or path == README:
            continue
        target = out / moved
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (out / "LICENSE").write_bytes(files["LICENSE"])
    release = out / "release"
    release.mkdir()
    (release / wheel).write_bytes(wheel_bytes)
    for name in ("requirements.lock", "THIRD_PARTY_LICENSES.md"):
        (release / name).write_bytes(files[name])
    sums = "".join(f"{sha256(release / n)}  {n}\n" for n in sorted((wheel, "requirements.lock", "THIRD_PARTY_LICENSES.md")))
    (release / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
    (release / "README.md").write_text(RELEASE_README.format(wheel=wheel), encoding="utf-8", newline="\n")
    readme = files[README].decode("utf-8")
    (out / README).write_text(relink(readme, out, ""), encoding="utf-8", newline="")
    (out / "development" / README).write_text(relink(readme, out, "development"), encoding="utf-8", newline="")
    dead = dead_links(out)
    if dead:
        raise SystemExit("published Markdown links to files that are not published:\n  " + "\n  ".join(dead))
    counts = {top: sum(1 for _ in (out / top).rglob("*") if _.is_file()) for top in ("release", "docs", "development")}
    print(f"{out}: " + ", ".join(f"{k} {v} files" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
