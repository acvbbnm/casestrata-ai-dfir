"""Release artifacts of CaseStrata (design spec 13.1, 13.2, 13.4; decision items 2 and 7).

    py scripts/release.py lock          requirements.lock: the runtime dependencies pinned, with hashes
    py scripts/release.py licenses      THIRD_PARTY_LICENSES.md: each pinned package's license
    py scripts/release.py check         the lock and the report match what is installed; no copyleft and
                                        no unknown license (exit 1 otherwise; CI runs it)
    py scripts/release.py wheelhouse DIR   the casestrata wheel and every pinned wheel in DIR
                                        (downloads the pinned wheels: run where the network is allowed)
    py scripts/release.py offline DIR [--from-cache]
                                        a fresh environment installed from DIR with no network
                                        (``--no-index --find-links DIR --require-hashes``), then
                                        ``casestrata --help`` and ``casestrata init`` run in it

The pins come from the environment that runs this script (``importlib.metadata``): the closure of
``casestrata``'s own requirements with their environment markers. Hashes come from ``uv pip compile
--generate-hashes`` over those pins. ``uv.lock`` is not committed (decision 2); ``requirements.lock`` is.
"""
from __future__ import annotations

import argparse
import importlib.metadata as metadata
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements.lock"
REPORT = ROOT / "THIRD_PARTY_LICENSES.md"
COPYLEFT = re.compile(r"\b(A?GPL|LGPL|EUPL|SSPL|CC-BY-SA)\b|General Public License|Affero", re.IGNORECASE)
WEAK = re.compile(r"\bMPL\b|Mozilla Public", re.IGNORECASE)
PLATFORMS = ({"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt"},
             {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix"})
PIN = re.compile(r"^([A-Za-z0-9_.\-]+)==([^\s;\\]+)")


def _name(text: str) -> str:
    return re.sub(r"[-_.]+", "-", text).lower()


def closure(root: str = "casestrata") -> dict[str, metadata.Distribution]:
    """The installed distributions ``root`` needs on any supported platform (no extras)."""
    found: dict[str, metadata.Distribution] = {}
    todo = [(root, ())]
    while todo:
        name, extras = todo.pop()
        dist = metadata.distribution(name)
        key = _name(dist.metadata["Name"])
        if key in found and not extras:
            continue
        found[key] = dist
        for text in dist.requires or ():
            req = Requirement(text)
            wanted = any(req.marker is None or req.marker.evaluate({**default_environment(), **p, "extra": e})
                         for p in PLATFORMS for e in (*extras, ""))
            if not wanted:
                continue
            try:
                metadata.distribution(req.name)
            except metadata.PackageNotFoundError:
                continue   # a platform's dependency not installed here (tzdata on Linux, ...)
            todo.append((req.name, tuple(req.extras)))
    found.pop(_name(root), None)
    return dict(sorted(found.items()))


def license_of(dist: metadata.Distribution) -> str:
    meta = dist.metadata
    if meta.get("License-Expression"):
        return meta["License-Expression"]
    text = (meta.get("License") or "").strip()
    if text and len(text) < 80 and "\n" not in text:
        return text
    classifiers = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or () if c.startswith("License ::")]
    return "; ".join(classifiers) or (text.splitlines()[0][:80] if text else "unknown")


def pins_text(found: dict[str, metadata.Distribution]) -> str:
    lines = []
    for dist in found.values():
        line = f"{dist.metadata['Name']}=={dist.version}"
        if _name(dist.metadata["Name"]) == "tzdata":
            line += "; sys_platform == 'win32'"
        lines.append(line)
    return "\n".join(lines) + "\n"


def pins_of(text: str) -> dict[str, str]:
    """The pins of a lock that apply here: a line whose marker does not hold on this platform
    (``tzdata ; sys_platform == 'win32'`` on Linux) is not expected to be installed."""
    from packaging.markers import Marker

    out = {}
    for line in text.splitlines():
        m = PIN.match(line.strip())
        if not m:
            continue
        marker = line.split(";", 1)[1].rstrip(" \\") if ";" in line else ""
        if marker.strip() and not Marker(marker.strip()).evaluate():
            continue
        out[_name(m.group(1))] = m.group(2)
    return out


def write_lock(found: dict[str, metadata.Distribution]) -> None:
    with tempfile.TemporaryDirectory(prefix="cs-lock-") as scratch:
        pins = Path(scratch) / "pins.txt"
        pins.write_text(pins_text(found), encoding="utf-8")
        out = Path(scratch) / "requirements.lock"
        command = ["uv", "pip", "compile", str(pins), "--generate-hashes", "--no-header", "--no-annotate", "--python-version",
                   f"{sys.version_info.major}.{sys.version_info.minor}", "-o", str(out)]
        done = subprocess.run(command + ["--offline"], capture_output=True, text=True)
        if done.returncode != 0:   # the cache does not hold every wheel's hashes: ask the index
            done = subprocess.run(command, capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit(done.stderr)
        body = out.read_text(encoding="utf-8").replace(str(pins), "pins")
    header = ("# CaseStrata 1.0.0 runtime dependencies, pinned with hashes (scripts/release.py lock).\n"
              "# Install: pip install --require-hashes -r requirements.lock, then the casestrata wheel with --no-deps.\n")
    LOCK.write_text(header + body, encoding="utf-8", newline="\n")


def report_text(found: dict[str, metadata.Distribution]) -> str:
    rows = ["# Third-party licenses", "",
            "CaseStrata itself is Apache-2.0 (`LICENSE`). The runtime dependencies below are pinned in "
            "`requirements.lock`; this table is made by `scripts/release.py licenses`. No Sigma rules are "
            "shipped (decision item 10).", "",
            "| Package | Version | License | Note |", "|---|---|---|---|"]
    for dist in found.values():
        text = license_of(dist)
        note = "copyleft: review before shipping" if COPYLEFT.search(text) else (
            "file-level copyleft (MPL): unmodified use is fine" if WEAK.search(text) else "")
        rows.append(f"| {dist.metadata['Name']} | {dist.version} | {text} | {note} |")
    return "\n".join(rows) + "\n"


def check(found: dict[str, metadata.Distribution]) -> list[str]:
    problems = []
    installed = {k: d.version for k, d in found.items()}
    locked = pins_of(LOCK.read_text(encoding="utf-8")) if LOCK.is_file() else {}
    if locked != installed:
        problems.append(f"requirements.lock does not match the installed environment: "
                        f"{sorted(set(locked.items()) ^ set(installed.items()))[:6]}")
    if not REPORT.is_file() or REPORT.read_text(encoding="utf-8") != report_text(found):
        problems.append("THIRD_PARTY_LICENSES.md does not match the installed environment")
    for dist in found.values():
        text = license_of(dist)
        if text == "unknown":
            problems.append(f"{dist.metadata['Name']} has no license stated")
        elif COPYLEFT.search(text):
            problems.append(f"{dist.metadata['Name']} is copyleft ({text})")
    return problems


def _python(env: Path) -> Path:
    return env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def wheelhouse(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(["uv", "build", "--wheel", "-o", str(folder)], cwd=ROOT, check=True)
    subprocess.run([sys.executable, "-m", "pip", "download", "--only-binary=:all:", "--require-hashes",
                    "--no-deps", "-r", str(LOCK), "-d", str(folder)], check=True)


def offline(folder: Path, from_cache: bool = False) -> None:
    """``from_cache``: the dependency wheels come from uv's local cache instead of the wheelhouse
    (still no network: ``--offline``); for a machine that installed the pins once before."""
    wheels = sorted(folder.glob("casestrata-*.whl"))
    if not wheels:
        raise SystemExit(f"no casestrata wheel in {folder}")
    with tempfile.TemporaryDirectory(prefix="cs-offline-") as scratch:
        env = Path(scratch) / "env"
        subprocess.run(["uv", "venv", "--offline", "--python", f"{sys.version_info.major}.{sys.version_info.minor}",
                        str(env)], check=True)
        source = [] if from_cache else ["--no-index", "--find-links", str(folder)]
        subprocess.run(["uv", "pip", "install", "--python", str(_python(env)), "--offline", *source,
                        "--require-hashes", "-r", str(LOCK)], check=True)
        subprocess.run(["uv", "pip", "install", "--python", str(_python(env)), "--offline", "--no-index",
                        "--no-deps", str(wheels[-1])], check=True)
        subprocess.run([str(_python(env)), "-I", "-m", "casestrata", "--help"], check=True, capture_output=True)
        subprocess.run([str(_python(env)), "-I", "-m", "casestrata", "init", str(Path(scratch) / "case"),
                        "--passphrase-later"], check=True, capture_output=True)
    print("offline install: ok")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("lock", "licenses", "check", "wheelhouse", "offline"))
    parser.add_argument("folder", nargs="?", type=Path)
    parser.add_argument("--from-cache", action="store_true", help="offline: dependency wheels from uv's cache")
    args = parser.parse_args(argv)
    if args.command in ("wheelhouse", "offline"):
        if args.folder is None:
            parser.error(f"{args.command} needs a folder")
        if args.command == "wheelhouse":
            wheelhouse(args.folder)
        else:
            offline(args.folder, args.from_cache)
        return 0
    if shutil.which("uv") is None and args.command == "lock":
        raise SystemExit("uv is needed to hash the lock")
    found = closure()
    if args.command == "lock":
        write_lock(found)
    elif args.command == "licenses":
        REPORT.write_text(report_text(found), encoding="utf-8", newline="\n")
    else:
        problems = check(found)
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
