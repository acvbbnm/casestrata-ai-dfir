"""A stand-in for the Docker client (tests/test_core_sprint2a_tools.py, test_core_sprint2b_tools.py):
``fake_docker.py SEEN TOOL <docker args>``, TOOL the stand-in of the program in the image (fake_tshark.py, fake_vol3.py,
fake_yara.py).

``image inspect --format {{.Id}} IMAGE`` prints an image ID; ``run ... --entrypoint PROGRAM IMAGE ARGS`` checks the
isolation flags are there, maps /in, /out and /rules (or a file under it) to what was given with -v, and runs TOOL with
the arguments so mapped, its standard output passed through. A version call (``--version``, ``-h``) is passed on alone;
any other is given ``<tool>_seen.json`` beside SEEN first. Every call is added to SEEN (a JSON list); the mounts of a
run are kept in ``mounts`` of its entry in ``docker_mounts.json`` beside SEEN.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

IMAGE_ID = "sha256:" + "ab" * 32
VERSION = ("--version", "-h", "--help", "-V")
ISOLATION = ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges")


def main(argv: list[str]) -> int:
    seen, tool, *args = argv
    calls = json.loads(Path(seen).read_text(encoding="utf-8")) if Path(seen).exists() else []
    calls.append(args)
    Path(seen).write_text(json.dumps(calls), encoding="utf-8")
    if args[:2] == ["image", "inspect"]:
        if args[-1] == "missing:latest":
            sys.stderr.write("Error: No such image: missing:latest\n")
            return 1
        print(IMAGE_ID)
        return 0
    if args[:1] == ["rm"]:
        return 0
    assert args[0] == "run", args
    assert all(flag in args for flag in ISOLATION), args
    volumes: dict[str, tuple[str, bool]] = {}
    i = 1
    while args[i] != "--entrypoint":
        if args[i] == "-v":
            host, _, rest = args[i + 1].rpartition(":/")
            ro = rest.endswith(":ro")
            volumes["/" + (rest[:-3] if ro else rest)] = (host, ro)
            i += 2
            continue
        i += 1 if args[i] not in ("--name", "--tmpfs") else 2
    mounts_file = Path(seen).with_name("docker_mounts.json")
    mounts = json.loads(mounts_file.read_text(encoding="utf-8")) if mounts_file.exists() else []
    mounts.append({target: {"host": host, "ro": ro} for target, (host, ro) in volumes.items()})
    mounts_file.write_text(json.dumps(mounts), encoding="utf-8")
    program, _image, *rest = args[i + 1:]
    mapped = []
    for arg in rest:
        # a path may follow a prefix in one argument: 7-Zip's -o/out/..., tshark's http,/out/...
        prefix = next((p for p in ("-o",) if arg.startswith(p + "/")), "")
        if not prefix and "," in arg and arg.split(",", 1)[1].startswith("/"):
            prefix = arg.split(",", 1)[0] + ","
        arg = arg[len(prefix):]
        for target, (host, _) in sorted(volumes.items(), key=lambda kv: -len(kv[0])):
            if arg == target:
                arg = host
                break
            if arg.startswith(target + "/"):
                arg = str(Path(host) / arg[len(target) + 1:])
                break
        mapped.append(prefix + arg)
    if len(mapped) == 1 and mapped[0] in VERSION:
        pass
    else:
        name = Path(tool).stem.removeprefix("fake_")
        mapped = [str(Path(seen).with_name(f"{name}_seen.json")), *mapped]
    return subprocess.run([sys.executable, "-I", tool, *mapped], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
