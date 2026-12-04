"""``casestrata app WORKSPACE``: the cases of one folder, and a new case made there (Sprint 2A, 2-1).

A person who starts the program sees the cases under the workspace folder (each folder that holds an
``evidence.sqlite``) and can make a new one: its name, the folder of the evidence, and a folder of Sigma
rules if they have one. Opening a case starts its own viewer, a process of its own with its own port
(``launch.ensure``): the databases, the unlocked approval key and an AI's MCP session of one case are
never in the process of another. The home page only names cases and starts their viewers.

A new case is made without a passphrase. What the person gave is written to ``app.json`` in the case
folder (the evidence folder and the rules), and the viewer of the case, on its first screen, asks for the
passphrase and for the signature that registers the evidence folder as a root; from there the viewer's
own engine reads it (``viewer --engine``). Nothing of the evidence is read before that signature.

The server listens on 127.0.0.1 alone and answers only a ``Host`` of its own port; a request that makes
something must come from its own page (``Origin``), as the viewer's do.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import threading
import webbrowser
from collections.abc import Mapping
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from casestrata.core import connect, launch
from casestrata.core.accessor import overlap
from casestrata.core.errors import CaseStrataError
from casestrata.core.store import casedir

APP_FILE = "app.json"
BODY_MAX = 64 * 1024
HOME_PAGE = "home.html"
# A case's folder name: letters (Hangul too), digits, and ". _ -" and spaces inside; it does not end in a
# dot or a space (Windows drops them) and is no name Windows keeps for a device.
NAME = re.compile(r"[0-9A-Za-z가-힣][0-9A-Za-z가-힣._ -]{0,62}[0-9A-Za-z가-힣_-]|[0-9A-Za-z가-힣]")
DEVICES = re.compile(r"(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", re.IGNORECASE)
LOCAL_PATH = re.compile(r"[A-Za-z]:[\\/]")       # a drive letter: no share is called to look at it
RULES_MAX = 8


def _invalid(message: str, **detail: Any) -> CaseStrataError:
    return CaseStrataError("E_INVALID_PARAMS", message, detail or None)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_app(case_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """What a person gave when the case was made on the home page (``app.json``); empty when it was made
    another way or the file cannot be read."""
    try:
        found = json.loads((Path(case_dir) / APP_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(found, dict):
        return {}
    out: dict[str, Any] = {}
    if isinstance(found.get("original"), str):
        out["original"] = found["original"]
    rules = found.get("rules")
    if isinstance(rules, list) and all(isinstance(r, str) for r in rules):
        out["rules"] = rules[:RULES_MAX]
    return out


def _folder(value: Any, what: str) -> str:
    """A folder a person typed: an absolute path on a drive of this PC that is a folder. A share
    (``\\\\host\\...``) is refused before anything is asked of it: looking at it would send this PC's
    credentials to that host."""
    if not isinstance(value, str) or not value.strip():
        raise _invalid(f"{what} 경로를 적어 주세요", field=what)
    text = value.strip().strip('"')
    if "\x00" in text or not (LOCAL_PATH.match(text) if os.name == "nt" else text.startswith("/")):
        raise _invalid(f"{what}는 이 PC 드라이브의 전체 경로입니다(공유 폴더는 받지 않습니다)", field=what)
    # a drive letter mapped to a share is a share: asked nothing of before it is refused
    if os.name == "nt" and connect._drive_type(text[:2] + "\\") == connect._DRIVE_REMOTE:
        raise _invalid(f"{what}가 네트워크 드라이브에 있습니다(공유 폴더는 받지 않습니다)", field=what)
    if not os.path.isdir(text):
        raise _invalid(f"{what} 폴더가 없습니다", field=what, path=text[:200])
    return os.path.abspath(text)


def _linked(entry: os.stat_result) -> bool:
    """A symbolic link, or on Windows any reparse point (a junction, a mount point) as ``lstat`` sees it."""
    return stat.S_ISLNK(entry.st_mode) or bool(getattr(entry, "st_file_attributes", 0)
                                               & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


class Workspace:
    """The cases of one folder. A case is a folder in it, never a link out of it: a junction or a symbolic
    link under the workspace is neither listed, opened nor made a case through."""

    def __init__(self, folder: str | os.PathLike[str]) -> None:
        path = connect.check_case_dir(folder)     # a local folder, as a case folder must be
        if not path.is_dir():
            raise CaseStrataError("E_NOT_FOUND", "워크스페이스 폴더가 없습니다", {"path": str(path)})
        self.folder = path.resolve()

    def _case(self, name: Any) -> Path:
        if not isinstance(name, str) or not NAME.fullmatch(name) or DEVICES.fullmatch(name):
            raise _invalid("사건 이름은 한글·영문·숫자와 '. _ -'·공백, 64자까지입니다", field="name")
        case = self.folder / name
        try:
            entry = os.lstat(case)
        except FileNotFoundError:
            entry = None
        if entry is not None and _linked(entry):
            raise _invalid("그 이름은 워크스페이스 밖을 가리키는 링크입니다", field="name")
        if not case.resolve().is_relative_to(self.folder):
            raise _invalid("사건 폴더는 워크스페이스 안에 있어야 합니다", field="name")
        return case

    def cases(self) -> list[dict[str, Any]]:
        out = []
        try:
            children = sorted(os.scandir(self.folder), key=lambda e: e.name.lower())
        except OSError:
            children = []
        for child in children:
            try:
                linked = _linked(child.stat(follow_symlinks=False))
            except OSError:
                continue
            if linked or not child.is_dir(follow_symlinks=False) \
                    or not (Path(child.path) / "evidence.sqlite").is_file():
                continue
            out.append({"name": child.name, **self._about(Path(child.path))})
        return out

    @staticmethod
    def _about(case: Path) -> dict[str, Any]:
        about: dict[str, Any] = {"viewer": launch.running(case), "app": read_app(case)}
        try:
            with closing(connect.open_evidence(case, "viewer")) as ev:
                about["case_uid"] = connect.read_format(ev, "evidence")[1]
                about["roots"] = ev.execute("SELECT count(*) FROM evidence_roots").fetchone()[0]
                about["events"] = ev.execute("SELECT coalesce(sum(events_emitted), 0) FROM streams "
                                             "WHERE sealed = 1").fetchone()[0]
        except (CaseStrataError, OSError, Exception) as exc:    # a case of another version, a locked file
            about["error"] = getattr(exc, "code", type(exc).__name__)
        return about

    def create(self, name: Any, original: Any, rules: Any = None) -> dict[str, Any]:
        """Make the case folder and its databases, write what the person gave, start its viewer."""
        case = self._case(name)
        source = _folder(original, "원본 폴더")
        given = [] if rules in (None, "", []) else rules if isinstance(rules, list) else [rules]
        if len(given) > RULES_MAX:
            raise _invalid(f"룰 폴더는 {RULES_MAX}개까지입니다", field="rules")
        folders = [_folder(r, "룰 폴더") for r in given]
        if os.path.lexists(case):
            raise _invalid("같은 이름의 폴더가 워크스페이스에 있습니다", field="name")
        overlap.check_overlap(source, case)       # E_OUTPUT_UNDER_INPUT before anything is made
        case_uid = casedir.create(case)
        tmp = case / (APP_FILE + ".tmp")
        tmp.write_text(json.dumps({"original": source, "rules": folders, "created_at": _now()}, ensure_ascii=False),
                       encoding="utf-8")
        os.replace(tmp, case / APP_FILE)
        return {"name": case.name, "case_uid": case_uid, "url": self._start(case)}

    def open(self, name: Any) -> dict[str, Any]:
        case = self._case(name)
        if not (case / "evidence.sqlite").is_file():
            raise CaseStrataError("E_NOT_FOUND", "그런 사건이 없습니다", {"name": str(name)[:64]})
        return {"name": case.name, "url": self._start(case)}

    @staticmethod
    def _start(case: Path) -> str:
        url = launch.ensure(case, browser=False, engine=True)
        if url is None:
            raise CaseStrataError("E_BUSY_RETRY", "사건 화면이 제때 뜨지 않았습니다. 다시 열어 주세요")
        return url


class Handler(BaseHTTPRequestHandler):
    server_version = "CaseStrata"
    protocol_version = "HTTP/1.1"
    timeout = 30.0
    workspace: Workspace

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _origin_ok(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Origin") in (f"http://127.0.0.1:{port}", f"http://localhost:{port}")

    def _send(self, status: int, body: Any, content_type: str = "application/json; charset=utf-8") -> None:
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _answer(self, method: str, path: str, body: Mapping[str, Any]) -> tuple[int, Any]:
        try:
            if (method, path) == ("GET", "/api/workspace"):
                return 200, {"folder": str(self.workspace.folder), "cases": self.workspace.cases()}
            if (method, path) == ("POST", "/api/cases"):
                return 200, self.workspace.create(body.get("name"), body.get("original"), body.get("rules"))
            if (method, path) == ("POST", "/api/cases/open"):
                return 200, self.workspace.open(body.get("name"))
            raise CaseStrataError("E_NOT_FOUND", "그런 경로가 없습니다", {"path": path[:200]})
        except CaseStrataError as exc:
            return exc.to_http()
        except OSError as exc:
            return CaseStrataError("E_STORAGE", "파일을 읽거나 쓰지 못했습니다",
                                   {"os_error": exc.strerror or type(exc).__name__}).to_http()

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._send(*CaseStrataError("E_ORIGIN_REJECTED", "Host is not this server's").to_http())
        path = urlsplit(self.path).path
        if path.startswith("/api/"):
            return self._send(*self._answer("GET", path, {}))
        from casestrata.core import viewer
        target = viewer.static_file(HOME_PAGE if path in ("", "/") else path)
        if target is None:
            return self._send(*CaseStrataError("E_NOT_FOUND", "no such file").to_http())
        kind = {".html": "text/html", ".js": "text/javascript", ".css": "text/css",
                ".svg": "image/svg+xml"}.get(target.suffix, "application/octet-stream")
        return self._send(200, target.read_bytes(), kind + ("; charset=utf-8" if kind.startswith("text/") else ""))

    def do_POST(self) -> None:
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if not 0 <= size <= BODY_MAX:
            self.close_connection = True
            return self._send(*_invalid(f"the body is 0 to {BODY_MAX} bytes").to_http())
        data = self.rfile.read(size)
        if not self._host_ok() or not self._origin_ok():
            return self._send(*CaseStrataError("E_ORIGIN_REJECTED", "a change comes from this page").to_http())
        try:
            body = json.loads(data or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._send(*_invalid("본문은 JSON 객체입니다").to_http())
        return self._send(*self._answer("POST", urlsplit(self.path).path, body))


def serve(folder: str | os.PathLike[str], port: int = 0) -> ThreadingHTTPServer:
    """The home page of ``folder`` on 127.0.0.1 (``port`` 0: any free one). Stop it with ``shutdown()``."""
    bound = type("WorkspaceHandler", (Handler,), {"workspace": Workspace(folder)})
    server = ThreadingHTTPServer(("127.0.0.1", port), bound)
    threading.Thread(target=server.serve_forever, name="casestrata-home", daemon=True).start()
    return server


def edge() -> Path | None:
    """Microsoft Edge where Windows installs it, for a window of its own without an address bar. It is
    looked for in those two places only, not on the search path."""
    for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES")):
        if base:
            found = Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if found.is_file():
                return found
    return None


def open_window(url: str, *, app_window: bool) -> str:
    """Show ``url``: in an Edge app window when asked for and Edge is there, else in the default browser.
    Returns which ("edge" or "browser")."""
    found = edge() if app_window else None
    if found is not None:
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        subprocess.Popen([str(found), f"--app={url}"], shell=False, stdin=subprocess.DEVNULL,   # noqa: S603
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags, close_fds=True)
        return "edge"
    webbrowser.open(url)
    return "browser"
