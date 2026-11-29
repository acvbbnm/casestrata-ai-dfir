"""The shared screen comes up with the AI (Phase E, E7, docs/design/PRODUCT_FLOW_AND_UI.md 1 step 2).

When the MCP server starts for a case, it makes sure a viewer is running for that case and opens it in
the default browser. The viewer is a process of its own: it holds the approval key in its memory after
a person unlocks it, and the MCP process never shares that memory (design spec 3.2). A running viewer
writes ``viewer.json`` (its port and process id) into the case folder and removes it when it stops;
the launcher reuses a viewer that answers on that port, with that process id and this case's ID,
rather than starting a second one.
"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import time
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STATE = "viewer.json"
WAIT_S = 20.0


def write_state(case_dir: str | os.PathLike[str], port: int) -> Path:
    """Called by the viewer when it serves: where to find it."""
    path = Path(case_dir) / STATE
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"port": int(port), "pid": os.getpid(), "url": f"http://127.0.0.1:{int(port)}/",
                               "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}),
                   encoding="utf-8")
    os.replace(tmp, path)
    return path


def clear_state(case_dir: str | os.PathLike[str]) -> None:
    """Called by the viewer when it stops (only its own entry)."""
    path = Path(case_dir) / STATE
    try:
        if json.loads(path.read_text(encoding="utf-8")).get("pid") == os.getpid():
            path.unlink()
    except (OSError, ValueError):
        pass


def case_uid(case_dir: str | os.PathLike[str]) -> str | None:
    """The case's own ID (the one its databases carry), or None when it cannot be read."""
    from contextlib import closing
    from casestrata.core import connect
    from casestrata.core.errors import CaseStrataError
    try:
        with closing(connect.open_evidence(case_dir, "viewer")) as ev:
            return connect.read_format(ev, "evidence")[1]
    except (CaseStrataError, OSError):
        return None


def _answers(port: int, uid: str, pid: Any) -> bool:
    """The viewer on the port is the one that wrote the state file, and it serves this case: a file
    left behind by a viewer that did not stop cleanly may name a port another case's viewer now has."""
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
        conn.request("GET", "/api/changes", headers={"Host": f"127.0.0.1:{port}"})
        reply = conn.getresponse()
        body = json.loads(reply.read(65536)) if reply.status == 200 else {}
        conn.close()
    except (OSError, ValueError):
        return False
    return isinstance(body, dict) and body.get("case_uid") == uid and body.get("pid") == pid


def running(case_dir: str | os.PathLike[str]) -> str | None:
    """The URL of a viewer of this case that answers now; None when there is none."""
    try:
        state: dict[str, Any] = json.loads((Path(case_dir) / STATE).read_text(encoding="utf-8"))
        port = int(state["port"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    uid = case_uid(case_dir)
    if uid is None or not 0 < port < 65536:
        return None
    return f"http://127.0.0.1:{port}/" if _answers(port, uid, state.get("pid")) else None


def ensure(case_dir: str | os.PathLike[str], *, browser: bool = True, wait_s: float = WAIT_S) -> str | None:
    """A viewer for the case: the running one, or a new one started apart from this process (and then
    opened in the browser). None when it did not come up in time."""
    case_dir = Path(case_dir).resolve()
    found = running(case_dir)
    if found:
        return found
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    subprocess.Popen([sys.executable, "-m", "casestrata", "viewer", str(case_dir), "--port", "0"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=flags, close_fds=True, start_new_session=sys.platform != "win32")
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        found = running(case_dir)
        if found:
            if browser:
                webbrowser.open(found + "#map")
            return found
        time.sleep(0.25)
    return None
