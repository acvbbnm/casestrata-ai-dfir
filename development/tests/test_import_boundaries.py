"""Import boundaries of the core (docs/spec/04_ARCHITECTURE_API_FUNCTIONS.md 2.2).

Static checks over the source text; nothing is imported or executed. Phase 0 skeleton:

- each rule is a checker over ``{dotted module name: source}``,
- each checker is first run on a few lines of made-up source, so a rule that cannot fail is noticed,
- then it is run on the real tree. The core is held to the rule strictly. Evidence Atlas modules that were
  replaced in a later phase were listed as legacy: the list may only shrink.

Rules 3 and 6 have no code to look at yet. ``PENDING`` names what they wait for; the day one of
those modules appears, ``test_pending_rules_have_nothing_to_check_yet`` fails and points here.

The worker rule is not one of the numbered six: the process that parses evidence opens no database
(design spec 5.5), so nothing the worker module reaches by imports may import one, or the network.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "casestrata"
CORE = f"{PACKAGE}.core"

ANALYSIS_MODULES = ("crossref", "lateral", "anomaly", "candidates", "contradictions", "report", "map", "mcp_server")
PARSER_FORBIDDEN = ("sqlite3", f"{CORE}.connect", f"{CORE}.store", f"{CORE}.normalize", f"{CORE}.timeliner",
                    "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "requests")
WORKER = f"{CORE}.worker"
WORKER_FORBIDDEN = ("sqlite3", f"{CORE}.connect", f"{CORE}.store",
                    "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "requests")
ROW_MODULES = (f"{CORE}.store.query", f"{CORE}.query")
BARE_COLLECTIONS = {"list", "List", "set", "Set", "frozenset", "Sequence", "Iterable", "Iterator", "Generator",
                    "Cursor"}

# Evidence Atlas modules that still break a rule. They were replaced or converted by Phase C.
# Remove a name when its module stops breaking the rule.
LEGACY_CONNECT: set[str] = set()   # the Evidence Atlas modules were removed in Phase D; the lists stay empty
LEGACY_TIME: set[str] = set()

RAWSTORE = f"{CORE}.store.rawstore"
# Evidence that is a SQLite database (browser history, Windows Timeline): the one parser module that may
# import sqlite3, open a database (a copy in the worker's folder) and guard it (ADR 003, design spec 6.1.1).
EVIDENCE_SQLITE = f"{CORE}.parsers.sqlite_evidence"
# The raw view API, the re-normalize job and phrase-search verification (design spec 3.4).
# Name the three modules here when they are written; anything else importing the raw store fails.
RAWSTORE_IMPORTERS: set[str] = {f"{CORE}.raw_view", f"{CORE}.ingest.renormalize", f"{CORE}.query.search"}
# Tools outside the package that may use the unguarded connection: the bench drops and rebuilds indexes.
ADMIN_USERS = {f"{CORE}.store.casedir", f"{CORE}.store.migrate", "scripts.bench_core"}

PENDING: dict[str, str] = {}   # rule 3's module (core/seal.py) arrived in Phase D


# --- reading the tree ------------------------------------------------------------------------------

def read_tree() -> dict[str, str]:
    """The package, plus ``scripts/`` as ``scripts.<name>`` (tools that import the package)."""
    sources = {}
    for folder in (PACKAGE, "scripts"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            parts = list(path.relative_to(ROOT).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            sources[".".join(parts)] = path.read_text(encoding="utf-8")
    return sources


def is_package(name: str, sources: dict[str, str]) -> bool:
    return any(other.startswith(name + ".") for other in sources)


def bindings(name: str, tree: ast.AST, package: bool) -> dict[str, str]:
    """Local name -> dotted origin, for every import statement in the module (any depth)."""
    bound = {}
    base = name.split(".") if package else name.split(".")[:-1]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    bound[alias.asname] = alias.name
                else:
                    bound[alias.name.split(".")[0]] = alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                anchor = base[:len(base) - (node.level - 1)]
                module = ".".join(anchor + (node.module.split(".") if node.module else []))
            else:
                module = node.module or ""
            for alias in node.names:
                bound[alias.asname or alias.name] = f"{module}.{alias.name}"
    return bound


def imported(name: str, tree: ast.AST, package: bool) -> set[str]:
    """Dotted names the module imports. ``from a import b`` counts as both ``a`` and ``a.b``."""
    out = set()
    base = name.split(".") if package else name.split(".")[:-1]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                anchor = base[:len(base) - (node.level - 1)]
                module = ".".join(anchor + (node.module.split(".") if node.module else []))
            else:
                module = node.module or ""
            out.add(module)
            out.update(f"{module}.{alias.name}" for alias in node.names)
    return out


def dotted(node: ast.AST, bound: dict[str, str]) -> str | None:
    """``sq.connect`` -> ``sqlite3.connect`` when ``sq`` was bound by ``import sqlite3 as sq``."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([bound.get(node.id, node.id), *reversed(parts)])


def under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix + ".")


def modules(sources: dict[str, str]):
    for name, source in sources.items():
        tree = ast.parse(source)
        package = is_package(name, sources)
        yield name, tree, bindings(name, tree, package), imported(name, tree, package)


# --- the rules -------------------------------------------------------------------------------------

def rule1_analysis_modules_stay_off_the_database(sources: dict[str, str]) -> list[str]:
    found = []
    for name, _, _, imports in modules(sources):
        # the analyses (core/analysis) are all bound by it, whatever their names
        if not (any(under(name, f"{PACKAGE}.{m}") or under(name, f"{CORE}.{m}") for m in ANALYSIS_MODULES)
                or under(name, f"{CORE}.analysis")):
            continue
        for target in sorted(imports):
            if under(target, "sqlite3") or under(target, f"{CORE}.store.rawstore"):
                found.append(f"{name} imports {target}")
    return found


def rule2_parsers_stay_pure(sources: dict[str, str]) -> list[str]:
    found = []
    for name, _, _, imports in modules(sources):
        if not under(name, f"{CORE}.parsers"):
            continue
        for target in sorted(imports):
            if name == EVIDENCE_SQLITE and target == "sqlite3":
                continue
            if any(under(target, banned) for banned in PARSER_FORBIDDEN):
                found.append(f"{name} imports {target}")
    return found


def worker_stays_off_the_database(sources: dict[str, str]) -> list[str]:
    """What the worker module reaches by imports, and which of it imports a database or the network.

    Importing ``a.b.c`` runs ``a`` and ``a.b`` first, so the packages on the way are reached too.
    """
    graph = {name: imports for name, _, _, imports in modules(sources)}
    seen, queue = set(), [WORKER] if WORKER in sources else []
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        for target in graph[current]:
            parts = target.split(".")
            queue.extend(name for name in (".".join(parts[:end]) for end in range(1, len(parts) + 1))
                         if name in sources)
    return [f"{WORKER} reaches {name}, which imports {target}"
            for name in sorted(seen) for target in sorted(graph[name])
            if any(under(target, banned) for banned in WORKER_FORBIDDEN)
            and not (name == EVIDENCE_SQLITE and target == "sqlite3")]


def rule3_sign_is_out_of_reach_of_mcp(sources: dict[str, str]) -> list[str]:
    """Module-level reachability: stricter than the call graph the spec asks for, and cheaper."""
    seal = f"{CORE}.seal"
    graph, users = {}, set()
    for name, tree, bound, imports in modules(sources):
        graph[name] = {target for target in imports if target in sources}
        if name == seal:
            continue
        if f"{seal}.sign" in bound.values():  # "from .seal import sign" is a use even before the call
            users.add(name)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Attribute, ast.Name)) and dotted(node, bound) == f"{seal}.sign":
                users.add(name)
    found = []
    for start in (f"{PACKAGE}.mcp_server", f"{CORE}.mcp_server"):
        seen, queue = set(), [start] if start in sources else []
        while queue:
            current = queue.pop()
            if current in seen:
                continue
            seen.add(current)
            queue.extend(graph.get(current, ()))
        found.extend(f"{start} reaches {user}, which uses seal.sign" for user in sorted(seen & users))
    return found


OPENERS = ("sqlite3.connect", "sqlite3.dbapi2.connect")
CONNECTION_CLASSES = ("sqlite3.Connection", "sqlite3.dbapi2.Connection")


def rule4_connect_call_sites(sources: dict[str, str]) -> set[str]:
    """Modules that can open a database themselves.

    Any mention of ``sqlite3.connect`` counts, not only a call: ``opener = sqlite3.connect`` is a
    call waiting to happen. ``sqlite3.Connection`` is everywhere as a type, so only calling it counts.
    A static check cannot follow every alias; what it cannot see is the same class as threat T3.
    """
    sites = set()
    for name, tree, bound, _ in modules(sources):
        if any(origin in OPENERS for origin in bound.values()):
            sites.add(name)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Attribute, ast.Name)) and dotted(node, bound) in OPENERS:
                sites.add(name)
            elif isinstance(node, ast.Call) and dotted(node.func, bound) in CONNECTION_CLASSES:
                sites.add(name)
    return sites


def guard_escape_sites(sources: dict[str, str]) -> dict[str, set[str]]:
    """Who can take a connection out of the factory's guard (belongs to rule 4).

    ``set_authorizer`` replaces or removes the statement guard, ``open_admin`` hands out a connection
    that never had one, ``_connect`` is the factory's inside, and ``migration_statements`` swaps the
    authorizer and removes it on the way out. All are plain Python calls the database cannot refuse.
    """
    functions = ("open_admin", "_connect", "migration_statements")
    sites: dict[str, set[str]] = {"set_authorizer": set(), **{function: set() for function in functions}}
    for name, tree, bound, _ in modules(sources):
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "set_authorizer":
                sites["set_authorizer"].add(name)
            if isinstance(node, (ast.Attribute, ast.Name)):
                for function in functions:
                    if dotted(node, bound) == f"{CORE}.connect.{function}":
                        sites[function].add(name)
        for function in functions:
            if f"{CORE}.connect.{function}" in bound.values():
                sites[function].add(name)
    return sites


def rawstore_importers(sources: dict[str, str]) -> set[str]:
    """Modules that can decompress raw payloads (design spec 3.4, rule 2: three places only)."""
    return {name for name, _, _, imports in modules(sources)
            if not under(name, RAWSTORE) and any(under(target, RAWSTORE) for target in imports)}


def rule5_time_conversion_sites(sources: dict[str, str]) -> set[str]:
    sites = set()
    for name, tree, bound, _ in modules(sources):
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "utcfromtimestamp":
                sites.add(name)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "replace":
                for keyword in node.keywords:
                    target = dotted(keyword.value, bound) or ""
                    if keyword.arg == "tzinfo" and (target.endswith("timezone.utc") or target.endswith("UTC")):
                        sites.add(name)
    return sites


def rule6_row_functions_return_envelopes(sources: dict[str, str]) -> list[str]:
    found = []
    for name, tree, _, _ in modules(sources):
        if not any(under(name, prefix) for prefix in ROW_MODULES):
            continue
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name.startswith("_"):
                continue
            if node.returns is None:
                found.append(f"{name}.{node.name} has no return annotation")
                continue
            head = node.returns.value if isinstance(node.returns, ast.Subscript) else node.returns
            label = head.attr if isinstance(head, ast.Attribute) else getattr(head, "id", "")
            variadic_tuple = (label in ("tuple", "Tuple") and isinstance(node.returns, ast.Subscript)
                              and "..." in ast.unparse(node.returns.slice))
            if label in BARE_COLLECTIONS or variadic_tuple:
                found.append(f"{name}.{node.name} returns a bare {ast.unparse(node.returns)}")
    return found


OUTBOUND = ("urllib.request", "urllib3", "http.client", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "poplib",
            "imaplib", "telnetlib", "nntplib", "xmlrpc.client", "ssl", "socket", "websocket", "websockets", "pycurl")
# the core's one use: the launcher asks the case's own viewer on 127.0.0.1 whether it is up (launch.py)
OUTBOUND_ALLOWED = {(f"{CORE}.launch", "http.client")}
TI_BRIDGE = f"{PACKAGE}.ti_bridge"   # the one module that asks a service on the internet (Sprint 3, Pillar 3)


def outbound_clients(sources: dict[str, str]) -> list[tuple[str, str]]:
    """(module, client) for every module that can open a connection out: by importing a client, by reaching one
    through a name it imported (``urllib.request.urlopen`` after ``import urllib``), or by importing one by its
    name (``importlib.import_module('http.client')``). Serving on loopback (``http.server``) is not a client."""
    found = set()
    for name, tree, bound, imports in modules(sources):
        hits = {client for target in imports for client in OUTBOUND if under(target, client)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                root = node
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in bound:      # a local variable called requests is not
                    target = dotted(node, bound) or ""
                    hits.update(client for client in OUTBOUND if under(target, client))
            elif isinstance(node, ast.Call) and dotted(node.func, bound) in ("importlib.import_module", "__import__") \
                    and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                hits.update(client for client in OUTBOUND if under(node.args[0].value, client))
        found.update((name, client) for client in hits if (name, client) not in OUTBOUND_ALLOWED)
    return sorted(found)


# --- the checkers detect what they are for ---------------------------------------------------------

def test_rule1_checker():
    sources = {
        f"{PACKAGE}.crossref": "import sqlite3\n",
        f"{PACKAGE}.lateral": "from sqlite3 import Row\n",
        f"{CORE}.report": "from ..store import rawstore\n",  # a package: one dot would mean report.store
        f"{CORE}.report.kisa": "from casestrata.core.store.rawstore import get_raw\n",
        f"{CORE}.store.rawstore": "import zlib\n",
        f"{CORE}.anomaly": "from casestrata.core.store import query\nimport json\n",
        f"{PACKAGE}.timeline": "import sqlite3\n",  # not one of the named modules
    }
    assert rule1_analysis_modules_stay_off_the_database(sources) == [
        f"{PACKAGE}.crossref imports sqlite3",
        f"{PACKAGE}.lateral imports sqlite3",
        f"{PACKAGE}.lateral imports sqlite3.Row",
        f"{CORE}.report imports {CORE}.store.rawstore",
        f"{CORE}.report.kisa imports {CORE}.store.rawstore",
        f"{CORE}.report.kisa imports {CORE}.store.rawstore.get_raw",
    ]


def test_rule2_checker():
    sources = {
        f"{CORE}.parsers": "",
        f"{CORE}.parsers.evtx": "import struct\nfrom ..errors import CaseStrataError\n",
        f"{CORE}.parsers.bad_db": "from ..store import schema\n",
        f"{CORE}.parsers.bad_time": "from .. import timeliner\n",
        f"{CORE}.parsers.bad_norm": "def parse():\n    from casestrata.core.normalize import fields\n",
        f"{CORE}.parsers.bad_net": "import urllib.request\n",
        f"{CORE}.parsers.bad_sql": "import sqlite3 as sq\n",
        f"{CORE}.normalize.fields": "from ..store import schema\n",  # not a parser
    }
    found = rule2_parsers_stay_pure(sources)
    assert {line.split(" imports ")[0] for line in found} == {
        f"{CORE}.parsers.bad_db", f"{CORE}.parsers.bad_time", f"{CORE}.parsers.bad_norm",
        f"{CORE}.parsers.bad_net", f"{CORE}.parsers.bad_sql"}
    assert f"{CORE}.parsers.bad_norm imports {CORE}.normalize.fields" in found  # found inside a function body


def test_worker_checker():
    sources = {
        PACKAGE: "",
        CORE: "",
        WORKER: "from casestrata.core import frames\nfrom .accessor.source import SpooledSource\n",
        f"{CORE}.frames": "import struct\nfrom .parsers import registry\n",
        f"{CORE}.parsers": "",
        f"{CORE}.parsers.registry": "from .text import TextParser\n",
        f"{CORE}.parsers.text": "import codecs\n",
        f"{CORE}.parsers.unused": "import sqlite3\n",  # nothing the worker imports leads here
        f"{CORE}.accessor": "",
        f"{CORE}.accessor.source": "import io\n",
        f"{CORE}.accessor.spool": "from .. import connect\n",  # a sibling the worker does not import
        f"{CORE}.connect": "import sqlite3\n",
    }
    assert worker_stays_off_the_database(sources) == []
    sources[f"{CORE}.parsers.text"] = "def parse():\n    import sqlite3\n"
    assert worker_stays_off_the_database(sources) == [f"{WORKER} reaches {CORE}.parsers.text, which imports sqlite3"]
    sources[f"{CORE}.parsers.text"] = "from ..accessor.spool import Spool\n"
    assert worker_stays_off_the_database(sources) == [
        f"{WORKER} reaches {CORE}.accessor.spool, which imports {CORE}.connect",
        f"{WORKER} reaches {CORE}.connect, which imports sqlite3"]
    sources[f"{CORE}.parsers.text"] = "import codecs\n"
    sources[f"{CORE}.accessor"] = "from ..store import schema\n"  # the package on the way to accessor.source
    assert worker_stays_off_the_database(sources) == [
        f"{WORKER} reaches {CORE}.accessor, which imports {CORE}.store",
        f"{WORKER} reaches {CORE}.accessor, which imports {CORE}.store.schema"]
    sources[f"{CORE}.accessor"] = ""
    sources[WORKER] += "import urllib.request\n"
    assert worker_stays_off_the_database(sources) == [f"{WORKER} reaches {WORKER}, which imports urllib.request"]
    del sources[WORKER]
    assert worker_stays_off_the_database(sources) == []


def test_rule3_checker():
    sources = {
        f"{CORE}.seal": "def sign(key, row):\n    return b''\ndef verify_chain(key):\n    return []\n",
        f"{CORE}.mcp_server": "from . import expect, seal\nseal.verify_chain(None)\n",
        f"{CORE}.expect": "from . import helper\n",
        f"{CORE}.helper": "from .seal import sign as make_mac\n",
        f"{PACKAGE}.viewer": "from casestrata.core import seal\nseal.sign(None, None)\n",  # a human handler
    }
    assert rule3_sign_is_out_of_reach_of_mcp(sources) == [
        f"{CORE}.mcp_server reaches {CORE}.helper, which uses seal.sign"]
    sources[f"{CORE}.helper"] = "from . import seal\n"
    assert rule3_sign_is_out_of_reach_of_mcp(sources) == []
    sources[f"{CORE}.mcp_server"] += "import casestrata.core.seal as s\ns.sign(1, 2)\n"
    assert rule3_sign_is_out_of_reach_of_mcp(sources) == [
        f"{CORE}.mcp_server reaches {CORE}.mcp_server, which uses seal.sign"]


def test_rule4_checker():
    sources = {
        f"{CORE}.connect": "import sqlite3\nconn = sqlite3.connect(':memory:')\n",
        f"{CORE}.a": "import sqlite3 as sq\ndef f():\n    return sq.connect('x')\n",
        f"{CORE}.b": "from sqlite3 import connect as open_db\nopen_db('x')\n",
        f"{CORE}.c": "import sqlite3\ndef f(conn: sqlite3.Connection):\n    return conn.execute('select 1')\n",
        f"{CORE}.d": "from . import connect\nconnect.open_control('.')\n",
        f"{CORE}.e": "import sqlite3.dbapi2\nsqlite3.dbapi2.connect('x')\n",
        f"{CORE}.f": "import sqlite3\nopener = sqlite3.connect\nconn = opener('x')\n",  # an alias, called later
        f"{CORE}.g": "import sqlite3\nconn = sqlite3.Connection('x.sqlite')\n",  # the class opens a file too
        f"{CORE}.h": "from sqlite3 import connect\n",  # imported, not called yet
        f"{CORE}.i": "from sqlite3 import Connection, Row\ndef f(conn: Connection) -> Row: ...\n",  # types only
    }
    assert rule4_connect_call_sites(sources) == {f"{CORE}.{name}" for name in ("connect", "a", "b", "e", "f", "g", "h")}


def test_guard_escape_checker():
    sources = {
        f"{CORE}.connect": "def open_admin(case_dir, name): ...\ndef _connect(conn):\n    conn.set_authorizer(None)\n",
        f"{CORE}.store.migrate": "from casestrata.core import connect\nconnect.open_admin('.', 'analysis')\n",
        f"{CORE}.store.casedir": "from ..connect import open_admin\n",
        f"{CORE}.expect": "from . import connect as c\nconn = c.open_admin('.', 'analysis')\n",
        f"{CORE}.sneaky": "def f(conn):\n    conn.set_authorizer(lambda *a: 0)\n",
        f"{CORE}.fine": "from . import connect\nconnect.open_analysis('.', 'mcp')\n",
        f"{CORE}.inside": "from . import connect\nconn = connect._connect('.', 'analysis', mode='rw')\n",
        f"{CORE}.inside2": "from .connect import _connect as raw\n",
        "scripts.tool": "from casestrata.core import connect\nconnect.open_admin('.', 'evidence')\n",
        f"{CORE}.unguard": "from . import connect\ndef f(conn):\n    with connect.migration_statements(conn):\n        pass\n",
        f"{CORE}.unguard2": "from .connect import migration_statements as quiet\n",
    }
    assert guard_escape_sites(sources) == {
        "set_authorizer": {f"{CORE}.connect", f"{CORE}.sneaky"},
        "open_admin": {f"{CORE}.store.migrate", f"{CORE}.store.casedir", f"{CORE}.expect", "scripts.tool"},
        "_connect": {f"{CORE}.inside", f"{CORE}.inside2"},
        "migration_statements": {f"{CORE}.unguard", f"{CORE}.unguard2"},
    }


def test_rawstore_checker():
    sources = {
        RAWSTORE: "import zlib\n",
        f"{CORE}.raw_view": "from .store import rawstore\n",
        f"{CORE}.store.query": "from .rawstore import get_raw\n",
        f"{CORE}.reports": "from casestrata.core.store.rawstore import get_raw\n",
        f"{CORE}.expect": "from .store import query\n",
    }
    assert rawstore_importers(sources) == {f"{CORE}.raw_view", f"{CORE}.store.query", f"{CORE}.reports"}


def test_rule5_checker():
    sources = {
        f"{CORE}.timeliner": "from datetime import datetime, timezone\nx = datetime(2026, 1, 1).replace(tzinfo=timezone.utc)\n",
        f"{CORE}.a": "import datetime\nx = datetime.datetime.utcfromtimestamp(0)\n",
        f"{CORE}.b": "import datetime as dt\nx = dt.datetime(2026, 1, 1).replace(tzinfo=dt.timezone.utc)\n",
        f"{CORE}.c": "from datetime import UTC, datetime\nx = datetime(2026, 1, 1).replace(tzinfo=UTC)\n",
        f"{CORE}.d": "from datetime import datetime, timezone\nx = datetime.fromtimestamp(0, tz=timezone.utc)\n",
        f"{CORE}.e": "x = 'a'.replace('a', 'b')\ny = some.replace(tzinfo=None)\n",
    }
    assert rule5_time_conversion_sites(sources) == {f"{CORE}.timeliner", f"{CORE}.a", f"{CORE}.b", f"{CORE}.c"}


def test_rule6_checker():
    sources = {
        f"{CORE}.store.query": (
            "def select_events(filter, page) -> QueryPage: ...\n"
            "def get_event(event_uid) -> Event | None: ...\n"
            "def rows(filter) -> list[Event]: ...\n"
            "def more(filter) -> typing.Iterator[Event]: ...\n"
            "def pairs(filter) -> tuple[Event, ...]: ...\n"
            "def fixed(filter) -> tuple[int, bool]: ...\n"
            "def untyped(filter): ...\n"
            "def _helper(filter) -> list[Event]: ...\n"),
        f"{CORE}.query.search": "def search(text) -> 'QueryPage': ...\ndef raw(text) -> sqlite3.Cursor: ...\n",
        f"{CORE}.coverage": "def unit_coverage(filter) -> tuple[UnitCoverage, ...]: ...\n",  # not evidence rows
    }
    assert rule6_row_functions_return_envelopes(sources) == [
        f"{CORE}.store.query.rows returns a bare list[Event]",
        f"{CORE}.store.query.more returns a bare typing.Iterator[Event]",
        f"{CORE}.store.query.pairs returns a bare tuple[Event, ...]",
        f"{CORE}.store.query.untyped has no return annotation",
        f"{CORE}.query.search.raw returns a bare sqlite3.Cursor",
    ]


def test_outbound_client_checker():
    sources = {
        f"{CORE}.a": "import urllib.request\n",
        f"{CORE}.b": "from urllib import request\n",
        f"{CORE}.c": "import urllib\nurllib.request.urlopen('https://x')\n",
        f"{CORE}.d": "import importlib\nimportlib.import_module('http.client')\n",
        f"{CORE}.e": "from urllib.parse import quote\nrequests = []\nrequests.append(1)\nssl = 1\n",
        f"{CORE}.f": "import socket as s\n",
        f"{CORE}.g": "from http.server import HTTPServer\nfrom http import HTTPStatus\n",
        f"{CORE}.h": "x = __import__('requests')\n",
        f"{CORE}.launch": "import http.client\n",
        f"{CORE}.i": "import http.client\n",
    }
    assert outbound_clients(sources) == [
        (f"{CORE}.a", "urllib.request"), (f"{CORE}.b", "urllib.request"), (f"{CORE}.c", "urllib.request"),
        (f"{CORE}.d", "http.client"), (f"{CORE}.f", "socket"), (f"{CORE}.h", "requests"), (f"{CORE}.i", "http.client")]


# --- the real tree ---------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def sources() -> dict[str, str]:
    found = read_tree()
    assert f"{CORE}.connect" in found and f"{CORE}.mcp_server" in found  # the walk saw the package
    return found


def legacy(names: set[str]) -> set[str]:
    return {name.split(".", 1)[1] for name in names if under(name, PACKAGE) and not under(name, CORE)}


def tools(names: set[str]) -> set[str]:
    return {name for name in names if under(name, "scripts")}


def test_rule1_analysis_modules_do_not_import_sqlite3_or_the_raw_store(sources):
    assert rule1_analysis_modules_stay_off_the_database(sources) == []


def test_rule2_parsers_import_nothing_of_the_database_normalizer_timeliner_or_network(sources):
    assert any(under(name, f"{CORE}.parsers") for name in sources)  # the rule has something to look at
    assert rule2_parsers_stay_pure(sources) == []


def test_the_worker_reaches_no_database_and_no_network_by_imports(sources):
    assert WORKER in sources and f"{CORE}.accessor.source" in sources
    assert worker_stays_off_the_database(sources) == []


def test_rule3_seal_sign_is_unreachable_from_mcp_server(sources):
    assert rule3_sign_is_out_of_reach_of_mcp(sources) == []


def test_rule4_only_the_connection_factory_calls_sqlite3_connect(sources):
    sites = rule4_connect_call_sites(sources)
    assert {name for name in sites if under(name, CORE)} == {f"{CORE}.connect", EVIDENCE_SQLITE}
    assert legacy(sites) == LEGACY_CONNECT, "an Evidence Atlas module started or stopped calling sqlite3.connect: update LEGACY_CONNECT"
    # A script goes through the factory too.
    assert tools(sites) == set()


def test_rule4_only_schema_work_leaves_the_connection_guard(sources):
    sites = guard_escape_sites(sources)
    assert sites["set_authorizer"] == {f"{CORE}.connect", EVIDENCE_SQLITE}
    assert sites["open_admin"] == ADMIN_USERS
    assert sites["_connect"] == set()
    assert sites["migration_statements"] == {f"{CORE}.store.migrate"}


def test_only_the_three_named_modules_import_the_raw_store(sources):
    assert rawstore_importers(sources) <= RAWSTORE_IMPORTERS
    assert len(RAWSTORE_IMPORTERS) <= 3


def test_rule5_only_the_timeliner_attaches_utc_to_a_naive_time(sources):
    sites = rule5_time_conversion_sites(sources)
    assert {name for name in sites if under(name, CORE)} <= {f"{CORE}.timeliner"}
    assert legacy(sites) == LEGACY_TIME, "an Evidence Atlas module started or stopped converting time itself: update LEGACY_TIME"


def test_rule6_query_functions_return_envelopes(sources):
    assert rule6_row_functions_return_envelopes(sources) == []


def test_pending_rules_have_nothing_to_check_yet(sources):
    arrived = {rule: module for rule, module in PENDING.items() if any(under(name, module) for name in sources)}
    assert arrived == {}, "these modules exist now: drop them from PENDING and make sure the rule's tree test bites"


def test_legacy_lists_only_name_modules_that_exist(sources):
    for name in LEGACY_CONNECT | LEGACY_TIME:
        assert f"{PACKAGE}.{name}" in sources, f"{name} is gone: remove it from the legacy lists"


def test_the_core_holds_no_client_that_reaches_out_and_the_ti_bridge_is_the_one_that_does(sources):
    found = outbound_clients(sources)
    assert [f for f in found if under(f[0], CORE)] == []
    assert {name for name, _ in found if under(name, PACKAGE)} == {TI_BRIDGE}
    assert TI_BRIDGE in sources
    # nothing of the core reaches the bridge by importing it
    assert [name for name, _, _, imports in modules(sources)
            if under(name, CORE) and any(under(t, TI_BRIDGE) for t in imports)] == []


def test_the_evidence_sqlite_module_reaches_no_case_database_and_no_network(sources):
    # the exception is one module, and it stays one: it opens a copy of the evidence, never a case database
    (name, tree, bound, imports) = next(m for m in modules(sources) if m[0] == EVIDENCE_SQLITE)
    assert {t for t in imports if any(under(t, banned) for banned in PARSER_FORBIDDEN)} == {"sqlite3"}
    users = {n for n, _, _, found in modules(sources) if "sqlite3" in found and under(n, f"{CORE}.parsers")}
    assert users == {EVIDENCE_SQLITE}

