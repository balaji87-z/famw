"""Web interface.

Runs all the famw tools behind one page in your browser. The server is part
of the same Python program, listens on this machine only, and serves nothing
from the internet: the page, its styles and its script are files in this
package.

A browser tab is a different kind of caller from a terminal, so the server
checks three things the command line never has to. The Host header must name
this machine, which stops another website reaching the server by pointing its
own domain name at 127.0.0.1. A request that changes or computes anything must
come from this page and not from another site open in the same browser. And
the body must be JSON, which a plain HTML form on another site cannot send.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import socket
import socketserver
import sys
import threading
import webbrowser
from dataclasses import asdict
from datetime import timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

from famw import __version__, deps, headers, ioc, jwt, phish, weblog

UI_DIR = Path(__file__).resolve().parent / "webui"


def _samples_dir(package: Path = UI_DIR.parent) -> Path:
    """Where the sample files are: inside the package when installed, beside it in a checkout."""
    installed = package / "samples"
    return installed if installed.is_dir() else package.parent / "samples"


SAMPLES_DIR = _samples_dir()

DEFAULT_PORT = 8765
MAX_BODY = 25 * 1024 * 1024
TIMELINE_BUCKETS = 48

# The only files the server will hand out, so a request path is never joined
# to a directory.
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}

SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)

# Which sample files each tool offers, and what to call them on the page.
SAMPLES = {
    "phish": [
        ("phish/paypal_account_limited.eml", "PayPal lookalike"),
        ("phish/invoice_from_ceo.eml", "Invoice from the CEO"),
        ("phish/github_review_request.eml", "Genuine GitHub mail"),
    ],
    "logs": [("logs/access.log", "One day, five attackers")],
    "ioc": [("ioc/threat_report.txt", "Threat report")],
    "deps": [
        ("deps/package-lock.json", "npm lockfile"),
        ("deps/yarn-classic.lock", "Yarn 1 lockfile"),
        ("deps/yarn-berry.lock", "Yarn 2+ lockfile"),
        ("deps/pnpm-lock.yaml", "pnpm lockfile"),
        ("deps/poetry.lock", "Poetry lockfile"),
        ("deps/requirements.txt", "Python requirements"),
    ],
    "jwt": [
        ("jwt/weak_secret.jwt", "Guessable secret"),
        ("jwt/unsigned_admin.jwt", "Unsigned admin"),
        ("jwt/expired_long_life.jwt", "Expired, key redirect"),
        ("jwt/well_formed_rs256.jwt", "Well formed"),
    ],
}


class ApiError(Exception):
    """A problem with the request, to be shown to the person using the page."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


# ------------------------------------------------------------------ the tools


def _text(body: dict, key: str = "content", required: bool = True) -> str:
    value = body.get(key)
    if value is None or value == "":
        if required:
            raise ApiError("Nothing to check yet: paste something or choose a file.")
        return ""
    if not isinstance(value, str):
        raise ApiError(f"'{key}' must be text")
    return value


def _flag(body: dict, key: str) -> bool:
    return body.get(key) is True


def _number(body: dict, key: str, default: int, low: int, high: int) -> int:
    value = body.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ApiError(f"'{key}' must be a whole number from {low} to {high}")
    return value


def _name(body: dict, fallback: str) -> str:
    value = body.get("filename")
    if not isinstance(value, str) or not value.strip():
        return fallback
    # Only the last path part, so a report never repeats a directory layout.
    return value.replace("\\", "/").rsplit("/", 1)[-1][:120] or fallback


def run_phish(body: dict) -> dict:
    if isinstance(body.get("content_b64"), str) and body["content_b64"]:
        try:
            raw = base64.b64decode(body["content_b64"], validate=True)
        except (binascii.Error, ValueError):
            raise ApiError("The uploaded file could not be read.") from None
    else:
        raw = _text(body).encode("utf-8", errors="replace")
    try:
        message = phish.parse_message(raw)
    except ValueError as err:
        reason = str(err)
        raise ApiError(reason[:1].upper() + reason[1:] + ".") from None
    return phish.analyze_message(message, name=_name(body, "pasted email")).to_dict()


def log_timeline(lines: list[str], attackers: set[str], buckets: int = TIMELINE_BUCKETS) -> dict | None:
    """Requests over time, split into those from flagged addresses and the rest."""
    stamped = []
    for line in lines:
        entry = weblog.parse_line(line.rstrip("\r\n")) if line.strip() else None
        if entry is not None and entry.time is not None:
            stamped.append((entry.time, entry.ip in attackers))
    if not stamped:
        return None
    start = min(moment for moment, _ in stamped)
    end = max(moment for moment, _ in stamped)
    span = max((end - start).total_seconds(), 1.0)
    width = span / buckets
    normal = [0] * buckets
    attack = [0] * buckets
    for moment, flagged in stamped:
        index = min(int((moment - start).total_seconds() / width), buckets - 1)
        (attack if flagged else normal)[index] += 1
    return {
        "start": start.isoformat(timespec="seconds"),
        "end": end.isoformat(timespec="seconds"),
        "bucket_seconds": round(width, 1),
        "labels": [(start + timedelta(seconds=width * index)).isoformat(timespec="seconds") for index in range(buckets)],
        "normal": normal,
        "attack": attack,
    }


def run_logs(body: dict) -> dict:
    lines = _text(body).splitlines()
    options = weblog.Options(
        login_threshold=_number(body, "login_threshold", 10, 2, 100000),
        window_minutes=_number(body, "window_minutes", 5, 1, 1440),
        scan_threshold=_number(body, "scan_threshold", 20, 2, 100000),
    )
    report = weblog.analyze(lines, sources=[_name(body, "pasted log")], options=options)
    if report.requests == 0:
        raise ApiError("No readable log lines. This tool reads nginx or Apache access logs in the combined or common format.")
    data = report.to_dict()
    data["timeline"] = log_timeline(lines, {client.ip for client in report.attackers})
    return data


def run_ioc(body: dict) -> dict:
    indicators = ioc.extract(_text(body), include_internal=_flag(body, "include_internal"))
    items = []
    for indicator in indicators:
        item = asdict(indicator)
        item["defanged"] = ioc.defang(indicator.value) if indicator.type in ("url", "domain", "ipv4", "email") else indicator.value
        items.append(item)
    counts = {kind: 0 for kind in ioc.TYPES}
    for indicator in indicators:
        counts[indicator.type] += 1
    return {"indicators": items, "counts": counts, "titles": ioc.TYPE_TITLES, "total": len(items)}


def run_deps(body: dict, client: deps.OsvClient | None = None) -> dict:
    content = _text(body)
    name = _name(body, "pasted " + deps.FORMATS[deps.detect_format(content)])
    exclude = [part for part in re.split(r"[,\s]+", _text(body, "exclude", required=False)) if part]
    try:
        listing = deps.read_text(content, name)
    except ValueError as err:
        raise ApiError(str(err)) from None
    if not listing.packages:
        raise ApiError(
            "No pinned packages found. Give it a package-lock.json, yarn.lock, pnpm-lock.yaml or poetry.lock, "
            "or a requirements.txt with exact versions (name==1.2.3)."
        )
    report = deps.check_listing(listing, name, client, include_dev=not _flag(body, "no_dev"), exclude=exclude)
    data = report.to_dict()
    data["format"] = deps.FORMATS[listing.format]
    data["counts"] = report.counts()
    return data


def run_headers(body: dict, check_url: Callable[..., headers.Report] = headers.check_url) -> dict:
    url = _text(body, "url").strip()
    if len(url) > 2000 or any(character.isspace() for character in url):
        raise ApiError("That is not a web address.")
    return check_url(url, 15.0).to_dict()


def run_jwt(body: dict) -> dict:
    token = jwt.find_token(_text(body, "token"))
    if not token:
        raise ApiError("No token found in what you pasted.")
    secret = _text(body, "secret", required=False) or None
    wordlist: list[str] | None = None
    if _flag(body, "no_crack"):
        wordlist = []
    elif _text(body, "wordlist", required=False):
        wordlist = [line for line in _text(body, "wordlist").splitlines() if line.strip()]
    report = jwt.inspect(token, _name(body, "pasted token"), secret, wordlist)
    data = report.to_dict()
    parts = token.split(".")
    data["parts"] = {"header": parts[0], "payload": parts[1], "signature": parts[2]}
    data["tried"] = len(jwt.COMMON_SECRETS) if wordlist is None else len(wordlist)
    return data


# ------------------------------------------------------------------ the server


class App:
    """What the server can do. Tests swap in stand-ins for the two network callers."""

    def __init__(
        self,
        osv_client: deps.OsvClient | None = None,
        check_url: Callable[..., headers.Report] = headers.check_url,
        samples_dir: Path = SAMPLES_DIR,
    ) -> None:
        self.osv_client = osv_client
        self.check_url = check_url
        self.samples_dir = samples_dir
        self.tools: dict[str, Callable[[dict], dict]] = {
            "phish": run_phish,
            "logs": run_logs,
            "ioc": run_ioc,
            "deps": lambda body: run_deps(body, self.osv_client),
            "headers": lambda body: run_headers(body, self.check_url),
            "jwt": run_jwt,
        }

    def meta(self) -> dict:
        samples = {}
        for tool, entries in SAMPLES.items():
            available = [
                {"id": relative, "label": label}
                for relative, label in entries
                if (self.samples_dir / relative).is_file()
            ]
            if available:
                samples[tool] = available
        return {"version": __version__, "samples": samples, "common_secrets": len(jwt.COMMON_SECRETS)}

    def sample(self, identifier: str) -> dict:
        known = {relative for entries in SAMPLES.values() for relative, _ in entries}
        if identifier not in known:
            raise ApiError("No such sample.", 404)
        path = self.samples_dir / identifier
        if not path.is_file():
            raise ApiError("That sample is not installed.", 404)
        return {"filename": path.name, "content": path.read_text(encoding="utf-8", errors="replace")}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # Windows only. There the usual SO_REUSEADDR lets a second program listen on a port that is
    # already taken, so another server could share this one's port and answer its page. This
    # option is the opposite: the port is this server's alone.
    exclusive_option: int | None = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
    allow_reuse_address = exclusive_option is None

    def __init__(self, address: tuple[str, int], app: App) -> None:
        self.app = app
        super().__init__(address, Handler)

    def server_bind(self) -> None:
        if self.exclusive_option is not None:
            self.socket.setsockopt(socket.SOL_SOCKET, self.exclusive_option, 1)
        # The stock version looks up this machine's full host name, which can take half a minute.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def allowed_hosts(self) -> set[str]:
        return {f"{name}:{self.server_port}" for name in ("127.0.0.1", "localhost", "[::1]")}


class Handler(BaseHTTPRequestHandler):
    server: Server
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:
        return "famw"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - the base class names it
        pass

    # --- answering ---------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str, cache: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def _refuse(self, status: int, message: str) -> None:
        # The request body may be unread, so the connection cannot be reused.
        self.close_connection = True
        self._json(status, {"error": message})

    # --- who is asking -----------------------------------------------------

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "").lower() in self.server.allowed_hosts()

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is not None:
            return origin.lower() in {f"http://{host}" for host in self.server.allowed_hosts()}
        # Browsers that send no Origin still say where the request came from.
        return self.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none")

    # --- the methods -------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - the base class names it
        if not self._host_ok():
            return self._refuse(HTTPStatus.FORBIDDEN, "This server only answers to its own address.")
        path = self.path.split("?", 1)[0]
        if path in STATIC:
            filename, content_type = STATIC[path]
            try:
                body = (UI_DIR / filename).read_bytes()
            except OSError:
                return self._refuse(HTTPStatus.NOT_FOUND, "Not found.")
            return self._send(HTTPStatus.OK, body, content_type, cache="no-cache")
        if path == "/api/meta":
            return self._json(HTTPStatus.OK, self.server.app.meta())
        if path.startswith("/api/sample/"):
            try:
                return self._json(HTTPStatus.OK, self.server.app.sample(path[len("/api/sample/"):]))
            except ApiError as err:
                return self._refuse(err.status, str(err))
        self._refuse(HTTPStatus.NOT_FOUND, "Not found.")

    do_HEAD = do_GET  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._refuse(HTTPStatus.FORBIDDEN, "This server only answers to its own address.")
        if not self._same_origin():
            return self._refuse(HTTPStatus.FORBIDDEN, "Requests from other sites are refused.")
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self._refuse(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Send JSON.")

        path = self.path.split("?", 1)[0]
        tool = self.server.app.tools.get(path[len("/api/"):]) if path.startswith("/api/") else None
        if tool is None:
            return self._refuse(HTTPStatus.NOT_FOUND, "Not found.")

        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._refuse(HTTPStatus.LENGTH_REQUIRED, "Say how long the request is.")
        if length < 0:
            return self._refuse(HTTPStatus.BAD_REQUEST, "Bad length.")
        if length > MAX_BODY:
            return self._refuse(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"That is larger than {MAX_BODY // (1024 * 1024)} MB. For bigger files use the command line.",
            )
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._refuse(HTTPStatus.BAD_REQUEST, "The request was not valid JSON.")
        if not isinstance(body, dict):
            return self._refuse(HTTPStatus.BAD_REQUEST, "The request must be a JSON object.")

        try:
            result = tool(body)
        except ApiError as err:
            return self._json(err.status, {"error": str(err)})
        except ValueError as err:
            return self._json(HTTPStatus.BAD_REQUEST, {"error": str(err)})
        except OSError as err:
            # The tools that go online fail this way when the other side cannot be reached.
            return self._json(HTTPStatus.BAD_GATEWAY, {"error": f"Could not reach the network service: {err}"})
        except Exception as err:  # a bug in a tool should not take the server down
            return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"The tool failed ({type(err).__name__})."})
        self._json(HTTPStatus.OK, result)


def make_server(port: int = DEFAULT_PORT, app: App | None = None) -> Server:
    """A server on this machine only. Port 0 asks the system for any free port."""
    return Server(("127.0.0.1", port), app or App())


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "web",
        help="open all the tools as a page in your browser",
        description="Run every famw tool behind one page in your browser. The server listens on this "
        "machine only (127.0.0.1) and stops when you press Ctrl+C.",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, metavar="PORT", help=f"port to listen on (default {DEFAULT_PORT}; 0 picks a free one)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser")
    parser.set_defaults(run=run)


def run(args: argparse.Namespace) -> int:
    if not 0 <= args.port <= 65535:
        raise ValueError("the port must be from 0 to 65535")
    try:
        server = make_server(args.port)
    except OSError as err:
        raise OSError(f"could not listen on port {args.port} ({err.strerror or err}); try --port 0") from None
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"famw web is running at {url}")
    print("It listens on this machine only. Press Ctrl+C to stop.")
    sys.stdout.flush()
    if not args.no_browser:
        threading.Timer(0.3, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
