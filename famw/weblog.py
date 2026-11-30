"""Web log attack finder.

Reads nginx or Apache access logs (the usual "combined" or "common" format)
and reports, per client address, the attacks it can recognise: password
guessing, scanning tools, probing for hidden files, and injection attempts
in the requested address.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable, Iterator, TextIO
from urllib.parse import unquote, unquote_plus, urlsplit

from famw import terminal

# Apache's "vhost_combined" format, the default for other_vhosts_access.log on
# Debian and Ubuntu, puts "site:port " in front of an otherwise ordinary line.
LINE = re.compile(
    r'^(?:[^\s:]+:\d+ )?(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
REQUEST = re.compile(r"^(?P<method>[A-Z]{3,10}) (?P<target>\S+)(?: (?P<protocol>HTTP/[\d.]+))?$")

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

CATEGORY_TITLES = {
    "brute-force": "Password guessing",
    "sql-injection": "SQL injection",
    "xss": "Cross-site scripting",
    "path-traversal": "Path traversal",
    "command-injection": "Command injection",
    "known-exploit": "Known exploit",
    "sensitive-file": "Probing for sensitive files",
    "scanner-tool": "Scanning tool",
    "path-scan": "Path scanning",
}


def _any(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.I)


# Matched against the requested address after URL decoding.
PAYLOADS: dict[str, re.Pattern[str]] = {
    "sql-injection": _any(
        r"union(?:\s|/\*.*?\*/)+(?:all\s+)?select",
        r"'\s*(?:or|and)\s+['\"\d(]",
        r"\b(?:or|and)\s+\d+\s*=\s*\d+",
        r"\b(?:sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file)\s*\(",
        r"waitfor\s+delay",
        r"information_schema",
        r";\s*(?:drop|insert|update|delete)\s+",
        r"'\s*(?:--|#|/\*)",
        r"xp_cmdshell",
    ),
    "xss": _any(
        r"<\s*script",
        r"<\s*(?:svg|iframe)\b",
        r"\bon(?:error|load|click|mouseover|focus|toggle)\s*=",
        r"javascript\s*:",
        r"(?:alert|prompt|confirm)\s*\(",
        r"document\.(?:cookie|location)",
    ),
    "path-traversal": _any(
        r"\.\.[/\\]",
        r"/etc/(?:passwd|shadow|hosts)",
        r"/proc/self/",
        r"(?:boot|win)\.ini",
        r"php://(?:filter|input)",
        # A link to a local file, not any address that merely contains "file://".
        r"file://(?:localhost)?/",
    ),
    "command-injection": _any(
        r"(?:;|\||&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|nslookup|powershell)(?=[\s;|`)]|$)",
        r"/bin/(?:ba)?sh",
        r"cmd(?:\.exe)?\s*/c",
    ),
    "known-exploit": _any(
        r"\$\{jndi:",
        r"phpunit/.*eval-stdin\.php",
        r"/cgi-bin/(?:\.%2e|%2e%2e|\.\.)/",
        r"/boaform/",
        r"/hnap1",
        r"/shell\?cd",
        r"/_ignition/execute-solution",
        r"/autodiscover/autodiscover\.json.*powershell",
        r"think\\?app/invokefunction",
        r"/setup\.cgi\?next_file",
        r"sys_verifies\.php\?action=getfiles",
        r"controller\.(?:php|ashx|jsp|aspx?)\?action=catchimage",
        r"option=com_sppagebuilder&task=asset\.uploadcustomicon",
        r"/editor/filemanager/(?:browser|connectors)/",
        r"\(\)\s*\{\s*:;\s*\}",
    ),
    "sensitive-file": _any(
        r"/\.env(?:\.|$|\?)",
        r"/\.git/",
        r"/\.svn/",
        r"/\.aws/",
        r"/\.ssh/",
        r"/\.ht(?:passwd|access)",
        r"/\.ds_store",
        r"/wp-config\.php",
        r"/config\.(?:php|json|yml|yaml)\.(?:bak|old|save|swp)",
        r"/id_rsa",
        r"/phpinfo\.php",
        r"/server-status",
        r"/actuator/(?:env|heapdump|mappings)",
        r"/(?:backup|dump|database|db)\.(?:sql|zip|tar|tar\.gz|gz)",
        r"/(?:phpmyadmin|pma|adminer)(?:/|\.php|$)",
        r"/debug/pprof",
        r"/telescope/requests",
    ),
}

# Request headers are logged too, and some attacks travel there instead.
HEADER_PAYLOADS = ("known-exploit", "sql-injection", "xss")

SCANNER_AGENTS = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|\bdirb\b|wpscan|nuclei|\bffuf\b|fuzz faster|"
    r"feroxbuster|acunetix|nessus|openvas|burp|owasp[ _]?zap|\bzap/|wfuzz|hydra|whatweb|joomscan|"
    r"arachni|netsparker|qualys|skipfish|w3af|havij|l9explore|censysinspect|expanse",
    re.I,
)

LOGIN_PATH = re.compile(
    r"(?:^|/)(?:wp-login\.php|xmlrpc\.php|login|log-in|signin|sign-in|sign_in|logon|auth|authenticate|"
    r"session|sessions|token|administrator)(?:/|\.\w+|$)",
    re.I,
)

MAX_EXAMPLES = 3


@dataclass
class Entry:
    ip: str
    time: datetime | None
    method: str
    target: str
    status: int
    agent: str
    referer: str
    raw_request: str

    @property
    def path(self) -> str:
        try:
            return urlsplit(self.target).path or self.target
        except ValueError:
            return self.target.split("?", 1)[0]


@dataclass
class Finding:
    category: str
    title: str
    severity: str
    count: int
    summary: str
    notes: list[str] = field(default_factory=list)
    examples: list[str] = field(default_factory=list)


@dataclass
class ClientReport:
    ip: str
    severity: str
    requests: int
    first_seen: str | None
    last_seen: str | None
    agents: list[str]
    findings: list[Finding]


@dataclass
class Report:
    sources: list[str]
    lines: int
    unreadable_lines: int
    requests: int
    clients: int
    first_seen: str | None
    last_seen: str | None
    attackers: list[ClientReport]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Options:
    login_threshold: int = 10
    window_minutes: int = 5
    scan_threshold: int = 20


def parse_time(text: str) -> datetime | None:
    for pattern in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S", "%d/%b/%Y %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, pattern)
        except ValueError:
            continue
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def parse_line(line: str) -> Entry | None:
    match = LINE.match(line)
    if not match:
        return None
    raw_request = match["request"]
    request = REQUEST.match(raw_request)
    return Entry(
        ip=match["ip"],
        time=parse_time(match["time"]),
        method=request["method"] if request else "",
        target=request["target"] if request else raw_request,
        status=int(match["status"]),
        agent=match["agent"] or "",
        referer=match["referer"] or "",
        raw_request=raw_request,
    )


def decode_target(target: str) -> str:
    """Undo URL encoding twice, since attackers double-encode to slip past filters."""
    return unquote_plus(unquote(target))


def classify(entry: Entry) -> dict[str, str]:
    """Return the attack categories a single request falls into, and where each was seen.

    The place is "address" for the requested address, or "browser string" /
    "referring page" when the attack was carried in that request header.
    """
    decoded = decode_target(entry.target)
    categories = {name: "address" for name, pattern in PAYLOADS.items() if pattern.search(decoded)}
    for name in HEADER_PAYLOADS:
        if name in categories:
            continue
        if PAYLOADS[name].search(entry.agent):
            categories[name] = "browser string"
        elif PAYLOADS[name].search(entry.referer):
            categories[name] = "referring page"
    return categories


def is_login_attempt(entry: Entry) -> bool:
    if entry.status == 401:
        return True
    return entry.method == "POST" and bool(LOGIN_PATH.search(entry.path))


def _stamp(moment: datetime | None) -> str | None:
    return moment.isoformat(timespec="seconds") if moment else None


def _shorten(text: str, limit: int = 160) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _example(entry: Entry, place: str = "address") -> str:
    when = entry.time.strftime("%d %b %H:%M:%S") if entry.time else "no time"
    text = f"[{when}] {_shorten(entry.raw_request)} -> {entry.status}"
    if place == "browser string":
        text += f" (browser string: {_shorten(entry.agent, 100)})"
    elif place == "referring page":
        text += f" (referring page: {_shorten(entry.referer, 100)})"
    return text


def _examples(hits: list[tuple[Entry, str]]) -> list[str]:
    """Up to MAX_EXAMPLES example lines, skipping repeats of the same request."""
    seen: set[str] = set()
    chosen: list[str] = []
    for entry, place in hits:
        key = entry.raw_request if place == "address" else entry.raw_request + entry.agent + entry.referer
        if key in seen:
            continue
        seen.add(key)
        chosen.append(_example(entry, place))
        if len(chosen) == MAX_EXAMPLES:
            break
    return chosen


def _plural(count: int, word: str, many: str | None = None) -> str:
    return f"{count:,} {word}" if count == 1 else f"{count:,} {many or word + 's'}"


def _status_counts(entries: Iterable[Entry]) -> str:
    counts = Counter(entry.status for entry in entries)
    return ", ".join(f"{count} x {status}" for status, count in counts.most_common())


def _busiest_window(times: list[datetime], window: timedelta) -> tuple[int, datetime | None]:
    """Largest number of events inside any one window, and when that window starts."""
    times = sorted(times)
    best, best_start, start = 0, None, 0
    for end, moment in enumerate(times):
        while moment - times[start] > window:
            start += 1
        if end - start + 1 > best:
            best, best_start = end - start + 1, times[start]
    return best, best_start


class _Client:
    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.requests = 0
        self.first: datetime | None = None
        self.last: datetime | None = None
        self.agents: Counter[str] = Counter()
        self.logins: list[Entry] = []
        self.hits: dict[str, list[tuple[Entry, str]]] = defaultdict(list)
        self.scanner_hits: list[Entry] = []
        self.missing_paths: set[str] = set()
        self.missing_examples: list[Entry] = []

    def add(self, entry: Entry) -> None:
        self.requests += 1
        if entry.time:
            self.first = entry.time if self.first is None else min(self.first, entry.time)
            self.last = entry.time if self.last is None else max(self.last, entry.time)
        if entry.agent and entry.agent != "-":
            self.agents[entry.agent] += 1
        if is_login_attempt(entry):
            self.logins.append(entry)
        for category, place in classify(entry).items():
            self.hits[category].append((entry, place))
        if SCANNER_AGENTS.search(entry.agent):
            self.scanner_hits.append(entry)
        if entry.status == 404:
            path = entry.path
            if path not in self.missing_paths and len(self.missing_examples) < MAX_EXAMPLES:
                self.missing_examples.append(entry)
            self.missing_paths.add(path)

    def findings(self, options: Options) -> list[Finding]:
        found: list[Finding] = []
        brute = self._brute_force(options)
        if brute:
            found.append(brute)
        for category, hits in self.hits.items():
            found.append(self._payload_finding(category, hits))
        if self.scanner_hits:
            tools = sorted({match.group(0).lower() for e in self.scanner_hits if (match := SCANNER_AGENTS.search(e.agent))})
            found.append(
                Finding(
                    "scanner-tool",
                    CATEGORY_TITLES["scanner-tool"],
                    "medium",
                    len(self.scanner_hits),
                    f"{_plural(len(self.scanner_hits), 'request')} from a scanning tool ({', '.join(tools)})",
                    examples=[_example(e) for e in self.scanner_hits[:1]],
                )
            )
        if len(self.missing_paths) >= options.scan_threshold:
            found.append(
                Finding(
                    "path-scan",
                    CATEGORY_TITLES["path-scan"],
                    "medium",
                    len(self.missing_paths),
                    f"asked for {len(self.missing_paths)} different addresses that do not exist (404)",
                    examples=[_example(e) for e in self.missing_examples],
                )
            )
        found.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.count))
        return found

    def _brute_force(self, options: Options) -> Finding | None:
        attempts = self.logins
        if len(attempts) < options.login_threshold:
            return None
        window = timedelta(minutes=options.window_minutes)
        timed = [entry.time for entry in attempts if entry.time]
        peak, peak_start = _busiest_window(timed, window) if timed else (len(attempts), None)
        if peak < options.login_threshold:
            return None
        top_path = Counter(entry.path for entry in attempts).most_common(1)[0][0]
        summary = f"{len(attempts)} login attempts, mostly on {top_path}; busiest: {peak} in {options.window_minutes} min"
        if peak_start:
            summary += f" from {peak_start.strftime('%d %b %H:%M')}"
        notes = [f"answers: {_status_counts(attempts)}"]

        # A different, non-error answer after a run of identical ones is how a
        # correct password usually shows up in a log.
        usual_status = Counter(entry.status for entry in attempts).most_common(1)[0][0]
        seen_usual = 0
        for entry in attempts:
            if entry.status == usual_status:
                seen_usual += 1
            elif entry.status < 400 and seen_usual >= options.login_threshold - 1:
                when = entry.time.strftime("%d %b %H:%M:%S") if entry.time else "unknown time"
                notes.append(
                    f"possible successful login: answer changed to {entry.status} at {when} "
                    f"after {seen_usual} x {usual_status}"
                )
                break
        return Finding(
            "brute-force",
            CATEGORY_TITLES["brute-force"],
            "high",
            len(attempts),
            summary,
            notes=notes,
            examples=[_example(attempts[0]), _example(attempts[-1])],
        )

    @staticmethod
    def _payload_finding(category: str, hits: list[tuple[Entry, str]]) -> Finding:
        entries = [entry for entry, _ in hits]
        answered = [(entry, place) for entry, place in hits if 200 <= entry.status < 300]
        notes = [f"answers: {_status_counts(entries)}"]
        if category == "sensitive-file":
            severity = "high" if answered else "low"
            if answered:
                paths = sorted({entry.path for entry, _ in answered})
                notes.append("server answered with success, so these may be exposed: " + ", ".join(paths[:5]))
        else:
            severity = "high" if answered else "medium"
            if answered:
                notes.append(
                    f"{len(answered)} got a success answer (2xx); check whether the application handled them safely"
                )
        top = ", ".join(path for path, _ in Counter(entry.path for entry in entries).most_common(3))
        return Finding(
            category,
            CATEGORY_TITLES[category],
            severity,
            len(entries),
            f"{_plural(len(entries), 'request')}, on {top}",
            notes=notes,
            examples=_examples(answered or hits),
        )


def analyze(lines: Iterable[str], sources: list[str] | None = None, options: Options | None = None) -> Report:
    options = options or Options()
    clients: dict[str, _Client] = {}
    total = unreadable = requests = 0
    first: datetime | None = None
    last: datetime | None = None
    for line in lines:
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        total += 1
        entry = parse_line(line)
        if entry is None:
            unreadable += 1
            continue
        requests += 1
        if entry.time:
            first = entry.time if first is None else min(first, entry.time)
            last = entry.time if last is None else max(last, entry.time)
        client = clients.get(entry.ip)
        if client is None:
            client = clients[entry.ip] = _Client(entry.ip)
        client.add(entry)

    attackers: list[ClientReport] = []
    for client in clients.values():
        findings = client.findings(options)
        if not findings:
            continue
        attackers.append(
            ClientReport(
                ip=client.ip,
                severity=findings[0].severity,
                requests=client.requests,
                first_seen=_stamp(client.first),
                last_seen=_stamp(client.last),
                agents=[agent for agent, _ in client.agents.most_common(2)],
                findings=findings,
            )
        )
    attackers.sort(key=lambda c: (SEVERITY_ORDER[c.severity], -sum(f.count for f in c.findings), c.ip))
    return Report(
        sources=sources or [],
        lines=total,
        unreadable_lines=unreadable,
        requests=requests,
        clients=len(clients),
        first_seen=_stamp(first),
        last_seen=_stamp(last),
        attackers=attackers,
    )


def _open(path: str) -> TextIO:
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def read_files(paths: list[str]) -> Iterator[str]:
    for path in paths:
        handle = _open(path)
        try:
            yield from handle
        finally:
            if handle is not sys.stdin:
                handle.close()


def render_text(report: Report, top: int | None = None) -> str:
    lines = [f"Web log check: {', '.join(report.sources) or 'input'}"]
    period = ""
    if report.first_seen and report.last_seen:
        first = datetime.fromisoformat(report.first_seen)
        last = datetime.fromisoformat(report.last_seen)
        period = f", {first:%d %b %Y %H:%M} to {last:%d %b %Y %H:%M} ({first:%Z})"
    lines.append(f"  {_plural(report.requests, 'request')} from {_plural(report.clients, 'address', 'addresses')}{period}")
    if report.unreadable_lines:
        lines.append(f"  {report.unreadable_lines:,} of {report.lines:,} lines were not in a format this tool reads")
    lines.append("")
    if not report.attackers:
        lines.append("No attacks recognised.")
        return terminal.join_lines(lines)

    shown = report.attackers[:top] if top else report.attackers
    counts = Counter(client.severity for client in report.attackers)
    breakdown = ", ".join(f"{counts[level]} {level}" for level in SEVERITY_ORDER if counts[level])
    lines.append(f"Addresses with attack activity: {len(report.attackers)} ({breakdown})")
    for client in shown:
        lines.append("")
        lines.append(f"{client.ip}  [{client.severity.upper()}]  {_plural(client.requests, 'request')}")
        if client.agents:
            lines.append(f"  browser string: {client.agents[0][:100]}")
        for finding in client.findings:
            lines.append(f"  {finding.title} [{finding.severity}]: {finding.summary}")
            for note in finding.notes:
                lines.append(f"      {note}")
            for example in finding.examples:
                lines.append(f"      e.g. {example}")
    if top and len(report.attackers) > top:
        lines += ["", f"{len(report.attackers) - top} more addresses not shown (raise --top to see them)."]
    return terminal.join_lines(lines)


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "logs",
        help="find attacks in a web server access log",
        description="Find attacks in nginx or Apache access logs. Reads plain or .gz files; '-' reads standard input.",
    )
    parser.add_argument("files", nargs="+", metavar="ACCESS_LOG", help="log file(s) to read")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--top", type=int, default=20, metavar="N", help="show the N worst addresses (default 20, 0 for all)")
    parser.add_argument(
        "--login-threshold",
        type=int,
        default=Options.login_threshold,
        metavar="N",
        help="login attempts inside one window that count as password guessing (default 10)",
    )
    parser.add_argument(
        "--window", type=int, default=Options.window_minutes, metavar="MINUTES", help="window length (default 5)"
    )
    parser.add_argument(
        "--scan-threshold",
        type=int,
        default=Options.scan_threshold,
        metavar="N",
        help="different missing addresses from one client that count as scanning (default 20)",
    )
    parser.set_defaults(run=run)


def run(args: argparse.Namespace) -> int:
    if min(args.login_threshold, args.window, args.scan_threshold) < 1:
        raise ValueError("thresholds and the window must be 1 or more")
    options = Options(args.login_threshold, args.window, args.scan_threshold)
    report = analyze(read_files(args.files), sources=args.files, options=options)
    if report.requests == 0:
        raise ValueError("no readable access log lines found")
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        print()
    else:
        print(render_text(report, top=args.top or None))
    return 1 if report.attackers else 0
