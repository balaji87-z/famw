"""IOC extractor.

Pulls indicators of compromise (IP addresses, domains, URLs, email addresses,
file hashes and CVE numbers) out of any text: a threat report, an alert, an
email, a chat log. Indicators written in the "defanged" style that reports use
to stop accidental clicks (hxxp://, evil[.]com) are read as the real thing.
"""

from __future__ import annotations

import argparse
import bisect
import csv
import io
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

TYPES = ("url", "domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "sha512", "cve")
TYPE_TITLES = {
    "url": "URLs",
    "domain": "Domains",
    "ipv4": "IPv4 addresses",
    "ipv6": "IPv6 addresses",
    "email": "Email addresses",
    "md5": "MD5 hashes",
    "sha1": "SHA-1 hashes",
    "sha256": "SHA-256 hashes",
    "sha512": "SHA-512 hashes",
    "cve": "CVE numbers",
}

COUNTRY_TLDS = """
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz
ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk
fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir
is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk
ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl
pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc
td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
"""
GENERIC_TLDS = """
com net org info biz edu gov mil int pro xyz top online site club shop store tech app dev live life world
today news blog cloud link click download stream win bid loan men work party review trade date racing
science faith cricket webcam gdn icu cyou buzz rest bar monster quest sbs cfd lol pics mom zip mov vip fun
space website wiki art agency email digital network systems solutions services support group company
center media social video studio design finance money bank pay tokyo london nyc berlin asia africa cat tel
mobi jobs travel museum aero coop onion page one best host press run team tools zone global plus security
support software email exchange market trading capital fund cash credit express delivery direct chat
help guru ninja rocks expert consulting marketing management international education academy institute
health care clinic legal law tax games game bet casino poker porn sex xxx adult dating gold black red blue
pink green kim ltd llc inc gmbh sarl country stream accountant accountants lat ink cam skin bond homes
autos beauty hair boats yachts motorcycles lifestyle bio eco earth city town land house farm cafe bar pub
"""
# Not real public endings, but common for internal hosts and in documentation.
SPECIAL_TLDS = "example test local internal lan"
KNOWN_TLDS = frozenset((COUNTRY_TLDS + GENERIC_TLDS + SPECIAL_TLDS).split())

# Endings that are real domain endings but far more often a file extension
# (setup.sh, README.md, payload.zip). A name ending in one of these only counts
# as a domain when the text marks it as one: written defanged, or used in a URL.
FILE_LIKE_TLDS = frozenset("py sh md rs so pl ps cc pm ml mk sc zip mov".split())

INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(block)
    for block in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::/127",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

# A character that never appears in real text stands in for each defanged dot,
# so that later steps can tell "evil[.]sh" (meant as a domain) from "setup.sh".
MARK = "\x00"

DEFANGED_DOT = re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}|\\\.", re.I)
DEFANGED_OTHER = (
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.I), "@"),
    (re.compile(r"\bh(?:xx|\*\*|__)p(s?)(?=://)", re.I), r"http\1"),
    (re.compile(r"\bfxp(s?)(?=://)", re.I), r"ftp\1"),
)

URL = re.compile(r"\b(?:https?|ftps?)://[^\s<>\"'`\x00-\x1f]+", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
DOMAIN = re.compile(
    r"(?<![\w@/.\\-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{1,59}|[a-z]{2,24}))(?![\w-])", re.I
)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:.])", re.I)
HASH = re.compile(r"(?<![0-9a-z])(?:[0-9a-f]{128}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])", re.I)
CVE = re.compile(r"\bCVE[-\u2010-\u2013]\d{4}[-\u2010-\u2013]\d{4,7}\b", re.I)
HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
# "version 1.2.0.4" has the shape of an IP address but is not one.
VERSION_WORD = re.compile(r"(?:\b(?:version|ver|build|release|firmware)\.?|\bv)\s*$", re.I)


@dataclass
class Indicator:
    type: str
    value: str
    count: int
    first_line: int


def refang(text: str) -> str:
    """Turn defanged indicators back into their real form."""
    return _mark(text).replace(MARK, ".")


def defang(value: str) -> str:
    """Rewrite an indicator so it cannot be clicked or resolved by accident."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    value = re.sub(r"^ftp", "fxp", value, flags=re.I)
    head, separator, tail = value.partition("://")
    host_part, slash, rest = (tail if separator else head).partition("/")
    host_part = host_part.replace(".", "[.]").replace("@", "[@]")
    return (head + separator if separator else "") + host_part + slash + rest


def _mark(text: str) -> str:
    text = text.replace(MARK, " ")
    text = DEFANGED_DOT.sub(MARK, text)
    for pattern, replacement in DEFANGED_OTHER:
        text = pattern.sub(replacement, text)
    return text


def _trim_url(url: str) -> str:
    """Drop sentence punctuation and unmatched closing brackets from the end of a URL."""
    while url:
        last = url[-1]
        if last in ".,;:!?*":
            url = url[:-1]
        elif last in ")]}" and url.count(last) > url.count({")": "(", "]": "[", "}": "{"}[last]):
            url = url[:-1]
        else:
            break
    return url


def _valid_ipv4(text: str) -> bool:
    parts = text.split(".")
    return all(part.isdigit() and int(part) <= 255 and (part == "0" or not part.startswith("0")) for part in parts)


def is_internal(address: str) -> bool:
    """True for addresses that only mean something inside one network (10.x, 192.168.x, loopback...)."""
    parsed = ipaddress.ip_address(address)
    return any(parsed in network for network in INTERNAL_NETWORKS if network.version == parsed.version)


def _valid_domain(name: str, marked_as_domain: bool) -> bool:
    labels = name.split(".")
    ending = labels[-1]
    if ending.startswith("xn--"):
        return True
    if ending not in KNOWN_TLDS:
        return False
    if ending in FILE_LIKE_TLDS and not marked_as_domain:
        return False
    return not all(label.isdigit() for label in labels[:-1])


class _Collector:
    def __init__(self, text: str, include_internal: bool) -> None:
        self.include_internal = include_internal
        self.line_starts = [0] + [match.end() for match in re.finditer("\n", text)]
        self.found: dict[tuple[str, str], Indicator] = {}

    def add(self, kind: str, value: str, position: int, counted: bool = True) -> None:
        key = (kind, value)
        line = bisect.bisect_right(self.line_starts, position)
        existing = self.found.get(key)
        if existing is None:
            self.found[key] = Indicator(kind, value, 1 if counted else 0, line)
        else:
            existing.first_line = min(existing.first_line, line)
            if counted:
                existing.count += 1

    def add_address(self, value: str, position: int, counted: bool = True) -> bool:
        """Record an IP address if it is one. Returns whether the text was an address at all."""
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            return False
        if self.include_internal or not is_internal(value):
            self.add(f"ipv{parsed.version}", parsed.compressed, position, counted)
        return True


def extract(text: str, include_internal: bool = False) -> list[Indicator]:
    """Return every distinct indicator in the text, in the order of TYPES then first appearance."""
    marked = _mark(text)
    # Hosts that the author wrote defanged, such as "evil[.]sh".
    defanged_names = {
        token.replace(MARK, ".").strip(".").lower()
        for token in re.findall(rf"[\w.-]*{MARK}[\w{MARK}.-]*", marked)
    }
    text = marked.replace(MARK, ".")
    collector = _Collector(text, include_internal)
    blanked = list(text)

    def blank(start: int, end: int) -> None:
        blanked[start:end] = " " * (end - start)

    for match in URL.finditer(text):
        url = _trim_url(match.group(0))
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if not host:
            continue
        collector.add("url", url, match.start())
        # The host of a URL is an indicator in its own right, but it is not a
        # separate mention, so it does not add to the count.
        if not collector.add_address(host, match.start(), counted=False):
            if DOMAIN.fullmatch(host) and _valid_domain(host, marked_as_domain=True):
                collector.add("domain", host, match.start(), counted=False)
        blank(match.start(), match.start() + len(url))

    remaining = "".join(blanked)
    for match in EMAIL.finditer(remaining):
        if match.group(1).rsplit(".", 1)[-1].lower() in KNOWN_TLDS:
            collector.add("email", match.group(0).lower(), match.start())
            blank(match.start(), match.end())

    remaining = "".join(blanked)
    for match in IPV4.finditer(remaining):
        if _valid_ipv4(match.group(0)) and not VERSION_WORD.search(remaining[max(0, match.start() - 12) : match.start()]):
            collector.add_address(match.group(0), match.start())
    for match in IPV6.finditer(remaining):
        candidate = match.group(0)
        # Real addresses contain digits; this keeps out code such as "a::b".
        if ("::" in candidate or candidate.count(":") == 7) and any(char.isdigit() for char in candidate):
            collector.add_address(candidate, match.start())
    for match in DOMAIN.finditer(remaining):
        name = match.group(1).lower()
        marked_as_domain = any(token == name or token.endswith("." + name) or name.endswith("." + token) for token in defanged_names)
        if _valid_domain(name, marked_as_domain):
            collector.add("domain", name, match.start())
    for match in HASH.finditer(remaining):
        value = match.group(0).lower()
        if any(char.isdigit() for char in value) and any(char.isalpha() for char in value):
            collector.add(HASH_TYPES[len(value)], value, match.start())
    for match in CVE.finditer(remaining):
        collector.add("cve", re.sub(r"[\u2010-\u2013]", "-", match.group(0)).upper(), match.start())

    for indicator in collector.found.values():
        indicator.count = max(indicator.count, 1)
    order = {kind: index for index, kind in enumerate(TYPES)}
    return sorted(collector.found.values(), key=lambda i: (order[i.type], i.first_line))


def render_text(indicators: list[Indicator], defanged: bool = False) -> str:
    if not indicators:
        return "No indicators found."
    lines = [f"{len(indicators)} indicators found"]
    for kind in TYPES:
        group = [indicator for indicator in indicators if indicator.type == kind]
        if not group:
            continue
        lines += ["", f"{TYPE_TITLES[kind]} ({len(group)})"]
        for indicator in group:
            value = defang(indicator.value) if defanged and kind in ("url", "domain", "ipv4", "email") else indicator.value
            seen = f"  (x{indicator.count})" if indicator.count > 1 else ""
            lines.append(f"  {value}{seen}")
    return "\n".join(lines)


def render_csv(indicators: list[Indicator], defanged: bool = False) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value", "count", "first_line"])
    for indicator in indicators:
        value = defang(indicator.value) if defanged and indicator.type in ("url", "domain", "ipv4", "email") else indicator.value
        writer.writerow([indicator.type, value, indicator.count, indicator.first_line])
    return buffer.getvalue().rstrip("\n")


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "ioc",
        help="pull IPs, domains, URLs, hashes and CVEs out of text",
        description="Pull indicators of compromise out of text. Reads the named files, or standard input if none are given.",
    )
    parser.add_argument("files", nargs="*", metavar="FILE", help="text file(s) to read ('-' or nothing for standard input)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print the indicators as JSON")
    output.add_argument("--csv", action="store_true", help="print the indicators as CSV")
    parser.add_argument(
        "--types",
        metavar="LIST",
        help=f"only these types, comma separated ({', '.join(TYPES)}; 'ip' and 'hash' also work)",
    )
    parser.add_argument("--defang", action="store_true", help="print URLs, domains, IPs and emails in the safe hxxp://evil[.]com style")
    parser.add_argument("--internal", action="store_true", help="keep private and loopback addresses such as 10.0.0.5")
    parser.set_defaults(run=run)


def _wanted_types(spec: str | None) -> set[str]:
    if not spec:
        return set(TYPES)
    groups = {"ip": {"ipv4", "ipv6"}, "hash": {"md5", "sha1", "sha256", "sha512"}}
    wanted: set[str] = set()
    for name in (part.strip().lower() for part in spec.split(",") if part.strip()):
        if name in groups:
            wanted |= groups[name]
        elif name in TYPES:
            wanted.add(name)
        else:
            raise ValueError(f"unknown type '{name}' (choose from {', '.join(TYPES)}, ip, hash)")
    return wanted


def run(args: argparse.Namespace) -> int:
    wanted = _wanted_types(args.types)
    chunks: list[str] = []
    for path in args.files or ["-"]:
        if path == "-":
            chunks.append(sys.stdin.read())
        else:
            with open(path, encoding="utf-8", errors="replace") as handle:
                chunks.append(handle.read())
    indicators = [i for i in extract("\n".join(chunks), include_internal=args.internal) if i.type in wanted]
    if args.json:
        payload = [asdict(indicator) for indicator in indicators]
        if args.defang:
            for item in payload:
                if item["type"] in ("url", "domain", "ipv4", "email"):
                    item["value"] = defang(item["value"])
        json.dump(payload, sys.stdout, indent=2)
        print()
    elif args.csv:
        print(render_csv(indicators, defanged=args.defang))
    else:
        print(render_text(indicators, defanged=args.defang))
    return 0
