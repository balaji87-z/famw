"""Security header grader.

Fetches one web address the way a browser would and grades the protections
the server switches on through response headers: HTTPS and HSTS, Content
Security Policy, clickjacking protection, cookie flags and a few more. It
sends ordinary GET requests only and never attacks the site.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from urllib.parse import urljoin, urlsplit

from famw import __version__, terminal

USER_AGENT = f"Mozilla/5.0 (compatible; famw-headers/{__version__}; security header check)"
PROBE_ORIGIN = "https://famw-origin-check.example"
MAX_REDIRECTS = 10
HSTS_MIN_AGE = 15552000  # 180 days, the shortest period commonly accepted as adequate
STATUS_ORDER = {"fail": 0, "warn": 1, "info": 2, "pass": 3}

GOOD_REFERRER_POLICIES = frozenset(
    {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin"}
)
SESSION_COOKIE = re.compile(r"sess|sid$|token|auth|jwt|login|remember|csrf|xsrf", re.I)
VERSION_IN_HEADER = re.compile(r"\d+\.\d+")


@dataclass
class Hop:
    url: str
    status: int
    location: str | None = None


@dataclass
class Page:
    """The response that was graded, and how the request got there."""

    url: str
    status: int
    headers: list[tuple[str, str]]
    hops: list[Hop] = field(default_factory=list)

    def get_all(self, name: str) -> list[str]:
        return [value.strip() for key, value in self.headers if key.lower() == name.lower()]

    def get(self, name: str) -> str | None:
        values = self.get_all(name)
        return ", ".join(values) if values else None


@dataclass
class TlsInfo:
    version: str | None = None
    trusted: bool = True
    error: str | None = None
    expires: str | None = None
    days_left: int | None = None


@dataclass
class Check:
    id: str
    title: str
    status: str  # pass, warn, fail or info
    detail: str
    fix: str = ""
    points_lost: int = 0


@dataclass
class Report:
    requested: str
    url: str
    status: int
    hops: list[Hop]
    tls: TlsInfo | None
    checks: list[Check]
    score: int
    grade: str

    def to_dict(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------- fetching


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Leaves every redirect unread, Location header included; fetch() decides what to follow."""

    def http_error_302(self, *args, **kwargs):  # noqa: D401 - urllib hook
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _is_web_address(url: str) -> bool:
    return urlsplit(url).scheme.lower() in ("http", "https")


_EDGES = "".join(map(chr, range(0x21)))


def _as_sent(url: str, charset: str) -> str:
    """The address as a browser would send it.

    Servers and people write spaces and accented letters into addresses; a
    browser percent-encodes them, and Python's HTTP client refuses them.
    `charset` is how to turn a letter back into bytes: "latin-1" for a header
    value, which arrives one character per byte, and "utf-8" for typed text.
    """
    url = url.strip(_EDGES).translate({ord(character): None for character in "\t\r\n"})
    return "".join(
        character if "!" <= character <= "~" else "".join(f"%{byte:02X}" for byte in character.encode(charset, "surrogateescape"))
        for character in url
    )


def _has_host_and_port(url: str) -> bool:
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 - reading it is the check: it raises for a port that is not a number
    except ValueError:
        return False
    return bool(parts.hostname)


def _redirect_target(current: str, location: str) -> str:
    """Where a redirect leads, ready to request. OSError when it leads nowhere this tool should go."""
    # repr and a length limit below, because the server wrote this and it is about to be shown in a terminal
    try:
        target = _as_sent(urljoin(current, location), "latin-1")
        readable = _has_host_and_port(target) or not _is_web_address(target)
    except ValueError:
        readable = False
    if not readable:
        raise OSError(f"{current} redirects to {location[:200]!r}, which cannot be read as an address")
    if not _is_web_address(target):
        raise OSError(f"{current} redirects to {target[:200]!r}, which is not a web address, so it was not followed")
    return target


def _open_once(url: str, timeout: float, verify: bool, origin: str | None = None) -> tuple[int, list[tuple[str, str]]]:
    # urllib would also open file:, ftp: and data: addresses, and a server chooses where a redirect points.
    if not _is_web_address(url):
        raise ValueError(f"{url!r} is not a web address")
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"}
    if origin:
        headers["Origin"] = origin
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, list(response.headers.items())
    except urllib.error.HTTPError as err:  # any 3xx, 4xx or 5xx answer still has headers worth reading
        with err:
            return err.code, list(err.headers.items())


def fetch(url: str, timeout: float = 15.0, verify: bool = True) -> Page:
    """GET a URL, following redirects by hand so that every hop is recorded."""
    hops: list[Hop] = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        try:
            status, headers = _open_once(current, timeout, verify, origin=PROBE_ORIGIN)
        except urllib.error.URLError as err:
            if isinstance(err.reason, ssl.SSLCertVerificationError):
                raise err.reason from None
            raise OSError(f"could not fetch {current} ({err.reason})") from None
        except (socket.timeout, TimeoutError):
            raise OSError(f"timed out fetching {current}") from None
        except ConnectionError:
            # urllib names the address only for what goes wrong while sending; this is while reading the answer.
            raise OSError(f"could not fetch {current} (the connection was cut off before an answer came)") from None
        except http.client.InvalidURL:
            raise OSError(f"could not fetch {current} (it cannot be sent as a request)") from None
        except http.client.HTTPException as err:
            # The text of these errors quotes what the other side sent, so only the kind is shown.
            raise OSError(f"{current} did not answer the way a web server does ({type(err).__name__})") from None
        except UnicodeError:
            raise OSError(f"could not fetch {current} (the host name cannot be looked up)") from None
        location = next((value for key, value in headers if key.lower() == "location"), None)
        if status in (301, 302, 303, 307, 308) and location:
            target = _redirect_target(current, location)
            hops.append(Hop(current, status, location))
            current = target
            continue
        return Page(current, status, headers, hops)
    raise OSError(f"more than {MAX_REDIRECTS} redirects starting from {url}")


def tls_info(host: str, port: int = 443, timeout: float = 15.0) -> TlsInfo:
    """Connect once to read the TLS version and the certificate's trust and expiry."""
    info = TlsInfo()
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as secured:
                info.version = secured.version()
                certificate = secured.getpeercert()
    except ssl.SSLCertVerificationError as err:
        info.trusted = False
        info.error = err.verify_message or str(err)
        return info
    except (OSError, ssl.SSLError) as err:
        info.trusted = False
        info.error = str(err)
        return info
    not_after = (certificate or {}).get("notAfter")
    if not_after:
        expires = ssl.cert_time_to_seconds(not_after)
        info.expires = time.strftime("%Y-%m-%d", time.gmtime(expires))
        info.days_left = int((expires - time.time()) // 86400)
    return info


def plain_http_behaviour(host: str, timeout: float = 15.0) -> str:
    """What the site does on plain HTTP: 'redirects', 'serves', 'closed' or 'elsewhere'."""
    try:
        status, headers = _open_once(f"http://{host}/", timeout, verify=True)
    except (urllib.error.URLError, OSError, http.client.HTTPException, UnicodeError):
        return "closed"
    location = next((value for key, value in headers if key.lower() == "location"), "")
    if status in (301, 302, 303, 307, 308):
        try:
            target = urljoin(f"http://{host}/", location)
        except ValueError:
            return "elsewhere"
        return "redirects" if target.lower().startswith("https://") else "elsewhere"
    return "serves"


# -------------------------------------------------------------------- parsing


def parse_csp(value: str) -> dict[str, list[str]]:
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        words = part.split()
        if words and words[0].lower() not in policy:
            policy[words[0].lower()] = [word.lower() for word in words[1:]]
    return policy


def csp_weaknesses(policy: dict[str, list[str]]) -> dict[str, str]:
    """Weak points in one Content Security Policy, as {id: explanation}."""
    found: dict[str, str] = {}
    scripts = policy.get("script-src", policy.get("default-src"))
    if scripts is None:
        found["no-script-limit"] = "does not restrict where scripts come from (no script-src or default-src)"
    else:
        # Browsers ignore 'unsafe-inline' and plain host names when a nonce,
        # hash or 'strict-dynamic' is present, so those policies are not weak.
        strict = any(source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for source in scripts)
        dynamic = "'strict-dynamic'" in scripts
        if "'unsafe-inline'" in scripts and not strict:
            found["unsafe-inline"] = "allows inline scripts ('unsafe-inline'), which is what most XSS attacks need"
        if "'unsafe-eval'" in scripts:
            found["unsafe-eval"] = "allows eval() ('unsafe-eval')"
        broad = [source for source in scripts if source in ("*", "http:", "https:", "data:")]
        if broad and not dynamic:
            found["broad-script-source"] = f"allows scripts from anywhere ({' '.join(broad)})"
    objects = policy.get("object-src", policy.get("default-src"))
    if objects is None or objects not in (["'none'"], ["'self'"]):
        found["object-src"] = "does not block plugins (object-src 'none')"
    if "base-uri" not in policy:
        found["base-uri"] = "does not set base-uri, so an injected <base> tag can redirect script loads"
    return found


def parse_cookie(header: str) -> tuple[str, dict[str, str]]:
    parts = [part.strip() for part in header.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attributes = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip()
    return name, attributes


def hsts_max_age(value: str) -> int | None:
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    return int(match.group(1)) if match else None


# -------------------------------------------------------------------- grading


def _check_transport(page: Page, tls: TlsInfo | None, plain_http: str | None) -> list[Check]:
    checks: list[Check] = []
    secure = page.url.lower().startswith("https://")
    if not secure:
        checks.append(
            Check(
                "https",
                "HTTPS",
                "fail",
                "the page is served over plain HTTP, so anyone on the network path can read and change it",
                "serve the site over HTTPS and redirect HTTP to it",
                100,
            )
        )
        return checks
    checks.append(Check("https", "HTTPS", "pass", "the page is served over HTTPS"))

    if tls is not None:
        if not tls.trusted:
            checks.append(
                Check(
                    "certificate",
                    "Certificate",
                    "fail",
                    f"browsers will not trust the certificate: {tls.error}",
                    "install a valid certificate for this host name",
                    100,
                )
            )
        else:
            if tls.days_left is not None and tls.days_left < 14:
                checks.append(
                    Check(
                        "certificate",
                        "Certificate",
                        "warn",
                        f"trusted, but expires on {tls.expires} ({tls.days_left} days left)",
                        "renew the certificate",
                        5,
                    )
                )
            else:
                left = f", expires {tls.expires} ({tls.days_left} days left)" if tls.expires else ""
                checks.append(Check("certificate", "Certificate", "pass", f"trusted{left}"))
            if tls.version in ("TLSv1", "TLSv1.1", "SSLv3"):
                checks.append(
                    Check("tls-version", "TLS version", "fail", f"connected with {tls.version}, which is obsolete", "enable TLS 1.2 and 1.3 only", 20)
                )
            elif tls.version:
                checks.append(Check("tls-version", "TLS version", "pass", f"connected with {tls.version}"))

    if plain_http == "serves":
        checks.append(
            Check(
                "http-redirect",
                "HTTP to HTTPS redirect",
                "fail",
                "the plain HTTP address answers with content instead of redirecting to HTTPS",
                "answer every HTTP request with a 301 redirect to the HTTPS address",
                15,
            )
        )
    elif plain_http == "elsewhere":
        checks.append(
            Check(
                "http-redirect",
                "HTTP to HTTPS redirect",
                "warn",
                "the plain HTTP address redirects, but not straight to an HTTPS address",
                "redirect HTTP to HTTPS on the same host first",
                8,
            )
        )
    elif plain_http == "redirects":
        checks.append(Check("http-redirect", "HTTP to HTTPS redirect", "pass", "plain HTTP redirects to HTTPS"))
    elif plain_http == "closed":
        checks.append(Check("http-redirect", "HTTP to HTTPS redirect", "pass", "nothing answers on plain HTTP"))

    hsts = page.get("Strict-Transport-Security")
    recommended = "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    if not hsts:
        checks.append(
            Check(
                "hsts",
                "Strict-Transport-Security",
                "fail",
                "missing, so a first visit over HTTP can be intercepted before the redirect",
                f"add  {recommended}",
                20,
            )
        )
    else:
        age = hsts_max_age(hsts)
        if age is None or age < HSTS_MIN_AGE:
            shown = "no max-age" if age is None else f"max-age is {age} seconds ({age // 86400} days)"
            checks.append(
                Check("hsts", "Strict-Transport-Security", "warn", f"present but short-lived: {shown}", f"use  {recommended}", 8)
            )
        else:
            extra = "" if "includesubdomains" in hsts.lower() else "; subdomains are not covered (no includeSubDomains)"
            checks.append(Check("hsts", "Strict-Transport-Security", "pass", f"max-age is {age // 86400} days{extra}"))
    return checks


def _check_csp(page: Page) -> list[Check]:
    enforced = page.get_all("Content-Security-Policy")
    report_only = page.get_all("Content-Security-Policy-Report-Only")
    starter = "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    if not enforced:
        if report_only:
            return [
                Check(
                    "csp",
                    "Content-Security-Policy",
                    "fail",
                    "only a report-only policy is set, which logs violations but blocks nothing",
                    "once the reports are clean, send the same policy as Content-Security-Policy",
                    20,
                )
            ]
        return [
            Check(
                "csp",
                "Content-Security-Policy",
                "fail",
                "missing, so the browser will run any script an attacker manages to inject",
                f"start from  {starter}  and loosen it only where the site breaks",
                25,
            )
        ]
    # Several policies all apply at once, so a weakness only matters if every policy has it.
    per_policy = [csp_weaknesses(parse_csp(value)) for value in enforced]
    shared = set(per_policy[0]).intersection(*per_policy[1:])
    weaknesses = {key: per_policy[0][key] for key in per_policy[0] if key in shared}
    costs = {"no-script-limit": 20, "unsafe-inline": 10, "broad-script-source": 10, "unsafe-eval": 5, "object-src": 2, "base-uri": 2}
    if not weaknesses:
        return [Check("csp", "Content-Security-Policy", "pass", "present, with no common weakness")]
    serious = {"no-script-limit", "unsafe-inline", "broad-script-source"} & set(weaknesses)
    return [
        Check(
            "csp",
            "Content-Security-Policy",
            "fail" if "no-script-limit" in weaknesses else "warn",
            "present, but it " + "; ".join(weaknesses.values()),
            "replace 'unsafe-inline' with nonces or hashes and list exact script hosts" if serious else "add  object-src 'none'; base-uri 'self'",
            min(25, sum(costs[key] for key in weaknesses)),
        )
    ]


def _check_framing(page: Page) -> Check:
    frame_options = (page.get("X-Frame-Options") or "").lower()
    policies = [parse_csp(value) for value in page.get_all("Content-Security-Policy")]
    ancestors = next((policy["frame-ancestors"] for policy in policies if "frame-ancestors" in policy), None)
    if ancestors is not None and "*" not in ancestors:
        return Check("framing", "Clickjacking protection", "pass", f"CSP frame-ancestors {' '.join(ancestors)}")
    if frame_options.split(",")[0].strip() in ("deny", "sameorigin"):
        return Check("framing", "Clickjacking protection", "pass", f"X-Frame-Options: {frame_options}")
    return Check(
        "framing",
        "Clickjacking protection",
        "fail",
        "other sites can show this page inside a hidden frame and trick visitors into clicking it",
        "add  X-Frame-Options: DENY  (or frame-ancestors 'none' in the CSP)",
        10,
    )


def _check_small_headers(page: Page) -> list[Check]:
    checks: list[Check] = []
    sniff = (page.get("X-Content-Type-Options") or "").lower()
    if "nosniff" in sniff:
        checks.append(Check("nosniff", "X-Content-Type-Options", "pass", "nosniff"))
    else:
        checks.append(
            Check(
                "nosniff",
                "X-Content-Type-Options",
                "fail",
                "missing, so browsers may guess a file's type and run an upload as a script",
                "add  X-Content-Type-Options: nosniff",
                5,
            )
        )

    referrer = page.get("Referrer-Policy")
    if not referrer:
        checks.append(
            Check(
                "referrer",
                "Referrer-Policy",
                "warn",
                "missing; current browsers default to a safe value, older ones send the full address to other sites",
                "add  Referrer-Policy: strict-origin-when-cross-origin",
                3,
            )
        )
    else:
        # The last value a browser understands wins, so judge that one.
        effective = [value.strip().lower() for value in referrer.split(",") if value.strip()][-1]
        if effective in GOOD_REFERRER_POLICIES:
            checks.append(Check("referrer", "Referrer-Policy", "pass", effective))
        else:
            checks.append(
                Check(
                    "referrer",
                    "Referrer-Policy",
                    "warn",
                    f"'{effective}' can send full page addresses, including any secrets in them, to other sites",
                    "use  Referrer-Policy: strict-origin-when-cross-origin",
                    5,
                )
            )

    if page.get("Permissions-Policy"):
        checks.append(Check("permissions", "Permissions-Policy", "pass", "present"))
    else:
        checks.append(
            Check(
                "permissions",
                "Permissions-Policy",
                "warn",
                "missing, so embedded content can ask for the camera, microphone or location",
                "add  Permissions-Policy: camera=(), microphone=(), geolocation=()",
                2,
            )
        )
    return checks


def _check_cookies(page: Page) -> list[Check]:
    cookies = [parse_cookie(value) for value in page.get_all("Set-Cookie")]
    if not cookies:
        return [Check("cookies", "Cookies", "info", "this response sets no cookies (a login page may set some later)")]
    secure_site = page.url.lower().startswith("https://")
    problems: list[str] = []
    lost = 0
    no_secure = [name for name, attrs in cookies if "secure" not in attrs]
    no_http_only = [name for name, attrs in cookies if "httponly" not in attrs and SESSION_COOKIE.search(name)]
    no_same_site = [name for name, attrs in cookies if "samesite" not in attrs]
    cross_site = [name for name, attrs in cookies if attrs.get("samesite", "").lower() == "none" and "secure" not in attrs]
    if no_secure and secure_site:
        problems.append(f"without Secure (can leak over plain HTTP): {', '.join(no_secure)}")
        lost += 5
    if no_http_only:
        problems.append(f"session-like cookies readable by scripts (no HttpOnly): {', '.join(no_http_only)}")
        lost += 5
    if no_same_site:
        problems.append(f"without SameSite: {', '.join(no_same_site)}")
        lost += 2
    if cross_site:
        problems.append(f"SameSite=None without Secure (browsers reject these): {', '.join(cross_site)}")
    if not problems:
        return [Check("cookies", "Cookies", "pass", f"{len(cookies)} set, all with Secure, HttpOnly where needed, and SameSite")]
    return [
        Check(
            "cookies",
            "Cookies",
            "fail" if lost >= 5 else "warn",
            "; ".join(problems),
            "set cookies with  Secure; HttpOnly; SameSite=Lax",
            lost,
        )
    ]


def _check_leaks(page: Page) -> Check:
    leaks: list[str] = []
    server = page.get("Server")
    if server and VERSION_IN_HEADER.search(server):
        leaks.append(f"Server: {server}")
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        value = page.get(name)
        if value:
            leaks.append(f"{name}: {value}")
    if not leaks:
        return Check("leaks", "Software details", "pass", "no software versions advertised")
    return Check(
        "leaks",
        "Software details",
        "warn",
        "the server tells everyone what it runs: " + "; ".join(leaks),
        "remove these headers or strip the version numbers",
        min(5, 2 * len(leaks)),
    )


def _check_cors(page: Page) -> Check | None:
    allowed = page.get("Access-Control-Allow-Origin")
    credentials = (page.get("Access-Control-Allow-Credentials") or "").lower() == "true"
    if allowed != PROBE_ORIGIN:
        return None
    if credentials:
        return Check(
            "cors",
            "Cross-origin access",
            "fail",
            "the server trusts any website that asks, with the visitor's cookies included; "
            "any site the visitor opens can read their data here",
            "allow only a fixed list of origins when Access-Control-Allow-Credentials is true",
            20,
        )
    return Check(
        "cors",
        "Cross-origin access",
        "info",
        "the server echoes back whatever origin asks (without cookies); fine for public data only",
    )


def letter(score: int) -> str:
    for minimum, grade in ((90, "A"), (75, "B"), (60, "C"), (45, "D")):
        if score >= minimum:
            return grade
    return "F"


def grade(page: Page, tls: TlsInfo | None = None, plain_http: str | None = None, requested: str = "") -> Report:
    checks = _check_transport(page, tls, plain_http)
    checks += _check_csp(page)
    checks.append(_check_framing(page))
    checks += _check_small_headers(page)
    checks += _check_cookies(page)
    checks.append(_check_leaks(page))
    cors = _check_cors(page)
    if cors:
        checks.append(cors)
    checks.sort(key=lambda check: (STATUS_ORDER[check.status], -check.points_lost))
    score = max(0, 100 - sum(check.points_lost for check in checks))
    return Report(requested or page.url, page.url, page.status, page.hops, tls, checks, score, letter(score))


def check_url(url: str, timeout: float = 15.0) -> Report:
    requested = url
    url = _as_sent(url, "utf-8")
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    if not _has_host_and_port(url):
        raise ValueError(f"'{requested}' is not a web address")

    try:
        page = fetch(url, timeout)
    except ssl.SSLCertVerificationError:
        # Still grade the headers; the certificate check below records the failure.
        page = fetch(url, timeout, verify=False)

    final = urlsplit(page.url)
    tls = plain_http = None
    if final.scheme == "https" and final.hostname:
        tls = tls_info(final.hostname, final.port or 443, timeout)
        plain_http = plain_http_behaviour(final.hostname, timeout) if final.port in (None, 443) else None
    return grade(page, tls, plain_http, requested)


# -------------------------------------------------------------------- printing


def render_text(report: Report) -> str:
    lines = [f"Security headers: {report.url}"]
    if report.hops:
        lines.append(f"  reached after {len(report.hops)} redirect{'s' if len(report.hops) != 1 else ''} from {report.hops[0].url}")
    if report.status >= 400:
        lines.append(f"  note: the server answered {report.status}, so these are the headers of an error page")
    lines += [f"Grade: {report.grade} ({report.score}/100)", ""]
    for check in report.checks:
        lost = f"  (-{check.points_lost})" if check.points_lost else ""
        lines.append(f"  {check.status.upper():<4}  {check.title}{lost}")
        lines.append(f"        {check.detail}")
        if check.fix:
            lines.append(f"        fix: {check.fix}")
    return terminal.join_lines(lines)


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "headers",
        help="grade a website's security headers, cookies and HTTPS setup",
        description="Grade the security headers, cookie flags and HTTPS setup of a web address. "
        "Sends a few ordinary GET requests; it does not attack the site.",
    )
    parser.add_argument("urls", nargs="+", metavar="URL", help="address to check (https:// is assumed if left out)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--timeout", type=float, default=15.0, metavar="SECONDS", help="network timeout (default 15)")
    parser.add_argument(
        "--fail-below",
        choices=["A", "B", "C", "D"],
        default="B",
        help="exit with 1 when the grade is below this (default B)",
    )
    parser.set_defaults(run=run)


def run(args: argparse.Namespace) -> int:
    reports = [check_url(url, args.timeout) for url in args.urls]
    if args.json:
        payload = [report.to_dict() for report in reports]
        json.dump(payload[0] if len(payload) == 1 else payload, sys.stdout, indent=2)
        print()
    else:
        print("\n\n".join(render_text(report) for report in reports))
    order = "ABCDF"
    return 1 if any(order.index(report.grade) > order.index(args.fail_below) for report in reports) else 0
