"""Phishing email analyzer.

Reads one saved email (.eml) and reports the signs of phishing it can see
without going online: failed sender checks, a sender name that does not match
the address, lookalike domains, links that hide where they go, and risky
attachments. It never opens a link or runs an attachment.
"""

from __future__ import annotations

import argparse
import email
import email.policy
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from famw import terminal
from famw.domains import BRANDS, is_ip, lookalike, registrable_domain, shared_host

SEVERITY_POINTS = {"high": 40, "medium": 20, "low": 8, "info": 0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
LIKELY_SCORE = 60
SUSPICIOUS_SCORE = 25

SHORTENERS = frozenset(
    "bit.ly tinyurl.com t.co goo.gl is.gd ow.ly rebrand.ly cutt.ly tiny.cc "
    "shorturl.at buff.ly rb.gy t.ly lnkd.in s.id".split()
)
RISKY_TLDS = frozenset("zip mov top xyz tk ml ga cf gq click country kim work rest icu cam".split())

EXECUTABLE_EXTENSIONS = frozenset(
    "exe scr com pif bat cmd ps1 vbs vbe js jse wsf wsh hta lnk jar msi msix dll "
    "cpl reg chm appx apk".split()
)
MACRO_EXTENSIONS = frozenset("docm xlsm pptm dotm xlam xlsb".split())
CONTAINER_EXTENSIONS = frozenset("zip rar 7z iso img vhd vhdx cab gz tar ace".split())
SMUGGLING_EXTENSIONS = frozenset("html htm shtml svg xhtml mht".split())
DOCUMENT_EXTENSIONS = frozenset("pdf doc docx xls xlsx ppt pptx txt jpg jpeg png gif csv rtf".split())
FILE_EXTENSIONS = (
    DOCUMENT_EXTENSIONS
    | EXECUTABLE_EXTENSIONS
    | MACRO_EXTENSIONS
    | CONTAINER_EXTENSIONS
    | SMUGGLING_EXTENSIONS
    | frozenset("json xml md log py sh mp3 mp4 ics eml".split())
) - {"com"}

PRESSURE_PHRASES = (
    "verify your account",
    "confirm your identity",
    "confirm your account",
    "account has been suspended",
    "account will be suspended",
    "account has been limited",
    "account will be closed",
    "unusual activity",
    "unusual sign-in",
    "suspicious activity",
    "within 24 hours",
    "within 48 hours",
    "immediately",
    "urgent",
    "act now",
    "final notice",
    "password will expire",
    "password expires",
    "update your payment",
    "payment failed",
    "gift card",
    "wire transfer",
    "click here",
)

# Brand names that are also common first names need another business word
# next to them before a display name counts as claiming to be the brand.
PERSON_NAME_BRANDS = frozenset({"chase"})
BUSINESS_WORDS = frozenset(
    "bank support security service services team alert alerts account accounts "
    "billing online customer card fraud notification notifications".split()
)

URL_IN_TEXT = re.compile(r"""(?:https?://|www\.)[^\s<>"')\]]+""", re.I)
DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,24})\b", re.I)
EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@((?:[a-z0-9-]+\.)+[a-z]{2,24})", re.I)


@dataclass
class Finding:
    severity: str
    code: str
    title: str
    detail: str = ""


@dataclass
class Link:
    url: str
    host: str
    text: str = ""
    source: str = "html"
    notes: list[str] = field(default_factory=list)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int


@dataclass
class Report:
    file: str
    headers: dict[str, str]
    authentication: dict[str, str | None]
    findings: list[Finding]
    links: list[Link]
    attachments: list[Attachment]
    score: int
    verdict: str

    def to_dict(self) -> dict:
        return asdict(self)


class _LinkParser(HTMLParser):
    """Collects every link and form target in an HTML body, with the text shown for it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.forms: list[str] = []
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._link_text: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name: value or "" for name, value in attrs}
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a" and attributes.get("href"):
            self._close_link()
            self._href = attributes["href"].strip()
        elif tag == "area" and attributes.get("href"):
            self.links.append((attributes["href"].strip(), ""))
        elif tag == "form":
            self.forms.append(attributes.get("action", "").strip())
        elif tag == "img" and self._href is not None and attributes.get("alt"):
            self._link_text.append(attributes["alt"])

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a":
            self._close_link()

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.text_parts.append(data)
        if self._href is not None:
            self._link_text.append(data)

    def _close_link(self) -> None:
        if self._href is not None:
            self.links.append((self._href, " ".join("".join(self._link_text).split())))
        self._href = None
        self._link_text = []

    def close(self) -> None:
        super().close()
        self._close_link()


# A saved email has at least one of these. A text file with "Note: buy milk" on its first line has none.
EMAIL_HEADERS = frozenset(
    "from to cc bcc subject date sender reply-to message-id in-reply-to references "
    "received return-path delivered-to mime-version content-type authentication-results".split()
)
# The first bytes of the container format that Outlook's .msg shares with old Word and Excel files,
# and the name every part of a .msg starts with, two bytes a letter.
_OLE_FILE = bytes.fromhex("d0cf11e0a1b11ae1")
_MSG_PART = "__substg1.0_".encode("utf-16-le")


def parse_message(raw: bytes) -> EmailMessage:
    """Read a saved email from its bytes. ValueError when the bytes are something else.

    Anything can be parsed as an email: bytes with no headers come out as a
    message with an empty envelope, and the checks then find little to object
    to. That must not be reported as "no strong signs of phishing".
    """
    if raw.startswith(_OLE_FILE) and _MSG_PART in raw:
        raise ValueError(
            "this is an Outlook .msg file, and famw reads .eml only. Open the message in Outlook on the web "
            "or the new Outlook and save it from there, which gives an .eml"
        )
    # A byte order mark or a blank line before the first header would turn the headers into body text.
    msg = email.message_from_bytes(raw.removeprefix(b"\xef\xbb\xbf").lstrip(), policy=email.policy.default)
    if not any(name.lower() in EMAIL_HEADERS for name in msg.keys()):
        raise ValueError(
            "this is not a saved email: it does not start with email headers such as From, To, Subject or Date. "
            "Save the message as .eml and check that file"
        )
    return msg  # type: ignore[return-value]


def load_message(path: str | Path) -> EmailMessage:
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        return parse_message(raw)
    except ValueError as err:
        raise ValueError(f"{path}: {err}") from None


def _header(msg: EmailMessage, name: str) -> str:
    try:
        value = msg.get(name)
    except Exception:  # a header too broken for the parser is treated as absent
        return ""
    return " ".join(str(value).split()) if value is not None else ""


def _address(msg: EmailMessage, name: str) -> tuple[str, str, str]:
    """Return (display name, address, domain) for the first address in a header."""
    raw = _header(msg, name)
    if not raw:
        return "", "", ""
    pairs = getaddresses([raw])
    display, address = pairs[0] if pairs else ("", "")
    address = address.strip().lower()
    domain = address.rsplit("@", 1)[1] if "@" in address else ""
    return display.strip(), address, domain


def parse_authentication(msg: EmailMessage) -> dict[str, str | None]:
    """Read the SPF, DKIM and DMARC results the receiving mail server wrote into the message.

    Only the topmost Authentication-Results header is used: servers add theirs
    above everything already there, so lower ones may have come from the sender.
    """
    result: dict[str, str | None] = {"spf": None, "dkim": None, "dmarc": None, "checked_by": None}
    try:
        headers = msg.get_all("Authentication-Results") or []
    except Exception:
        headers = []
    if headers:
        top = " ".join(str(headers[0]).split())
        result["checked_by"] = top.split(";", 1)[0].strip() or None
        for check in ("spf", "dkim", "dmarc"):
            values = [v.lower() for v in re.findall(rf"\b{check}\s*=\s*([a-z]+)", top, re.I)]
            if values:
                result[check] = "pass" if "pass" in values else values[0]
    if result["spf"] is None:
        received_spf = _header(msg, "Received-SPF")
        if received_spf:
            result["spf"] = received_spf.split()[0].lower()
    return result


def _bodies(msg: EmailMessage) -> tuple[str, str]:
    """Return (plain text, HTML) from every body part that is not an attachment."""
    plain: list[str] = []
    html: list[str] = []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        kind = part.get_content_type()
        if kind not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        if isinstance(content, bytes):
            content = content.decode("utf-8", "replace")
        (html if kind == "text/html" else plain).append(content)
    return "\n".join(plain), "\n".join(html)


def unwrap_url(url: str) -> str:
    """Undo the rewriting that mail security gateways apply, so the real target is checked."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    host = (parts.hostname or "").lower()
    if host.endswith("safelinks.protection.outlook.com"):
        target = parse_qs(parts.query).get("url")
        if target:
            return target[0]
    if host == "urldefense.com" and "/v3/__" in parts.path:
        target = url.split("/v3/__", 1)[1].split("__;", 1)[0]
        if target:
            return target
    if host in ("www.google.com", "google.com") and parts.path == "/url":
        query = parse_qs(parts.query)
        target = query.get("q") or query.get("url")
        if target:
            return target[0]
    return url


def _host_of(url: str) -> tuple[str, str, bool, int | None]:
    """Return (scheme, host, has_userinfo, port) for a URL, tolerating missing schemes."""
    candidate = url if re.match(r"^[a-z][a-z0-9+.-]*:", url, re.I) else "http://" + url
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError:
        return "", "", False, None
    return parts.scheme.lower(), (parts.hostname or "").lower(), "@" in parts.netloc, port


def _domain_shown_in(text: str) -> str:
    """If link text itself looks like a web address, return the registrable domain it shows."""
    text = text.strip()
    if not text or " " in text.strip("<> "):
        match = URL_IN_TEXT.search(text)
        if not match:
            return ""
        text = match.group(0)
    if "@" in text and not text.lower().startswith(("http", "www.")):
        return ""
    _, host, _, _ = _host_of(text)
    if not host or is_ip(host) or not DOMAIN_IN_TEXT.fullmatch(host):
        return ""
    ending = host.rsplit(".", 1)[-1]
    if ending in FILE_EXTENSIONS and not text.lower().startswith(("http", "www.")):
        return ""  # "report.pdf" is a file name, not a web address
    return registrable_domain(host)


def collect_links(plain: str, html: str) -> tuple[list[Link], list[str], str]:
    """Return every distinct link, the targets of any HTML forms, and the text a reader sees."""
    links: list[Link] = []
    seen: set[tuple[str, str]] = set()
    parser = _LinkParser()
    if html:
        parser.feed(html)
        parser.close()
    candidates = [(href, text, "html") for href, text in parser.links]
    visible_text = plain + "\n" + " ".join(parser.text_parts)
    linked = {href.rstrip("/") for href, _ in parser.links}
    for match in URL_IN_TEXT.finditer(visible_text):
        url = match.group(0).rstrip(".,;:!?")
        if url.rstrip("/") not in linked:
            candidates.append((url, "", "text"))
    for url, text, source in candidates:
        if url.startswith("#") or url.lower().startswith(("mailto:", "tel:", "cid:")):
            continue
        key = (url, text)
        if key in seen:
            continue
        seen.add(key)
        _, host, _, _ = _host_of(unwrap_url(url))
        links.append(Link(url=url, host=host, text=text, source=source))
    return links, parser.forms, visible_text


def _check_link(link: Link) -> list[Finding]:
    findings: list[Finding] = []
    target = unwrap_url(link.url)
    if target != link.url:
        link.notes.append(f"security gateway wrapper, real target: {target}")
    scheme, host, has_userinfo, port = _host_of(target)

    if scheme in ("javascript", "data", "vbscript", "file"):
        link.notes.append(f"{scheme}: link")
        findings.append(
            Finding("high", "link-scheme", f"Link runs code or opens local content ({scheme}:)", target[:120])
        )
        return findings
    if not host:
        return findings

    shown = _domain_shown_in(link.text)
    actual = registrable_domain(host)
    if shown and shown != actual:
        link.notes.append(f"text shows {shown}, goes to {actual}")
        findings.append(
            Finding(
                "high",
                "link-mismatch",
                f"Link text shows {shown} but the link goes to {actual}",
                f'Shown as "{link.text}", really {target}',
            )
        )
    if has_userinfo:
        link.notes.append("has text before an @ that hides the real host")
        findings.append(
            Finding(
                "high",
                "link-userinfo",
                f"Link hides its real host ({host}) behind an @ sign",
                target,
            )
        )
    if is_ip(host):
        link.notes.append("raw IP address")
        findings.append(
            Finding("medium", "link-ip", f"Link goes to a raw IP address ({host})", target)
        )
    else:
        match = lookalike(host)
        if match:
            link.notes.append(f"lookalike of {match[0]}")
            findings.append(
                Finding("high", "link-lookalike", f"Link domain {host} {match[1]}", target)
            )
        if any(label.startswith("xn--") for label in host.split(".")):
            link.notes.append("non-Latin characters")
            findings.append(
                Finding(
                    "medium",
                    "link-punycode",
                    f"Link domain {host} uses non-Latin characters that can imitate ordinary letters",
                    target,
                )
            )
        platform = shared_host(host)
        if platform:
            link.notes.append(f"free hosting platform ({platform})")
            findings.append(
                Finding(
                    "low",
                    "link-free-hosting",
                    f"Link goes to a page on {platform}, a platform where anyone can publish",
                    target,
                )
            )
        if actual in SHORTENERS:
            link.notes.append("link shortener")
            findings.append(
                Finding(
                    "low",
                    "link-shortener",
                    f"Link uses a shortener ({actual}), so the destination is hidden",
                    target,
                )
            )
        elif host.rsplit(".", 1)[-1] in RISKY_TLDS:
            link.notes.append("domain ending often used for abuse")
            findings.append(
                Finding(
                    "low",
                    "link-tld",
                    f"Link domain {host} uses an ending that is common in abuse (.{host.rsplit('.', 1)[-1]})",
                    target,
                )
            )
    if port not in (None, 80, 443):
        link.notes.append(f"unusual port {port}")
        findings.append(
            Finding("low", "link-port", f"Link uses an unusual port ({host}:{port})", target)
        )
    return findings


def _claimed_brand(display_name: str) -> str | None:
    """Return the brand a sender's display name claims to be, if any."""
    words = re.findall(r"[a-z0-9]+", display_name.lower())
    joined = "".join(words)
    for brand in sorted(BRANDS, key=len, reverse=True):
        if brand in words:
            if brand in PERSON_NAME_BRANDS and not BUSINESS_WORDS.intersection(words):
                continue
            return brand
        if len(brand) >= 8 and brand in joined:
            return brand
    return None


def _check_sender(msg: EmailMessage, auth: dict[str, str | None]) -> list[Finding]:
    findings: list[Finding] = []
    display, address, domain = _address(msg, "From")
    if not address:
        findings.append(Finding("medium", "from-missing", "The message has no usable From address"))
        return findings
    sender_domain = registrable_domain(domain)

    brand = _claimed_brand(display)
    if brand and sender_domain not in BRANDS[brand]:
        findings.append(
            Finding(
                "high",
                "display-name-brand",
                f'Sender name claims to be {brand} but the address is at {domain}',
                f'"{display}" <{address}>',
            )
        )
    shown_email = EMAIL_IN_TEXT.search(display)
    if shown_email and registrable_domain(shown_email.group(1)) != sender_domain:
        findings.append(
            Finding(
                "high",
                "display-name-address",
                "Sender name shows a different email address from the real one",
                f'"{display}" <{address}>',
            )
        )

    match = lookalike(domain)
    if match:
        findings.append(
            Finding("high", "from-lookalike", f"Sender domain {domain} {match[1]}", address)
        )
    if any(label.startswith("xn--") for label in domain.split(".")):
        findings.append(
            Finding(
                "medium",
                "from-punycode",
                f"Sender domain {domain} uses non-Latin characters that can imitate ordinary letters",
            )
        )

    _, reply_address, reply_domain = _address(msg, "Reply-To")
    if reply_address and registrable_domain(reply_domain) != sender_domain:
        findings.append(
            Finding(
                "medium",
                "reply-to-mismatch",
                f"Replies go to a different domain ({reply_domain}) from the sender ({domain})",
                f"Reply-To: {reply_address}",
            )
        )
    _, bounce_address, bounce_domain = _address(msg, "Return-Path")
    if bounce_address and registrable_domain(bounce_domain) != sender_domain:
        findings.append(
            Finding(
                "low",
                "return-path-mismatch",
                f"Bounce address is at a different domain ({bounce_domain}) from the sender ({domain})",
                "Normal for mail sent through a mailing service, but worth noting next to other signs.",
            )
        )

    spf, dkim, dmarc = auth["spf"], auth["dkim"], auth["dmarc"]
    if dmarc == "fail":
        findings.append(
            Finding(
                "high",
                "dmarc-fail",
                f"DMARC failed: {domain} did not authorise this message",
                "The receiving server could not tie the message to the domain in the From line.",
            )
        )
    if spf in ("fail", "softfail"):
        findings.append(
            Finding(
                "medium" if spf == "fail" else "low",
                "spf-fail",
                f"SPF {spf}: the sending server is not on the sender domain's approved list",
            )
        )
    if dkim == "fail":
        findings.append(
            Finding(
                "medium",
                "dkim-fail",
                "DKIM failed: the signature does not match the message",
                "The message was altered after signing or the signature was forged.",
            )
        )
    if spf is None and dkim is None and dmarc is None:
        findings.append(
            Finding(
                "info",
                "auth-missing",
                "No SPF, DKIM or DMARC results are recorded in this file",
                "Sender checks cannot be judged. Export the message from the receiving mailbox "
                "with full headers to get them.",
            )
        )
    return findings


def collect_attachments(msg: EmailMessage) -> list[Attachment]:
    attachments: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename and part.get_content_disposition() != "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            Attachment(filename=filename or "(no name)", content_type=part.get_content_type(), size=len(payload))
        )
    return attachments


def _check_attachment(attachment: Attachment) -> list[Finding]:
    name = attachment.filename.strip().lower()
    pieces = name.split(".")
    extension = pieces[-1] if len(pieces) > 1 else ""
    findings: list[Finding] = []
    if extension in EXECUTABLE_EXTENSIONS:
        if len(pieces) > 2 and pieces[-2] in DOCUMENT_EXTENSIONS:
            findings.append(
                Finding(
                    "high",
                    "attachment-double-extension",
                    f"Attachment {attachment.filename} is a program disguised as a .{pieces[-2]} file",
                )
            )
        else:
            findings.append(
                Finding(
                    "high",
                    "attachment-executable",
                    f"Attachment {attachment.filename} is a program or script (.{extension})",
                )
            )
    elif extension in MACRO_EXTENSIONS:
        findings.append(
            Finding(
                "medium",
                "attachment-macro",
                f"Attachment {attachment.filename} is an Office file that can run macros",
            )
        )
    elif extension in SMUGGLING_EXTENSIONS:
        findings.append(
            Finding(
                "medium",
                "attachment-html",
                f"Attachment {attachment.filename} is a web page file, often used for fake login pages",
            )
        )
    elif extension in CONTAINER_EXTENSIONS:
        findings.append(
            Finding(
                "low",
                "attachment-archive",
                f"Attachment {attachment.filename} is an archive or disk image, which hides its contents from mail filters",
            )
        )
    return findings


def _check_wording(subject: str, text: str) -> list[Finding]:
    haystack = " ".join(f"{subject} {text}".lower().split())
    hits = [phrase for phrase in PRESSURE_PHRASES if phrase in haystack]
    if len(hits) < 2:
        return []
    return [
        Finding(
            "low",
            "pressure-wording",
            "The wording pushes the reader to act quickly",
            "Phrases: " + ", ".join(hits[:6]),
        )
    ]


def analyze_message(msg: EmailMessage, name: str = "") -> Report:
    auth = parse_authentication(msg)
    findings = _check_sender(msg, auth)

    plain, html = _bodies(msg)
    links, forms, visible_text = collect_links(plain, html)
    for link in links:
        findings.extend(_check_link(link))
    if forms:
        targets = ", ".join(sorted({target or "(no target)" for target in forms}))
        findings.append(
            Finding(
                "medium",
                "html-form",
                "The email contains a form that asks for input inside the message",
                f"Sends to: {targets}",
            )
        )

    attachments = collect_attachments(msg)
    for attachment in attachments:
        findings.extend(_check_attachment(attachment))

    findings.extend(_check_wording(_header(msg, "Subject"), visible_text))

    findings = _dedupe(findings)
    findings.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    score = min(100, sum(SEVERITY_POINTS[f.severity] for f in findings))
    if score >= LIKELY_SCORE:
        verdict = "likely phishing"
    elif score >= SUSPICIOUS_SCORE:
        verdict = "suspicious"
    else:
        verdict = "no strong signs of phishing"

    headers = {
        key: _header(msg, key)
        for key in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID")
        if _header(msg, key)
    }
    return Report(
        file=name,
        headers=headers,
        authentication=auth,
        findings=findings,
        links=links,
        attachments=attachments,
        score=score,
        verdict=verdict,
    )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.code, finding.title)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def analyze_file(path: str | Path) -> Report:
    return analyze_message(load_message(path), name=str(path))


def render_text(report: Report) -> str:
    lines = [f"Phishing check: {report.file}", f"Verdict: {report.verdict.upper()} (score {report.score}/100)", ""]
    for key, value in report.headers.items():
        lines.append(f"  {key + ':':<13}{value}")

    auth = report.authentication
    lines += ["", "Sender checks" + (f" (recorded by {auth['checked_by']})" if auth["checked_by"] else "")]
    for check in ("spf", "dkim", "dmarc"):
        lines.append(f"  {check.upper():<6}{auth[check] or 'not recorded'}")

    lines += ["", f"Findings ({len(report.findings)})"]
    if not report.findings:
        lines.append("  none")
    for finding in report.findings:
        lines.append(f"  [{finding.severity.upper():<6}] {finding.title}")
        if finding.detail:
            lines.append(f"           {finding.detail}")

    lines += ["", f"Links ({len(report.links)})"]
    if not report.links:
        lines.append("  none")
    for number, link in enumerate(report.links, 1):
        lines.append(f"  {number}. {link.url}")
        if link.text and link.text != link.url:
            lines.append(f'     shown as: "{link.text}"')
        for note in link.notes:
            lines.append(f"     ! {note}")

    lines += ["", f"Attachments ({len(report.attachments)})"]
    if not report.attachments:
        lines.append("  none")
    for attachment in report.attachments:
        lines.append(f"  {attachment.filename} ({attachment.content_type}, {attachment.size} bytes)")

    if report.verdict == "no strong signs of phishing":
        lines += ["", "This is not proof the message is safe; it only means none of the checks fired strongly."]
    return terminal.join_lines(lines)


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "phish",
        help="check a saved email (.eml) for signs of phishing",
        description="Check saved emails (.eml) for signs of phishing. Works offline; never opens links.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE.eml", help="email file(s) to check")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.set_defaults(run=run)


def run(args: argparse.Namespace) -> int:
    reports = [analyze_file(path) for path in args.files]
    if args.json:
        payload = [report.to_dict() for report in reports]
        json.dump(payload[0] if len(payload) == 1 else payload, sys.stdout, indent=2)
        print()
    else:
        print("\n\n".join(render_text(report) for report in reports))
    return 1 if any(report.score >= SUSPICIOUS_SCORE for report in reports) else 0
