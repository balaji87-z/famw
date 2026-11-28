"""Domain helpers shared by the tools: registrable domains and lookalike checks."""

from __future__ import annotations

import functools
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# A snapshot of the Public Suffix List (https://publicsuffix.org), the list
# browsers use to tell where a registry's part of a name ends ("co.uk",
# "com.br") and the part someone registered begins. The file is shipped
# unchanged, with its own licence notice (MPL 2.0) at the top;
# scripts/update_public_suffix_list.py fetches a newer one.
SUFFIX_LIST_FILE = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


@dataclass(frozen=True)
class SuffixList:
    """The registry-run endings from the Public Suffix List (its "ICANN" section)."""

    version: str  # the date the list was built, as its header gives it
    rules: frozenset[str]  # "com", "co.uk"
    wildcards: frozenset[str]  # "ck" stands for the rule "*.ck": every name directly under it is an ending
    exceptions: frozenset[str]  # "www.ck" stands for "!www.ck": not an ending although "*.ck" says so
    tlds: frozenset[str]  # the last label of every rule

    @property
    def date(self) -> str:
        return self.version[:10]


def _ascii_label(label: str) -> str:
    """One label of a name in the form DNS uses, so "bücher" and "xn--bcher-kva" compare equal."""
    label = label.lower()
    if label.isascii():
        return label
    try:
        return "xn--" + unicodedata.normalize("NFC", label).encode("punycode").decode("ascii")
    except UnicodeError:
        return label


def _ascii_name(name: str) -> str:
    return ".".join(_ascii_label(label) for label in name.split("."))


def parse_suffix_list(text: str) -> SuffixList:
    """Read the Public Suffix List's own file format, keeping the registry-run section only.

    The second section lists names run by companies that let customers have
    subdomains ("github.io"). Those are left out on purpose: this module keeps
    its own list of hosting platforms (SHARED_HOSTS) and reports a page on one
    as exactly that.
    """
    version = ""
    rules: set[str] = set()
    wildcards: set[str] = set()
    exceptions: set[str] = set()
    inside = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("//"):
            if line.startswith("// VERSION:"):
                version = line.split(":", 1)[1].strip()
            elif "===BEGIN ICANN DOMAINS===" in line:
                inside = True
            elif "===END ICANN DOMAINS===" in line:
                break
            continue
        if not inside or not line:
            continue
        rule = line.split(None, 1)[0]
        if not rule.isascii():
            rule = _ascii_name(rule)
        if rule.startswith("!"):
            exceptions.add(rule[1:])
        elif rule.startswith("*."):
            wildcards.add(rule[2:])
        else:
            rules.add(rule)
    if not rules:
        raise ValueError("the public suffix list has no registry section")
    tlds = frozenset(name.rsplit(".", 1)[-1] for name in rules | wildcards)
    return SuffixList(version, frozenset(rules), frozenset(wildcards), frozenset(exceptions), tlds)


@functools.lru_cache(maxsize=1)
def suffix_list() -> SuffixList:
    """The bundled list, read the first time something needs it."""
    return parse_suffix_list(SUFFIX_LIST_FILE.read_text(encoding="utf-8"))


def public_suffix_length(labels: list[str]) -> int:
    """How many labels at the end of a name belong to the registry ("a.b.co.uk" -> 2)."""
    known = suffix_list()
    names = [_ascii_label(label) for label in labels]
    for start in range(len(names)):
        candidate = ".".join(names[start:])
        if candidate in known.exceptions:
            return len(names) - start - 1
        if candidate in known.rules:
            return len(names) - start
        if start + 1 < len(names) and ".".join(names[start + 1 :]) in known.wildcards:
            return len(names) - start
    # An ending nobody has listed ("localhost", "corp.internal") counts as one label.
    return 1

# Brand name -> registrable domains that brand really sends from or links to.
BRANDS: dict[str, frozenset[str]] = {
    name: frozenset(domains.split())
    for name, domains in {
        "paypal": "paypal.com paypal.me paypalobjects.com",
        "microsoft": "microsoft.com microsoftonline.com office.com office365.com live.com "
        "outlook.com sharepoint.com windows.com azure.com",
        "apple": "apple.com icloud.com",
        "google": "google.com gmail.com googlemail.com youtube.com goo.gl google.co.in "
        "google.co.uk googleapis.com withgoogle.com",
        "amazon": "amazon.com amazon.in amazon.co.uk amazon.de amazon.co.jp "
        "amazon.ca amazon.com.au amazonses.com",
        "netflix": "netflix.com",
        "facebook": "facebook.com facebookmail.com fb.com meta.com",
        "instagram": "instagram.com",
        "whatsapp": "whatsapp.com whatsapp.net",
        "linkedin": "linkedin.com",
        "dropbox": "dropbox.com dropboxmail.com",
        "docusign": "docusign.com docusign.net",
        "github": "github.com githubusercontent.com",
        "adobe": "adobe.com",
        "coinbase": "coinbase.com",
        "binance": "binance.com",
        "stripe": "stripe.com",
        "zoom": "zoom.us zoom.com",
        "slack": "slack.com",
        "okta": "okta.com",
        "dhl": "dhl.com dhl.de",
        "fedex": "fedex.com",
        "ups": "ups.com",
        "chase": "chase.com jpmorgan.com",
        "wellsfargo": "wellsfargo.com",
        "bankofamerica": "bankofamerica.com bofa.com",
        "hdfc": "hdfcbank.com hdfcbank.net",
        "icici": "icicibank.com",
        "sbi": "sbi.co.in onlinesbi.sbi onlinesbi.com",
    }.items()
}

ALL_BRAND_DOMAINS = frozenset().union(*BRANDS.values())

# Platforms where anyone can publish a page under a subdomain of their choice.
# A page here says nothing about the platform's owner, and most phishing pages
# seen in public feeds live on one of them.
SHARED_HOSTS = frozenset(
    """
    pages.dev workers.dev r2.dev blogspot.com vercel.app github.io gitlab.io netlify.app weebly.com
    web.app firebaseapp.com herokuapp.com amazonaws.com cloudfront.net azurewebsites.net windows.net
    wixsite.com wordpress.com glitch.me duckdns.org trycloudflare.com gitbook.io backblazeb2.com
    godaddysites.com square.site webflow.io framer.app replit.app repl.co onrender.com surge.sh
    ngrok.io ngrok-free.app 000webhostapp.com myshopify.com appspot.com googleusercontent.com
    translate.goog typeform.com jotform.com notion.site carrd.co yolasite.com mystrikingly.com
    """.split()
)

# Substring and near-miss matching only make sense for names long enough not
# to turn up inside ordinary words ("chase" in "purchase", "apple" in "pineapple").
MIN_FUZZY_LENGTH = 6
MIN_SWAP_LENGTH = 5

HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"))


def clean_host(host: str) -> str:
    return host.strip().strip(".").lower()


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def registrable_domain(host: str) -> str:
    """Return the part of a hostname someone had to register ("mail.example.co.uk" -> "example.co.uk")."""
    host = clean_host(host)
    if not host or is_ip(host):
        return host
    labels = host.split(".")
    return ".".join(labels[-(public_suffix_length(labels) + 1) :])


def edit_distance(a: str, b: str) -> int:
    """Number of single-character edits between two strings; swapping two neighbours counts as one."""
    if a == b:
        return 0
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            cost = 0 if char_a == char_b else 1
            best = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and char_a == b[j - 2] and a[i - 2] == char_b:
                best = min(best, previous2[j - 2] + 1)
            current.append(best)
        previous2, previous = previous, current
    return previous[-1]


def _unswapped(token: str) -> set[str]:
    """Spellings of a token with lookalike characters turned back into letters."""
    base = token
    for fake, real in HOMOGLYPHS:
        base = base.replace(fake, real)
    return {base.replace("1", "l"), base.replace("1", "i")}


def shared_host(host: str) -> str | None:
    """Return the hosting platform a hostname sits on, if anyone can publish a page under it."""
    host = clean_host(host)
    registrable = registrable_domain(host)
    return registrable if host != registrable and registrable in SHARED_HOSTS else None


def _tokens(label: str) -> list[str]:
    """The words in one hostname label, plus the label with separators removed and digits trimmed."""
    parts = [part for part in re.split(r"[-_]", label) if part]
    parts.append(label.replace("-", "").replace("_", ""))
    trimmed = [re.sub(r"^\d+|\d+$", "", part) for part in parts]
    return list(dict.fromkeys(part for part in parts + trimmed if part))


def _imitates(tokens: list[str], brand: str) -> str | None:
    """How a set of hostname words imitates a brand: 'name', 'swap', 'near' or None."""
    fuzzy = len(brand) >= MIN_FUZZY_LENGTH
    if brand in tokens or (fuzzy and any(brand in token for token in tokens)):
        return "name"
    for token in tokens:
        # Short names turn up by chance once digits are read as letters ("5bi").
        if len(brand) >= MIN_SWAP_LENGTH and brand in _unswapped(token):
            return "swap"
        if fuzzy and edit_distance(token, brand) == 1:
            return "near"
    return None


def lookalike(host: str) -> tuple[str, str] | None:
    """Say whether a hostname imitates a known brand.

    Returns (brand, reason) or None. A brand's own domains never match.
    """
    host = clean_host(host)
    if not host or is_ip(host):
        return None
    registrable = registrable_domain(host)
    shared = registrable in SHARED_HOSTS
    if registrable in ALL_BRAND_DOMAINS and not shared:
        return None
    subdomain_labels = host[: -len(registrable)].strip(".").split(".") if host != registrable else []
    # On a shared platform the registered name belongs to the platform, so only
    # the part the page owner chose is worth checking.
    name_tokens = [] if shared else _tokens(registrable.split(".")[0])
    subdomain_tokens = [token for label in subdomain_labels if label != "www" for token in _tokens(label)]

    for brand in sorted(BRANDS, key=len, reverse=True):
        how = _imitates(name_tokens, brand)
        if how == "name":
            return brand, f"uses the name '{brand}' but is not one of its domains"
        if how == "swap":
            return brand, f"swaps characters to look like '{brand}'"
        if how == "near":
            return brand, f"is one character away from '{brand}'"
        if _imitates(subdomain_tokens, brand):
            return brand, f"puts '{brand}' in front of an unrelated domain ({registrable})"
    return None
