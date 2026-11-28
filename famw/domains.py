"""Domain helpers shared by the tools: registrable domains and lookalike checks."""

from __future__ import annotations

import ipaddress
import re

# Two-level public suffixes that matter most in practice. The standard library
# has no public suffix list, so anything not listed here is treated as a plain
# one-level suffix ("example.com").
TWO_LEVEL_SUFFIXES = frozenset(
    """
    co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk
    com.au net.au org.au edu.au gov.au
    co.in net.in org.in gov.in ac.in edu.in firm.in gen.in ind.in
    co.jp ne.jp or.jp ac.jp go.jp
    com.br net.br org.br gov.br
    com.cn net.cn org.cn gov.cn
    co.nz org.nz net.nz govt.nz
    co.za org.za gov.za
    com.mx com.sg com.tr com.hk com.tw com.ar com.my com.ph com.vn com.ng
    com.pk com.bd com.eg com.sa com.ua com.pl com.co com.pe com.ec
    co.kr or.kr co.id co.il co.ke co.th
    """.split()
)

# Brand name -> registrable domains that brand really sends from or links to.
BRANDS: dict[str, frozenset[str]] = {
    name: frozenset(domains.split())
    for name, domains in {
        "paypal": "paypal.com paypal.me paypalobjects.com",
        "microsoft": "microsoft.com microsoftonline.com office.com office365.com live.com "
        "outlook.com sharepoint.com windows.com azure.com",
        "apple": "apple.com icloud.com",
        "google": "google.com gmail.com googlemail.com youtube.com goo.gl google.co.in "
        "google.co.uk googleusercontent.com googleapis.com withgoogle.com",
        "amazon": "amazon.com amazon.in amazon.co.uk amazon.de amazon.co.jp amazonaws.com "
        "amazon.ca amazon.com.au amazonses.com",
        "netflix": "netflix.com",
        "facebook": "facebook.com facebookmail.com fb.com meta.com",
        "instagram": "instagram.com",
        "whatsapp": "whatsapp.com whatsapp.net",
        "linkedin": "linkedin.com",
        "dropbox": "dropbox.com dropboxmail.com",
        "docusign": "docusign.com docusign.net",
        "github": "github.com githubusercontent.com github.io",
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

# Substring and near-miss matching only make sense for names long enough not
# to turn up inside ordinary words ("chase" in "purchase", "apple" in "pineapple").
MIN_FUZZY_LENGTH = 6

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
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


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


def lookalike(host: str) -> tuple[str, str] | None:
    """Say whether a hostname imitates a known brand.

    Returns (brand, reason) or None. A brand's own domains never match.
    """
    host = clean_host(host)
    if not host or is_ip(host):
        return None
    registrable = registrable_domain(host)
    if registrable in ALL_BRAND_DOMAINS:
        return None
    name = registrable.split(".")[0]
    subdomain_labels = host[: -len(registrable)].strip(".").split(".") if host != registrable else []
    tokens = [t for t in re.split(r"[-_]", name) if t]
    squashed = name.replace("-", "").replace("_", "")

    for brand in sorted(BRANDS, key=len, reverse=True):
        fuzzy = len(brand) >= MIN_FUZZY_LENGTH
        if brand in tokens or (fuzzy and brand in squashed):
            return brand, f"uses the name '{brand}' but is not one of its domains"
        if brand in subdomain_labels:
            return brand, f"puts '{brand}' in front of an unrelated domain ({registrable})"
        for token in tokens + [squashed]:
            if token != brand and brand in _unswapped(token):
                return brand, f"swaps characters to look like '{brand}'"
            if fuzzy and edit_distance(token, brand) == 1:
                return brand, f"is one character away from '{brand}'"
    return None
