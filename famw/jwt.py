"""JWT inspector.

Reads a JSON Web Token and reports what it says and what is wrong with it:
an unsigned token, a secret weak enough to guess, a missing or already-passed
expiry, header fields that let an attacker choose the verifying key, and
sensitive data carried in the payload.

It never contacts the service that issued the token. Everything here is read
from the token itself, so a clean report says the token is well formed, not
that the server checks it properly.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from famw import terminal

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

HMAC_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
# Algorithms this tool cannot check without a cryptography library.
ASYMMETRIC_PREFIXES = ("RS", "PS", "ES", "Ed")

# Claims whose value is a time, in seconds since 1970.
TIME_CLAIMS = ("exp", "iat", "nbf", "auth_time", "updated_at")

REGISTERED_CLAIMS = {
    "iss": "who issued it",
    "sub": "who it is about",
    "aud": "who it is for",
    "exp": "expires at",
    "nbf": "not valid before",
    "iat": "issued at",
    "jti": "token id",
}

# Names that suggest the payload carries a secret rather than a claim about
# the user. Matched against the whole key path, case-insensitively.
SECRET_CLAIM_WORDS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "privatekey",
    "client_secret",
    "access_key",
    "refresh_token",
    "session_key",
    "credit_card",
    "card_number",
    "cvv",
    "ssn",
    "social_security",
    "aadhaar",
    "passport_number",
)

# Header fields that tell a verifier where to find the key. If the verifier
# trusts them, whoever holds the token chooses the key that checks it.
KEY_SOURCE_HEADERS = {
    "jku": "a URL the verifier is asked to fetch the key set from",
    "x5u": "a URL the verifier is asked to fetch the certificate from",
    "jwk": "a key supplied inside the token itself",
    "x5c": "a certificate chain supplied inside the token itself",
}

# Characters and words that only appear in a key id when someone is trying to
# make the verifier read a file, run a command or change a database query.
KID_INJECTION = re.compile(
    r"\.\./|^/|\\\\|\x00|[;|&`$]|\bunion\b|\bselect\b|'\s*(?:or|union)\b|--\s|/dev/null|/etc/passwd", re.I
)

COMMON_SECRETS = (
    "secret", "secret123", "secretkey", "jwt_secret", "jwtsecret", "jwt-secret", "my_secret",
    "mysecret", "supersecret", "supersecretkey", "topsecret", "key", "private", "privatekey",
    "password", "password1", "password123", "passw0rd", "pass", "123456", "12345678",
    "123456789", "1234567890", "qwerty", "letmein", "admin", "administrator", "root", "test",
    "testing", "test123", "demo", "example", "changeme", "default", "s3cr3t", "s3cret",
    "shhhhh", "hello", "helloworld", "token", "jwt", "auth", "authsecret", "signature",
    "signingkey", "signing_key", "your-256-bit-secret", "your_jwt_secret", "your-secret-key",
    "youwillneverguess", "keyboardcat", "node", "express", "django", "laravel", "flask",
    "spring", "development", "production", "staging", "localhost", "a", "aa", "abc", "abc123",
    "iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball", "welcome",
)


@dataclass
class Finding:
    severity: str
    code: str
    title: str
    detail: str = ""
    fix: str = ""


@dataclass
class Report:
    source: str
    header: dict
    payload: dict
    algorithm: str
    signature_bytes: int
    signature_verified: bool | None = None
    secret_found: str | None = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def worst(self) -> str:
        if not self.findings:
            return "none"
        return min((finding.severity for finding in self.findings), key=lambda name: SEVERITY_ORDER[name])

    def to_dict(self) -> dict:
        data = asdict(self)
        data["worst_severity"] = self.worst
        return data


# -------------------------------------------------------------------- reading


def b64url_decode(part: str) -> bytes:
    """Decode one base64url section, with the padding JWTs leave out."""
    cleaned = part.strip()
    if re.search(r"[^A-Za-z0-9_=-]", cleaned):
        raise ValueError("contains characters that are not base64url")
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError) as err:
        raise ValueError(f"is not valid base64url ({err})") from None


def find_token(text: str) -> str:
    """Pull the first thing shaped like a JWT out of free text."""
    stripped = text.strip()
    match = re.search(r"\b(eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)", stripped)
    if match:
        return match.group(1)
    # Fall back to the whole input so that malformed tokens get a real error.
    return re.sub(r"^(?:Bearer|Authorization:\s*Bearer)\s+", "", stripped, flags=re.I).split()[0] if stripped else ""


def split_token(token: str) -> tuple[dict, dict, bytes, str]:
    """Return (header, payload, signature, signing input)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(f"a JWT has three parts separated by dots; this has {len(parts)}")

    try:
        header = json.loads(b64url_decode(parts[0]))
    except ValueError as err:
        raise ValueError(f"the header {err}" if str(err).startswith(("is ", "contains ")) else f"the header is not JSON ({err})") from None
    try:
        payload = json.loads(b64url_decode(parts[1]))
    except ValueError as err:
        raise ValueError(f"the payload {err}" if str(err).startswith(("is ", "contains ")) else f"the payload is not JSON ({err})") from None
    if not isinstance(header, dict):
        raise ValueError("the header is not a JSON object")
    if not isinstance(payload, dict):
        raise ValueError("the payload is not a JSON object")

    try:
        signature = b64url_decode(parts[2]) if parts[2] else b""
    except ValueError as err:
        raise ValueError(f"the signature {err}") from None
    return header, payload, signature, f"{parts[0]}.{parts[1]}"


# ------------------------------------------------------------------- checking


def verify_hmac(signing_input: str, signature: bytes, secret: str | bytes, algorithm: str) -> bool:
    digest = HMAC_ALGORITHMS[algorithm]
    key = secret.encode() if isinstance(secret, str) else secret
    expected = hmac.new(key, signing_input.encode(), digest).digest()
    return hmac.compare_digest(expected, signature)


def crack(signing_input: str, signature: bytes, algorithm: str, words: list[str]) -> str | None:
    """Return the first secret from the list that signs this token."""
    if algorithm not in HMAC_ALGORITHMS or not signature:
        return None
    for word in words:
        if verify_hmac(signing_input, signature, word, algorithm):
            return word
    return None


def read_wordlist(path: str | Path) -> list[str]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return [line.rstrip("\n\r") for line in text.splitlines() if line.strip()]


def _when(value: object) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return str(value)
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(value))


def _gap(seconds: float) -> str:
    seconds = abs(int(seconds))
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = seconds // size
            return f"{count} {name}{'s' if count != 1 else ''}"
    return f"{seconds} second{'s' if seconds != 1 else ''}"


def _secret_claims(value: object, path: str = "") -> list[str]:
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{path}.{key}" if path else str(key)
            flat = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if any(word.replace("_", "").replace("-", "") in flat for word in SECRET_CLAIM_WORDS):
                found.append(name)
            found += _secret_claims(item, name)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found += _secret_claims(item, f"{path}[{index}]")
    return found


def check(
    header: dict,
    payload: dict,
    signature: bytes,
    signing_input: str,
    secret: str | None = None,
    wordlist: list[str] | None = None,
    now: float | None = None,
) -> tuple[list[Finding], bool | None, str | None]:
    """Return (findings, whether the signature verified, the secret that worked)."""
    now = time.time() if now is None else now
    findings: list[Finding] = []
    algorithm = str(header.get("alg", ""))
    verified: bool | None = None
    found_secret: str | None = None

    # --- the signature -----------------------------------------------------
    if "alg" not in header:
        findings.append(
            Finding("high", "alg-missing", "The header does not say how the token is signed",
                    "A verifier that guesses the algorithm can be pushed into the wrong one.",
                    "Reject a token with no 'alg', and only accept the one algorithm you issue.")
        )
    elif algorithm.lower() == "none":
        findings.append(
            Finding("high", "alg-none", f"The token is not signed (alg: {algorithm})",
                    "Anyone can change the payload and the token stays valid for a server that accepts 'none'.",
                    "Never accept alg 'none'. Check against a fixed list of algorithms before verifying.")
        )
    if algorithm.lower() != "none" and not signature:
        findings.append(
            Finding("high", "signature-empty", "The signature section is empty",
                    f"The header claims {algorithm or 'an algorithm'} but no signature was sent.",
                    "Reject tokens whose signature is missing.")
        )

    if algorithm in HMAC_ALGORITHMS:
        if secret is not None:
            verified = verify_hmac(signing_input, signature, secret, algorithm)
            if verified:
                findings.append(
                    Finding("info", "signature-valid", "The signature matches the secret you supplied")
                )
            else:
                findings.append(
                    Finding("info", "signature-invalid", "The signature does not match the secret you supplied",
                            "Either the token was signed with a different key, or part of it was changed.")
                )
        words = list(wordlist) if wordlist is not None else list(COMMON_SECRETS)
        found_secret = crack(signing_input, signature, algorithm, words)
        if found_secret is not None:
            verified = True
            findings.append(
                Finding("high", "weak-secret", f"The signing secret is guessable: {found_secret!r}",
                        f"It was found by trying {len(words)} common secrets, so anyone can mint valid tokens.",
                        "Sign with at least 32 random bytes from a password manager or secrets store, and rotate now.")
            )
    elif algorithm.startswith(ASYMMETRIC_PREFIXES):
        findings.append(
            Finding("info", "asymmetric", f"Signed with {algorithm}; this tool cannot check that signature",
                    "Checking it needs the issuer's public key and a cryptography library.",
                    "Make sure the verifier pins the algorithm, so a token re-signed as HS256 with the public key is refused.")
        )
    elif algorithm and algorithm.lower() != "none":
        findings.append(
            Finding("medium", "alg-unknown", f"Unrecognised algorithm: {algorithm}",
                    "Verifiers differ in what they do with an algorithm they do not know.",
                    "Accept only the algorithms you issue.")
        )

    # --- header fields that choose the key ---------------------------------
    for name, meaning in KEY_SOURCE_HEADERS.items():
        if name in header:
            value = header[name]
            shown = value if isinstance(value, str) else json.dumps(value)[:80]
            findings.append(
                Finding("high", f"key-source-{name}", f"The header carries '{name}': {meaning}",
                        f"{name} = {shown}",
                        f"Ignore '{name}' when verifying. Look the key up by 'kid' in a list you control.")
            )

    kid = header.get("kid")
    if isinstance(kid, str) and KID_INJECTION.search(kid):
        findings.append(
            Finding("high", "kid-injection", "The key id looks like an injection attempt",
                    f"kid = {kid!r}",
                    "Treat 'kid' as a lookup name only: match it against known key ids, never use it as a path or in a query.")
        )

    typ = header.get("typ")
    if typ is not None and str(typ).upper() not in ("JWT", "AT+JWT", "JOSE", "JOSE+JSON"):
        findings.append(
            Finding("info", "typ-unusual", f"Unusual 'typ' in the header: {typ}")
        )
    if "crit" in header:
        findings.append(
            Finding("medium", "crit", "The header marks fields as critical",
                    f"crit = {json.dumps(header['crit'])}",
                    "A verifier that does not understand every critical field must refuse the token.")
        )

    # --- lifetime ----------------------------------------------------------
    exp = payload.get("exp")
    iat = payload.get("iat")
    nbf = payload.get("nbf")

    for name in TIME_CLAIMS:
        value = payload.get(name)
        if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool)):
            findings.append(
                Finding("medium", f"time-not-number-{name}", f"'{name}' is not a number of seconds",
                        f"{name} = {json.dumps(value)}",
                        "Times in a JWT are seconds since 1970 as a number; some libraries reject the token, others ignore the field.")
            )

    if exp is None:
        findings.append(
            Finding("high", "no-expiry", "The token never expires",
                    "There is no 'exp' claim, so a stolen copy keeps working until the key changes.",
                    "Set 'exp' to a short lifetime, minutes for an access token, and use a refresh token for the rest.")
        )
    elif isinstance(exp, (int, float)) and not isinstance(exp, bool):
        if exp <= now:
            findings.append(
                Finding("medium", "expired", f"Expired {_gap(now - exp)} ago",
                        f"exp = {_when(exp)}",
                        "If a service still accepts it, that service is not checking 'exp'.")
            )
        if isinstance(iat, (int, float)) and not isinstance(iat, bool):
            life = exp - iat
            if life > 86400:
                findings.append(
                    Finding("medium" if life > 30 * 86400 else "low", "long-life",
                            f"Valid for {_gap(life)} after it was issued",
                            f"iat = {_when(iat)}, exp = {_when(exp)}",
                            "Keep access tokens to minutes or hours; a long life makes a stolen token valuable.")
                )

    if isinstance(nbf, (int, float)) and not isinstance(nbf, bool) and nbf > now + 60:
        findings.append(
            Finding("info", "not-yet-valid", f"Not valid for another {_gap(nbf - now)}", f"nbf = {_when(nbf)}")
        )
    if isinstance(iat, (int, float)) and not isinstance(iat, bool) and iat > now + 300:
        findings.append(
            Finding("medium", "issued-in-future", f"Says it was issued {_gap(iat - now)} from now",
                    f"iat = {_when(iat)}",
                    "Either a clock is wrong or the claim was written by hand.")
        )

    # --- what the payload carries ------------------------------------------
    for name in _secret_claims(payload):
        findings.append(
            Finding("high", "secret-in-payload", f"The payload carries a secret-looking claim: {name}",
                    "Anyone holding the token can read the payload; it is only base64, not encryption.",
                    "Keep secrets out of the token. Put an id in the token and look the rest up server-side.")
        )

    missing = [name for name in ("iss", "aud") if name not in payload]
    if missing:
        findings.append(
            Finding("low", "no-audience", f"No {' and no '.join(missing)} claim",
                    "Without them a token issued for one service can be replayed at another that shares the key.",
                    "Issue with 'iss' and 'aud', and check both on every request.")
        )
    if "jti" not in payload:
        findings.append(
            Finding("low", "no-jti", "No token id ('jti')",
                    "There is nothing to record, so a single token cannot be revoked or stopped from being reused.",
                    "Add a random 'jti' and keep a deny list for the ones you revoke.")
        )

    findings.sort(key=lambda finding: SEVERITY_ORDER[finding.severity])
    return findings, verified, found_secret


def inspect(
    token: str,
    source: str = "token",
    secret: str | None = None,
    wordlist: list[str] | None = None,
    now: float | None = None,
) -> Report:
    header, payload, signature, signing_input = split_token(token)
    findings, verified, found = check(header, payload, signature, signing_input, secret, wordlist, now)
    return Report(
        source=source,
        header=header,
        payload=payload,
        algorithm=str(header.get("alg", "")),
        signature_bytes=len(signature),
        signature_verified=verified,
        secret_found=found,
        findings=findings,
    )


# -------------------------------------------------------------------- reading input


def load(source: str) -> tuple[str, str]:
    """Return (token, where it came from) for a token, a file path or '-'."""
    if source == "-":
        return find_token(sys.stdin.read()), "standard input"
    path = Path(source)
    try:
        is_file = path.is_file()
    except OSError:
        is_file = False
    if is_file:
        text = path.read_text(encoding="utf-8", errors="replace")
        token = find_token(text)
        if not token:
            raise ValueError(f"{source}: no token found in the file")
        return token, source
    token = find_token(source)
    if not token:
        raise ValueError("no token found in the text you gave")
    return token, "token on the command line"


# -------------------------------------------------------------------- printing


def _claim_lines(data: dict, descriptions: dict[str, str]) -> list[str]:
    lines = []
    for key, value in data.items():
        if key in TIME_CLAIMS and isinstance(value, (int, float)) and not isinstance(value, bool):
            shown = f"{value} ({_when(value)})"
        elif isinstance(value, str):
            shown = value
        else:
            shown = json.dumps(value)
        if len(shown) > 96:
            shown = shown[:93] + "..."
        note = f"  <- {descriptions[key]}" if key in descriptions else ""
        lines.append(f"  {key:<14}{shown}{note}")
    return lines


def render_text(report: Report) -> str:
    signature = f"{report.signature_bytes} byte{'s' if report.signature_bytes != 1 else ''}"
    if report.signature_verified is True:
        signature += ", verified"
    elif report.signature_verified is False:
        signature += ", does not match the secret given"
    lines = [
        f"JWT check: {report.source}",
        f"Algorithm: {report.algorithm or 'not stated'}   Signature: {signature}",
        "",
        "Header",
        *_claim_lines(report.header, {}),
        "",
        "Payload",
        *_claim_lines(report.payload, REGISTERED_CLAIMS),
        "",
        f"Findings ({len(report.findings)})",
    ]
    if not report.findings:
        lines.append("  none")
    for finding in report.findings:
        lines.append(f"  [{finding.severity.upper():<6}] {finding.title}")
        if finding.detail:
            lines.append(f"           {finding.detail}")
        if finding.fix:
            lines.append(f"           fix: {finding.fix}")
    lines += [
        "",
        "This reads the token only. It cannot tell you whether the service that issued it checks",
        "the signature, the expiry or the audience; test that against the service itself.",
    ]
    return terminal.join_lines(lines)


def add_parser(sub: argparse._SubParsersAction) -> None:
    parser = sub.add_parser(
        "jwt",
        help="read a JSON Web Token and report what is wrong with it",
        description="Read a JSON Web Token: show what it claims and report unsigned tokens, guessable "
        "secrets, missing or passed expiry, risky header fields and secrets in the payload. Works offline.",
    )
    parser.add_argument(
        "tokens",
        nargs="+",
        metavar="TOKEN",
        help="the token itself, a file holding one, or - for standard input",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--secret", metavar="SECRET", help="check the signature against this secret (HS256/384/512)")
    parser.add_argument(
        "--wordlist",
        metavar="FILE",
        help="try these secrets instead of the built-in list, one per line",
    )
    parser.add_argument(
        "--no-crack",
        action="store_true",
        help="do not try to guess the secret",
    )
    parser.set_defaults(run=run)


def run(args: argparse.Namespace) -> int:
    if args.no_crack and args.wordlist:
        raise ValueError("--no-crack and --wordlist ask for opposite things")
    wordlist: list[str] | None = None
    if args.no_crack:
        wordlist = []
    elif args.wordlist:
        wordlist = read_wordlist(args.wordlist)

    reports = []
    for source in args.tokens:
        token, where = load(source)
        reports.append(inspect(token, where, args.secret, wordlist))

    if args.json:
        payload = [report.to_dict() for report in reports]
        json.dump(payload[0] if len(payload) == 1 else payload, sys.stdout, indent=2)
        print()
    else:
        print("\n\n".join(render_text(report) for report in reports))
    return 1 if any(report.worst in ("high", "medium") for report in reports) else 0
