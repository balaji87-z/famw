"""Write the sample tokens in samples/jwt/.

Every token here is made up. The two signed with a real secret use secrets
that are meant to be found ("secret") or meant not to be ("a-long-random...").
The times are fixed, so running this again writes the same files.

    python3 scripts/make_sample_jwt.py
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import hmac
import json
import time
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples" / "jwt"
DAY = 86400


def stamp(text: str) -> int:
    return calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M:%S"))


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make(header: dict, payload: dict, secret: str | None = None) -> str:
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    signing = f"{head}.{body}"
    if secret is None:
        return signing + "."
    return f"{signing}.{b64(hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest())}"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    issued = stamp("2026-11-13 09:00:00")
    issued_last_year = stamp("2025-11-13 09:00:00")

    files = {
        # Not signed at all, and it claims to be an administrator.
        "unsigned_admin.jwt": make(
            {"alg": "none", "typ": "JWT"},
            {"sub": "1001", "name": "Ada Lovelace", "role": "admin", "iat": issued},
        ),
        # Signed with a secret from any wordlist, never expires, carries a key.
        "weak_secret.jwt": make(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "2002", "email": "user@example.com", "api_key": "live_51H0redacted", "iat": issued},
            secret="secret",
        ),
        # Expired, was valid for a year, and the header tries to pick the key.
        "expired_long_life.jwt": make(
            {"alg": "HS256", "typ": "JWT", "kid": "../../../../etc/passwd", "jku": "https://attacker.example/keys.json"},
            {
                "iss": "https://auth.example",
                "aud": "api.example",
                "sub": "3003",
                "jti": "7f3a",
                "iat": issued_last_year,
                "exp": issued_last_year + 365 * DAY,
            },
            secret="a-long-random-secret-nobody-will-guess-7f3a9c",
        ),
        # Nothing wrong with the token itself: named issuer and audience, an
        # id, and an algorithm this tool cannot check. The signature is not a
        # real RSA signature, which is why nothing claims it was verified.
        "well_formed_rs256.jwt": make(
            {"alg": "RS256", "typ": "JWT", "kid": "auth-2026-11"},
            {
                "iss": "https://auth.example",
                "aud": "api.example",
                "sub": "4004",
                "jti": "b19c2e40",
                "exp": stamp("2030-01-01 00:00:00"),
            },
            secret="placeholder-not-a-real-rsa-signature",
        ),
    }
    for name, token in files.items():
        (OUT / name).write_text(token + "\n", encoding="utf-8")
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    main()
