"""Write the certificates in tests/certs/ that the tests of `famw headers` serve.

The tests start an HTTPS server on this machine, and it needs certificates:
one that is in order, one that has expired and one made out to another host
name. All three are signed by a certificate authority made here for the
purpose, which the tests trust only while they run.

    python3 scripts/make_test_certificates.py

This needs the `openssl` command, version 3.4 or newer. The tests do not: they
read the files this wrote. The private keys in those files are not secrets.
They are in a public repository on purpose and protect nothing; the
authority's own key is thrown away, so nothing more can be signed with it.

The dates are fixed, so the certificates do not expire while the tests are in
use. The keys are new on every run, so running this again changes every file.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "tests" / "certs"

IN_ORDER = ("20260101000000Z", "21260101000000Z")
SERVERS = {
    # file name: (valid from, valid until, the names it is made out to)
    "good.pem": (*IN_ORDER, "IP:127.0.0.1,DNS:localhost"),
    "expired.pem": ("20200101000000Z", "20201231000000Z", "IP:127.0.0.1,DNS:localhost"),
    "wrong-name.pem": (*IN_ORDER, "DNS:another-host.example"),
}
NEW_KEY = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]


def openssl(*arguments: str | Path) -> None:
    subprocess.run(["openssl", *map(str, arguments)], check=True, capture_output=True)


def main() -> int:
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        openssl(
            "req", "-x509", *NEW_KEY, "-keyout", work / "ca.key", "-out", work / "ca.pem",
            "-subj", "/CN=famw test authority (not for real use)",
            "-not_before", IN_ORDER[0], "-not_after", IN_ORDER[1],
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
        )
        (OUT / "ca.pem").write_bytes((work / "ca.pem").read_bytes())
        for name, (start, end, names) in SERVERS.items():
            (work / "extensions").write_text(
                f"subjectAltName={names}\nbasicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                # Python 3.13 and newer refuse a certificate that does not name the key that signed it.
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n",
                encoding="utf-8",
            )
            openssl("req", *NEW_KEY, "-keyout", work / "key", "-out", work / "request", "-subj", "/CN=famw test server")
            openssl(
                "x509", "-req", "-in", work / "request", "-CA", work / "ca.pem", "-CAkey", work / "ca.key",
                "-CAcreateserial", "-out", work / "certificate", "-not_before", start, "-not_after", end,
                "-extfile", work / "extensions",
            )
            # One file holds the certificate and its key, which is how Python's ssl module likes to load them.
            (OUT / name).write_bytes((work / "certificate").read_bytes() + (work / "key").read_bytes())
    print(f"Wrote ca.pem and {', '.join(SERVERS)} to {OUT}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as err:
        sys.exit(f"openssl failed: {err.stderr.decode(errors='replace').strip()}")
    except FileNotFoundError:
        sys.exit("The openssl command is needed to make the certificates, and it was not found.")
