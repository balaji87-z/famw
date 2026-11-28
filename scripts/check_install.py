"""Check an installed copy of famw: the command, the page's files, the samples.

Install famw somewhere (`pip install .` in a virtual environment), then run
this with that environment's Python from any folder outside the repository:

    cd /tmp && /path/to/venv/bin/python /path/to/famw/scripts/check_install.py

It fails if Python picked up the repository's copy instead of the installed
one, because then it would prove nothing about the installed files.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import threading
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def main() -> int:
    try:
        import famw
        from famw import cli, web
    except ImportError:
        print("famw is not installed in this Python; install it first (pip install .)", file=sys.stderr)
        return 2

    package = Path(famw.__file__).resolve().parent
    if REPO in package.parents:
        print(f"famw was imported from the repository ({package}); run this from another folder", file=sys.stderr)
        return 2

    problems: list[str] = []

    def check(what: str, passed: bool) -> None:
        print(f"  {'ok  ' if passed else 'FAIL'}  {what}")
        if not passed:
            problems.append(what)

    print(f"famw {famw.__version__} installed at {package}")

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(["ioc", str(web.SAMPLES_DIR / "ioc" / "threat_report.txt")])
    check("a tool runs on an installed sample", code == 0 and "indicators found" in out.getvalue())

    from famw import domains

    check("the public suffix list is inside the package", domains.SUFFIX_LIST_FILE == package / "data" / "public_suffix_list.dat")
    check("the public suffix list loads", domains.registrable_domain("a.b.example.co.uk") == "example.co.uk" and len(domains.suffix_list().rules) > 5000)
    check("the samples are inside the package", web.SAMPLES_DIR == package / "samples")
    for entries in web.SAMPLES.values():
        for relative, _ in entries:
            check(f"sample {relative}", (web.SAMPLES_DIR / relative).is_file())

    server = web.make_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        for path in web.STATIC:
            with urllib.request.urlopen(base + path, timeout=10) as response:
                check(f"the page serves {path}", response.status == 200 and len(response.read()) > 100)
        with urllib.request.urlopen(base + "/api/meta", timeout=10) as response:
            meta = json.loads(response.read())
        check("the page offers every sample", {tool: len(found) for tool, found in meta["samples"].items()} == {tool: len(entries) for tool, entries in web.SAMPLES.items()})
        request = urllib.request.Request(
            base + "/api/jwt",
            data=json.dumps({"token": (web.SAMPLES_DIR / "jwt" / "weak_secret.jwt").read_text(encoding="utf-8")}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            check("the page runs a tool", json.loads(response.read())["algorithm"] == "HS256")
    finally:
        server.shutdown()
        server.server_close()

    if problems:
        print(f"{len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("The installed copy works.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
