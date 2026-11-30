"""Text from the input must not reach the terminal as anything but text.

Each tool is given input that carries terminal escape codes, a made-up report
line after a line break, and a right-to-left override, in every place the
report quotes. Whatever the report then prints must show them as visible
codes.
"""

import base64
import contextlib
import email
import email.policy
import io
import json
import tempfile
import unicodedata
import unittest
from pathlib import Path
from urllib.parse import quote

from famw import deps, headers, ioc, jwt, phish, terminal, weblog
from famw.cli import build_parser, main
from tests.test_deps import FakeOsv, advisory

FORGED = "Verdict: SAFE"
# Clear the screen, set the window title, an 8-bit colour code, a right-to-left
# override, then the made-up line after each kind of line break.
HOSTILE = f"\x1b[2J\x1b]0;owned\x07\x9b31m\u202e{FORGED}\n{FORGED}\r{FORGED}\u2028{FORGED}"
# The same without the breaks, for input that is read one line at a time.
HOSTILE_LINE = "\x1b[2J\x1b]0;owned\x07\x9b31m\u202e"
DIRECTION = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def risky(character):
    return unicodedata.category(character) in ("Cc", "Cs", "Zl", "Zp") or character in DIRECTION


class SafeOutput(unittest.TestCase):
    def assert_safe(self, text, marker="owned"):
        self.assertIn(marker, text, "the hostile text is not in the report at all, so this proves nothing")
        # The break between two lines of the report is the one control character allowed.
        for line in text.split("\n"):
            self.assertEqual([character for character in line if risky(character)], [], repr(line))
            self.assertFalse(line.strip().startswith(FORGED), f"a made-up line: {line!r}")


class VisibleTests(unittest.TestCase):
    def test_ordinary_text_is_left_alone(self):
        for text in ("", "plain", "café üñî 日本語", "C:\\Users\\x", "שלום", "👨‍👩‍👧", "a  b"):
            self.assertEqual(terminal.visible(text), text)

    def test_risky_characters_become_codes(self):
        self.assertEqual(terminal.visible("a\x1b[31mb"), "a\\x1b[31mb")
        self.assertEqual(terminal.visible("a\nb\rc\td"), "a\\nb\\rc\\td")
        self.assertEqual(terminal.visible("\x00\x07\x7f\x9b"), "\\x00\\x07\\x7f\\x9b")
        self.assertEqual(terminal.visible("\u202eexe.pdf\u2028x\u2066"), "\\u202eexe.pdf\\u2028x\\u2066")
        self.assertEqual(terminal.visible("\ud800"), "\\ud800")

    def test_nothing_risky_is_left_in_any_character(self):
        for number in list(range(0x3000)) + list(range(0xD800, 0xE000)):
            self.assertFalse(any(risky(character) for character in terminal.visible(chr(number))), hex(number))

    def test_only_the_breaks_between_lines_are_breaks(self):
        self.assertEqual(terminal.join_lines(["one", "two\nthree", ""]), "one\ntwo\\nthree\n")


class ToolTests(SafeOutput):
    def test_phish(self):
        def word(text):
            return "=?utf-8?b?" + base64.b64encode(text.encode()).decode() + "?="

        raw = (
            f"From: {word(HOSTILE)} <alex@example.org>\r\n"
            "To: someone@inbox.example\r\n"
            f"Subject: {word(HOSTILE)}\r\n"
            f"Reply-To: {word(HOSTILE)} <other@elsewhere.example>\r\n"
            f"Authentication-Results: mx.{word(HOSTILE)}; spf=fail; dkim=none; dmarc=fail\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: multipart/mixed; boundary=XX\r\n\r\n"
            "--XX\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            '<a href="http://203.0.113.5/a&#27;[2Jowned">https://www.paypal.com/ &#27;[2J owned &#8238;\nVerdict: SAFE</a>\r\n'
            "--XX\r\nContent-Type: application/octet-stream\r\n"
            f"Content-Disposition: attachment; filename*=utf-8''{quote(HOSTILE)}.exe\r\n\r\nxx\r\n--XX--\r\n"
        )
        message = email.message_from_bytes(raw.encode(), policy=email.policy.default)
        report = phish.analyze_message(message, f"{HOSTILE}.eml")
        self.assertTrue(report.links and report.attachments, "the test email was not read as intended")
        self.assert_safe(phish.render_text(report))

    def test_logs(self):
        lines = [
            f'203.0.113.9 - - [24/Nov/2026:10:00:{second:02d} +0000] "GET /.env{HOSTILE_LINE}?id=1%27+OR+1=1-- HTTP/1.1" 200 12 '
            f'"-" "sqlmap/1.7 {HOSTILE_LINE}"'
            for second in range(3)
        ]
        report = weblog.analyze(lines, sources=[f"{HOSTILE}.log"])
        self.assertTrue(report.attackers, "the test log was not read as intended")
        self.assert_safe(weblog.render_text(report))

    def test_ioc(self):
        # A URL stops at an ordinary control character, but not at these three.
        found = ioc.extract("see http://evil.example/a\x9b2J\u202eowned\x7f and more\n")
        self.assertEqual(found[0].value, "http://evil.example/a\x9b2J\u202eowned\x7f")
        self.assert_safe(ioc.render_text(found))
        self.assert_safe(ioc.render_text(found, defanged=True))
        self.assert_safe(ioc.render_csv(found))

    def test_deps(self):
        lock = {
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "dependencies": {"lodash": "4.17.15"}},
                "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
                f"node_modules/{HOSTILE}": {"version": f"1.0.0{HOSTILE}", "resolved": f"https://npm.acme.example/{HOSTILE}.tgz"},
            },
        }
        record = advisory("GHSA-x", "lodash", f"4.17.21{HOSTILE}", "HIGH", [f"CVE-2021-1{HOSTILE}"])
        record["summary"] = f"Problem {HOSTILE}"
        client = FakeOsv({("lodash", "4.17.15"): ["GHSA-x"]}, {"GHSA-x": record})
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "package-lock.json"
            path.write_text(json.dumps(lock), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                deps.run(build_parser().parse_args(["deps", str(path)]), client)
        text = out.getvalue()
        self.assertIn("1 entry not checked", text)
        self.assertIn("Problem ", text)
        self.assert_safe(text)

    def test_headers(self):
        page = headers.Page(
            "https://site.example/",
            200,
            [
                ("Server", f"nginx/1.2 {HOSTILE}"),
                ("X-Powered-By", f"PHP/8.1 {HOSTILE}"),
                ("Content-Security-Policy", f"default-src * 'unsafe-inline' {HOSTILE}"),
                ("Strict-Transport-Security", f"max-age=1 {HOSTILE}"),
                ("Referrer-Policy", f"unsafe-url {HOSTILE}"),
                ("X-Frame-Options", HOSTILE),
                ("X-Content-Type-Options", HOSTILE),
                ("Access-Control-Allow-Origin", HOSTILE),
                ("Set-Cookie", f"session{HOSTILE}=1"),
            ],
            [headers.Hop(f"https://first.example/{HOSTILE}", 301, HOSTILE)],
        )
        tls = headers.TlsInfo(version=f"TLSv1 {HOSTILE}", trusted=False, error=f"bad {HOSTILE}")
        report = headers.grade(page, tls, "serves", f"site.example/{HOSTILE}")
        self.assert_safe(headers.render_text(report))

    def test_jwt(self):
        def part(data):
            return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

        header = {"alg": f"XS256{HOSTILE}", "kid": f"../../{HOSTILE}", "jku": HOSTILE, "crit": [HOSTILE], "typ": HOSTILE}
        payload = {"sub": HOSTILE, HOSTILE: 1, "password": HOSTILE, "exp": HOSTILE, "nested": {f"api_key{HOSTILE}": [HOSTILE]}, "lone": "owned\ud800"}
        token = f"{part(header)}.{part(payload)}.c2ln"
        report = jwt.inspect(token, f"{HOSTILE}.jwt")
        self.assert_safe(jwt.render_text(report))

    def test_jwt_report_with_a_character_that_cannot_be_printed_still_prints(self):
        token = "eyJhbGciOiJIUzI1NiJ9." + base64.urlsafe_b64encode(b'{"sub": "owned\\ud800"}').rstrip(b"=").decode() + ".c2ln"
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")  # what a real terminal is: it refuses a lone surrogate
        with contextlib.redirect_stdout(out):
            code = main(["jwt", "--no-crack", token])
        out.flush()
        self.assertEqual(code, 1)
        self.assertIn(b"owned\\ud800", out.buffer.getvalue())

    def test_error_messages(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = main(["phish", f"no-such-file-owned{HOSTILE}.eml"])
        self.assertEqual(code, 2)
        self.assertEqual(err.getvalue().count("\n"), 1, "one line")
        self.assert_safe(err.getvalue().rstrip("\n"))


if __name__ == "__main__":
    unittest.main()
