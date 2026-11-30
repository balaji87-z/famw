import contextlib
import io
import json
import socketserver
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import famw
from famw import headers
from famw.cli import main

GOOD = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
    ("Server", "nginx"),
]
GOOD_TLS = headers.TlsInfo(version="TLSv1.3", trusted=True, expires="2027-06-01", days_left=180)

# Where a hostile site might send the tool instead of to another web page.
LOCAL_FILE = (Path(__file__).resolve().parent.parent / "README.md").as_uri()
NOT_WEB = {
    "/to-file": LOCAL_FILE,
    "/to-ftp": "ftp://127.0.0.1/pub/file.txt",
    "/to-data": "data:text/plain,hello",
    "/to-script": "javascript:alert(1)",
}
# Redirects a browser copes with, written the way careless servers write them, and where they should lead.
UNENCODED = {
    "/to-space": ("/new page?q=a b", "/new%20page?q=a%20b"),
    # The two bytes of a UTF-8 "é", as they arrive in a header.
    "/to-utf8": ("/caf\u00c3\u00a9", "/caf%C3%A9"),
    "/to-control": ("/x\x1b[31mred\x7f", "/x%1B[31mred%7F"),
}
UNREADABLE = {
    "/to-bad-port": "http://127.0.0.1:abc/",
    "/to-huge-port": "http://127.0.0.1:99999/",
    "/to-bad-host": "http://[::1/",
}
REDIRECTS = {**NOT_WEB, **UNREADABLE, **{path: location for path, (location, _) in UNENCODED.items()}}


def page(header_list=GOOD, url="https://site.example/", status=200, replace=None, remove=()):
    kept = [(name, value) for name, value in header_list if name not in remove and name not in (replace or {})]
    kept += list((replace or {}).items())
    return headers.Page(url, status, kept)


def graded(**kwargs):
    tls = kwargs.pop("tls", GOOD_TLS)
    plain_http = kwargs.pop("plain_http", "redirects")
    return headers.grade(page(**kwargs), tls, plain_http)


def check(report, identifier):
    return next(item for item in report.checks if item.id == identifier)


class GradeTests(unittest.TestCase):
    def test_well_configured_site_gets_full_marks(self):
        report = graded()
        self.assertEqual((report.grade, report.score), ("A", 100))
        self.assertEqual({item.status for item in report.checks}, {"pass"})

    def test_site_with_no_protections_fails(self):
        report = headers.grade(headers.Page("https://site.example/", 200, []), GOOD_TLS, "serves")
        self.assertEqual(report.grade, "F")
        self.assertEqual(report.score, 100 - 25 - 20 - 15 - 10 - 5 - 3 - 2)
        self.assertEqual(report.checks[0].id, "csp", "worst problem is listed first")

    def test_plain_http_is_an_automatic_f(self):
        report = headers.grade(page(url="http://site.example/"), None, None)
        self.assertEqual((report.grade, report.score), ("F", 0))
        self.assertEqual(check(report, "https").status, "fail")
        self.assertFalse(any(item.id == "hsts" for item in report.checks), "HSTS means nothing over HTTP")

    def test_untrusted_certificate_is_an_automatic_f(self):
        tls = headers.TlsInfo(trusted=False, error="certificate has expired")
        report = graded(tls=tls)
        self.assertEqual(report.grade, "F")
        self.assertIn("certificate has expired", check(report, "certificate").detail)

    def test_certificate_about_to_expire_and_old_tls(self):
        report = graded(tls=headers.TlsInfo(version="TLSv1.1", expires="2026-12-01", days_left=4))
        self.assertEqual(check(report, "certificate").status, "warn")
        self.assertEqual(check(report, "tls-version").status, "fail")

    def test_letters(self):
        self.assertEqual([headers.letter(score) for score in (100, 90, 89, 75, 74, 60, 59, 45, 44, 0)], list("AABBCCDDFF"))


class HstsTests(unittest.TestCase):
    def test_missing_short_and_without_subdomains(self):
        self.assertEqual(check(graded(remove=["Strict-Transport-Security"]), "hsts").points_lost, 20)
        short = check(graded(replace={"Strict-Transport-Security": "max-age=3600"}), "hsts")
        self.assertEqual((short.status, short.points_lost), ("warn", 8))
        partial = check(graded(replace={"Strict-Transport-Security": "max-age=31536000"}), "hsts")
        self.assertEqual(partial.status, "pass")
        self.assertIn("subdomains are not covered", partial.detail)

    def test_max_age_parsing(self):
        self.assertEqual(headers.hsts_max_age('max-age="600"; preload'), 600)
        self.assertEqual(headers.hsts_max_age("includeSubDomains; MAX-AGE = 10"), 10)
        self.assertIsNone(headers.hsts_max_age("includeSubDomains"))


class CspTests(unittest.TestCase):
    def weaknesses(self, policy):
        return set(headers.csp_weaknesses(headers.parse_csp(policy)))

    def test_common_weak_policies(self):
        self.assertEqual(self.weaknesses("default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'"), {"unsafe-inline"})
        self.assertEqual(self.weaknesses("script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'"), {"unsafe-eval"})
        self.assertEqual(self.weaknesses("script-src * data:; object-src 'none'; base-uri 'none'"), {"broad-script-source"})
        self.assertEqual(self.weaknesses("img-src 'self'"), {"no-script-limit", "object-src", "base-uri"})
        self.assertEqual(self.weaknesses("default-src 'none'"), {"base-uri"})

    def test_nonce_based_policy_is_not_weak_even_with_fallbacks(self):
        policy = "script-src 'nonce-r4nd0m' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'; base-uri 'none'"
        self.assertEqual(self.weaknesses(policy), set())

    def test_missing_report_only_and_weak(self):
        self.assertEqual(check(graded(remove=["Content-Security-Policy"]), "csp").points_lost, 25)
        report = graded(remove=["Content-Security-Policy"], replace={"Content-Security-Policy-Report-Only": "default-src 'self'"})
        self.assertIn("report-only", check(report, "csp").detail)
        weak = check(graded(replace={"Content-Security-Policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'"}), "csp")
        self.assertEqual((weak.status, weak.points_lost), ("warn", 10 + 2 + 2))

    def test_two_policies_together_are_as_strong_as_the_stricter_one(self):
        both = headers.Page(
            "https://site.example/",
            200,
            [
                ("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'"),
                ("Content-Security-Policy", "script-src 'self'; object-src 'none'; base-uri 'self'"),
            ],
        )
        self.assertEqual(check(headers.grade(both, GOOD_TLS, "redirects"), "csp").status, "pass")


class OtherHeaderTests(unittest.TestCase):
    def test_clickjacking_protection_from_either_header(self):
        no_ancestors = "default-src 'self'; object-src 'none'; base-uri 'self'"
        self.assertEqual(check(graded(replace={"Content-Security-Policy": no_ancestors}), "framing").status, "fail")
        report = graded(replace={"Content-Security-Policy": no_ancestors, "X-Frame-Options": "SAMEORIGIN"})
        self.assertEqual(check(report, "framing").status, "pass")
        report = graded(replace={"Content-Security-Policy": no_ancestors, "X-Frame-Options": "ALLOWALL"})
        self.assertEqual(check(report, "framing").status, "fail")

    def test_referrer_policy_uses_the_last_value(self):
        self.assertEqual(check(graded(replace={"Referrer-Policy": "unsafe-url"}), "referrer").status, "warn")
        self.assertEqual(check(graded(replace={"Referrer-Policy": "no-referrer, strict-origin"}), "referrer").status, "pass")

    def test_software_versions(self):
        report = graded(replace={"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"})
        leak = check(report, "leaks")
        self.assertEqual((leak.status, leak.points_lost), ("warn", 4))
        self.assertIn("PHP/7.4.3", leak.detail)
        self.assertEqual(check(graded(replace={"Server": "cloudflare"}), "leaks").status, "pass")

    def test_cookie_flags(self):
        def cookie_check(*cookies):
            base = [item for item in GOOD if item[0] != "Set-Cookie"]
            return check(headers.grade(headers.Page("https://site.example/", 200, base + [("Set-Cookie", c) for c in cookies]), GOOD_TLS, "redirects"), "cookies")

        bad = cookie_check("sessionid=abc; Path=/")
        self.assertEqual((bad.status, bad.points_lost), ("fail", 12))
        theme = cookie_check("theme=dark; Secure; SameSite=Lax")
        self.assertEqual(theme.status, "pass", "a display preference does not need HttpOnly")
        self.assertEqual(cookie_check("a=1; Secure; HttpOnly").points_lost, 2)
        self.assertEqual(cookie_check().status, "info")

    def test_cookie_parsing(self):
        name, attributes = headers.parse_cookie("__Host-id=a=b; Path=/; SECURE; HttpOnly; SameSite=Strict")
        self.assertEqual(name, "__Host-id")
        self.assertEqual(attributes["samesite"], "Strict")
        self.assertIn("secure", attributes)

    def test_server_that_trusts_any_origin_with_cookies(self):
        report = graded(replace={"Access-Control-Allow-Origin": headers.PROBE_ORIGIN, "Access-Control-Allow-Credentials": "true"})
        self.assertEqual((check(report, "cors").status, check(report, "cors").points_lost), ("fail", 20))
        report = graded(replace={"Access-Control-Allow-Origin": headers.PROBE_ORIGIN})
        self.assertEqual(check(report, "cors").status, "info")
        report = graded(replace={"Access-Control-Allow-Origin": "*"})
        self.assertFalse(any(item.id == "cors" for item in report.checks))


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/old":
            self.send_response(301)
            self.send_header("Location", "/middle")
            self.end_headers()
        elif self.path == "/middle":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/new")
            self.end_headers()
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
        elif self.path in REDIRECTS:
            self.send_response(302)
            self.send_header("Location", REDIRECTS[self.path])
            self.end_headers()
        elif self.path == "/to-escape":
            self.send_response(302)
            self.send_header("Location", "file:///x\x1b[31mred")
            self.end_headers()
        elif self.path == "/via-web-to-file":
            self.send_response(301)
            self.send_header("Location", "/to-file")
            self.end_headers()
        elif self.path == "/missing":
            self.send_response(404)
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Set-Cookie", "b=2; HttpOnly")
            self.send_header("X-Seen-Origin", self.headers.get("Origin", ""))
            self.send_header("X-Seen-Agent", self.headers.get("User-Agent", ""))
            self.send_header("X-Seen-Path", self.path)
            self.end_headers()
            self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class _LocalServer(ThreadingHTTPServer):
    def server_bind(self):
        # The stock version looks up this machine's full host name, which can take half a minute.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class _NotHttp(socketserver.BaseRequestHandler):
    """Answers the way an SSH server does, whatever it is asked."""

    def handle(self):
        self.request.recv(4096)
        self.request.sendall(b"SSH-2.0-OpenSSH_9.6 \x1b[31m\r\n")


class _Elsewhere(BaseHTTPRequestHandler):
    """Redirects every request to the address its server was given."""

    def do_GET(self):
        self.send_response(301)
        self.send_header("Location", self.server.location)
        self.end_headers()

    def log_message(self, *args):
        pass


class FetchTests(unittest.TestCase):
    """Runs the real fetching code against a web server started on this machine."""

    @classmethod
    def setUpClass(cls):
        cls.server = _LocalServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_redirects_are_followed_and_recorded(self):
        result = headers.fetch(self.base + "/old", timeout=5)
        self.assertEqual(result.url, self.base + "/new")
        self.assertEqual([(hop.url, hop.status) for hop in result.hops], [(self.base + "/old", 301), (self.base + "/middle", 302)])
        self.assertEqual(result.get("X-Content-Type-Options"), "nosniff")

    def test_repeated_headers_are_all_kept(self):
        result = headers.fetch(self.base + "/new", timeout=5)
        self.assertEqual(result.get_all("set-cookie"), ["a=1", "b=2; HttpOnly"])
        self.assertEqual(result.get("X-Seen-Origin"), headers.PROBE_ORIGIN)

    def test_it_tells_the_server_which_version_of_famw_is_asking(self):
        result = headers.fetch(self.base + "/new", timeout=5)
        self.assertIn(f"famw-headers/{famw.__version__};", result.get("X-Seen-Agent"))

    def test_error_pages_still_have_their_headers_read(self):
        result = headers.fetch(self.base + "/missing", timeout=5)
        self.assertEqual((result.status, result.get("X-Frame-Options")), (404, "DENY"))

    def test_redirect_loop_and_unreachable_host_are_errors(self):
        with self.assertRaises(OSError):
            headers.fetch(self.base + "/loop", timeout=5)
        with self.assertRaises(OSError):
            headers.fetch("http://127.0.0.1:9/", timeout=2)

    def test_a_redirect_that_leaves_the_web_is_not_followed(self):
        for path, target in NOT_WEB.items():
            with self.assertRaises(OSError, msg=path) as caught:
                headers.fetch(self.base + path, timeout=5)
            message = str(caught.exception)
            self.assertIn("not a web address", message, path)
            self.assertIn(self.base + path, message, "says which address sent it there")
            self.assertIn(target, message, "says where it was sent")

    def test_a_later_redirect_that_leaves_the_web_is_not_followed_either(self):
        with self.assertRaises(OSError) as caught:
            headers.fetch(self.base + "/via-web-to-file", timeout=5)
        self.assertIn(self.base + "/to-file redirects to", str(caught.exception))

    def test_only_web_addresses_are_ever_opened(self):
        for url in (LOCAL_FILE, "ftp://127.0.0.1/pub/file.txt", "data:text/plain,hello"):
            with self.assertRaises(ValueError, msg=url):
                headers.fetch(url, timeout=5)

    def test_command_line_stops_at_a_redirect_that_leaves_the_web(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["headers", self.base + "/to-file"])
        self.assertEqual(code, 2)
        self.assertEqual(out.getvalue(), "", "no report, so nothing about the file is shown")
        self.assertIn("not a web address", err.getvalue())

    def test_a_redirect_target_cannot_write_to_the_terminal(self):
        with self.assertRaises(OSError) as caught:
            headers.fetch(self.base + "/to-escape", timeout=5)
        self.assertNotIn("\x1b", str(caught.exception))

    def test_a_redirect_is_encoded_the_way_a_browser_would(self):
        for path, (_, encoded) in UNENCODED.items():
            result = headers.fetch(self.base + path, timeout=5)
            self.assertEqual(result.url, self.base + encoded, path)
            self.assertEqual(result.get("X-Seen-Path"), encoded, path)
            self.assertEqual(result.status, 200, path)

    def test_a_redirect_that_is_not_an_address_is_an_error_not_a_crash(self):
        for path, location in UNREADABLE.items():
            with self.assertRaises(OSError, msg=path) as caught:
                headers.fetch(self.base + path, timeout=5)
            message = str(caught.exception)
            self.assertIn(f"{self.base}{path} redirects to {location!r}", message)
            self.assertIn("cannot be read as an address", message)

    def test_a_typed_address_is_encoded_too(self):
        report = headers.check_url(self.base + "/new page?q=café", timeout=5)
        self.assertEqual(report.url, self.base + "/new%20page?q=caf%C3%A9")
        self.assertEqual(report.requested, self.base + "/new page?q=café")
        self.assertEqual(headers.check_url(f"  {self.base}/new\n", timeout=5).url, self.base + "/new")

    def test_a_typed_address_with_a_bad_port_is_refused(self):
        for url in ("http://127.0.0.1:abc/", "127.0.0.1:99999", "http://[::1/"):
            with self.assertRaises(ValueError, msg=url) as caught:
                headers.check_url(url, timeout=5)
            self.assertIn("is not a web address", str(caught.exception), url)

    def test_an_address_that_cannot_be_requested_is_an_error_not_a_crash(self):
        # fetch() is given these as they are; check_url() would have encoded the first.
        for url in ("http://127.0.0.1:9/a b", "http://" + "é" * 70 + ".example/"):
            with self.assertRaises(OSError, msg=url) as caught:
                headers.fetch(url, timeout=2)
            self.assertIn("could not fetch", str(caught.exception), url)

    def test_plain_http_that_redirects(self):
        server = _LocalServer(("127.0.0.1", 0), _Elsewhere)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            host = f"127.0.0.1:{server.server_port}"
            for location, expected in (
                ("https://site.example/", "redirects"),
                ("http://other.example/", "elsewhere"),
                ("http://[::1/", "elsewhere"),
            ):
                server.location = location
                self.assertEqual(headers.plain_http_behaviour(host, timeout=5), expected, location)
        finally:
            server.shutdown()
            server.server_close()

    def test_command_line_copes_with_an_unencoded_redirect(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["headers", "--json", self.base + "/to-space"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["url"], self.base + "/new%20page?q=a%20b")

    def test_something_that_is_not_a_web_server_is_an_error_not_a_crash(self):
        with socketserver.TCPServer(("127.0.0.1", 0), _NotHttp) as other:
            threading.Thread(target=other.serve_forever, daemon=True).start()
            try:
                address = f"127.0.0.1:{other.server_address[1]}"
                with self.assertRaises(OSError) as caught:
                    headers.fetch(f"http://{address}/", timeout=5)
                self.assertIn("did not answer the way a web server does", str(caught.exception))
                self.assertNotIn("\x1b", str(caught.exception))
                self.assertEqual(headers.plain_http_behaviour(address, timeout=5), "closed")
            finally:
                other.shutdown()

    def test_plain_http_behaviour(self):
        self.assertEqual(headers.plain_http_behaviour(f"127.0.0.1:{self.server.server_port}", timeout=5), "serves")
        self.assertEqual(headers.plain_http_behaviour("127.0.0.1:9", timeout=2), "closed")

    def test_command_line_on_a_plain_http_site(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["headers", "--json", self.base + "/old"])
        data = json.loads(out.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual((data["grade"], data["score"]), ("F", 0))
        self.assertEqual(len(data["hops"]), 2)
        self.assertIsNone(data["tls"])

    def test_text_report_mentions_redirects_and_fixes(self):
        text = headers.render_text(headers.check_url(self.base + "/old", timeout=5))
        self.assertIn("reached after 2 redirects", text)
        self.assertIn("Grade: F (0/100)", text)
        self.assertIn("fix: add  X-Frame-Options: DENY", text)

    def test_address_that_is_not_a_web_address(self):
        with self.assertRaises(ValueError):
            headers.check_url("https://")


if __name__ == "__main__":
    unittest.main()
