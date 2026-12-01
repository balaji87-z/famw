import base64
import contextlib
import http.client
import io
import json
import re
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from famw import headers, web
from famw.cli import main
from tests.test_deps import sample_client

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def stub_check_url(url, timeout=15.0):
    if "unreachable" in url:
        raise OSError("name not known")
    page = headers.Page("https://" + url.removeprefix("https://"), 200, [("Server", "nginx")])
    return headers.grade(page, headers.TlsInfo(version="TLSv1.3", expires="2027-06-01", days_left=180), "redirects", url)


class WebCase(unittest.TestCase):
    """Runs the real server on a free port, with stand-ins for the two tools that go online."""

    @classmethod
    def setUpClass(cls):
        cls.server = web.make_server(0, web.App(osv_client=sample_client(), check_url=stub_check_url))
        cls.port = cls.server.server_port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, method, path, body=None, headers_=None, raw=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"Host": f"127.0.0.1:{self.port}"}
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        sent.update(headers_ or {})
        try:
            connection.request(method, path, body=data, headers=sent)
            response = connection.getresponse()
            payload = response.read()
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    def post(self, tool, body, **kwargs):
        status, _, payload = self.request("POST", f"/api/{tool}", body, **kwargs)
        return status, json.loads(payload)

    def sample(self, relative):
        return (SAMPLES / relative).read_text(encoding="utf-8")


class PageTests(WebCase):
    def test_the_page_is_served_with_a_strict_content_policy(self):
        status, sent, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"<title>famw", body)
        policy = sent["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("script-src 'self'", policy)
        self.assertNotIn("unsafe-inline", policy)
        self.assertNotIn("unsafe-eval", policy)
        self.assertEqual(sent["X-Content-Type-Options"], "nosniff")
        self.assertEqual(sent["X-Frame-Options"], "DENY")
        self.assertEqual(sent["Referrer-Policy"], "no-referrer")

    def test_the_script_and_styles_are_served_with_their_types(self):
        for path, kind in (("/app.js", "text/javascript"), ("/app.css", "text/css"), ("/favicon.svg", "image/svg+xml")):
            status, sent, body = self.request("GET", path)
            self.assertEqual(status, 200, path)
            self.assertTrue(sent["Content-Type"].startswith(kind), path)
            self.assertTrue(body, path)

    def test_the_page_has_nothing_the_content_policy_would_block(self):
        page = (web.UI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertFalse(re.search(r"<script(?![^>]*\bsrc=)", page), "inline script")
        self.assertFalse(re.search(r"<style|\sstyle=|\son\w+=", page), "inline style or handler")
        self.assertFalse(re.search(r"https?://", page), "something loaded from another site")

    def test_the_script_never_builds_markup_from_text(self):
        script = (web.UI_DIR / "app.js").read_text(encoding="utf-8")
        for risky in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(risky, script)

    def test_the_styles_load_nothing_from_another_site(self):
        self.assertFalse(re.search(r"url\(\s*['\"]?(https?:)?//|@import", (web.UI_DIR / "app.css").read_text(encoding="utf-8")))

    def test_text_colours_are_readable_in_every_theme(self):
        # WCAG AA asks for 4.5:1 between small text and what is behind it.
        styles = (web.UI_DIR / "app.css").read_text(encoding="utf-8")
        themes = [dict(re.findall(r"--([\w-]+):\s*([^;]+);", block)) for block in re.findall(r"\{[^{}]*--text-3:[^{}]*\}", styles)]
        self.assertEqual(len(themes), 3, "dark, light, and light chosen by the system")
        self.assertEqual(themes[1], themes[2], "the two copies of the light theme must match")

        def channels(colour):
            return [int(colour[i : i + 2], 16) for i in (1, 3, 5)]

        def luminance(rgb):
            linear = [c / 3294.6 if c <= 10 else ((c / 255 + 0.055) / 1.055) ** 2.4 for c in rgb]
            return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

        def contrast(front, back):
            lighter, darker = sorted((luminance(front), luminance(back)), reverse=True)
            return (lighter + 0.05) / (darker + 0.05)

        for theme in themes[:2]:
            for surface in ("bg", "bg-2", "bg-3", "bg-4"):
                back = channels(theme[surface])
                for name in ("text", "text-2", "text-3"):
                    with self.subTest(colour=name, on=surface, value=theme[name]):
                        self.assertGreaterEqual(contrast(channels(theme[name]), back), 4.5)
                # A severity tag is written in its colour on a tint of the same colour.
                for name in ("high", "medium", "low", "info", "pass"):
                    red, green, blue, alpha = re.fullmatch(r"rgba\((\d+), (\d+), (\d+), (\.\d+)\)", theme[name + "-bg"]).groups()
                    front = channels(theme[name])
                    self.assertEqual(front, [int(red), int(green), int(blue)], f"{name}-bg is not a tint of {name}")
                    tint = [f * float(alpha) + b * (1 - float(alpha)) for f, b in zip(front, back)]
                    with self.subTest(colour=name, on=f"its tint over {surface}", value=theme[name]):
                        self.assertGreaterEqual(contrast(front, tint), 4.5)

    def test_headings_and_roles_make_sense_to_a_screen_reader(self):
        script = (web.UI_DIR / "app.js").read_text(encoding="utf-8")
        # One h1 per page, sections under it are h2, and h3 only appears below an h2.
        self.assertEqual(len(re.findall(r"h\('h1[.']", script)), 2, "the overview title and the tool title")
        self.assertIn("h('h2.section-title', title", script)
        self.assertEqual(len(re.findall(r"h\('h3[.']", script)), 1, "only the per-kind lists inside the indicator section")
        self.assertNotRegex(script, r"h\('h[4-6][.']")
        # A button cannot also be a list item, and a label must not replace the text a link shows.
        self.assertNotIn("role: 'listitem'", script)
        self.assertNotRegex(script, r"h\('a\.brand', \{[^}]*aria-label")

    def test_unknown_addresses_are_not_found(self):
        for path in ("/nope", "/app.js.map", "/../web.py", "/..%2fweb.py", "/webui/app.js", "/api/nope"):
            self.assertEqual(self.request("GET", path)[0], 404, path)

    def test_the_server_does_not_advertise_python(self):
        _, sent, _ = self.request("GET", "/")
        self.assertEqual(sent["Server"], "famw")

    def test_meta_lists_the_samples_that_exist(self):
        status, _, body = self.request("GET", "/api/meta")
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(set(data["samples"]), {"phish", "logs", "ioc", "deps", "jwt"})
        self.assertEqual(data["common_secrets"], 74)

    def test_a_sample_can_be_fetched(self):
        status, _, body = self.request("GET", "/api/sample/jwt/weak_secret.jwt")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["content"].startswith("eyJ"))

    def test_only_listed_samples_can_be_fetched(self):
        for path in ("/api/sample/../famw/web.py", "/api/sample/jwt/../../pyproject.toml", "/api/sample/phish/missing.eml", "/api/sample/"):
            self.assertEqual(self.request("GET", path)[0], 404, path)


class GuardTests(WebCase):
    token = {"token": "a.b.c"}

    def test_a_request_under_another_host_name_is_refused(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1:1", ""):
            self.assertEqual(self.request("GET", "/api/meta", headers_={"Host": host})[0], 403, host)
            self.assertEqual(self.post("jwt", self.token, headers_={"Host": host})[0], 403, host)

    def test_localhost_names_for_this_machine_are_accepted(self):
        for host in (f"localhost:{self.port}", f"[::1]:{self.port}", f"LOCALHOST:{self.port}"):
            self.assertEqual(self.request("GET", "/api/meta", headers_={"Host": host})[0], 200, host)

    def test_a_request_from_another_site_is_refused(self):
        for origin in ("https://evil.example", "null", f"http://evil.example:{self.port}", f"https://127.0.0.1:{self.port}"):
            status, data = self.post("jwt", self.token, headers_={"Origin": origin})
            self.assertEqual(status, 403, origin)
            self.assertIn("other sites", data["error"])

    def test_a_request_from_this_page_is_accepted(self):
        status, _ = self.post("ioc", {"content": "1.2.3.4"}, headers_={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(status, 200)

    def test_a_cross_site_request_with_no_origin_is_refused(self):
        self.assertEqual(self.post("jwt", self.token, headers_={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.post("jwt", self.token, headers_={"Sec-Fetch-Site": "same-site"})[0], 403)

    def test_a_form_post_is_refused(self):
        for kind in ("application/x-www-form-urlencoded", "text/plain", "multipart/form-data; boundary=x"):
            status, _, _ = self.request("POST", "/api/ioc", raw=b'{"content": "1.2.3.4"}', headers_={"Content-Type": kind})
            self.assertEqual(status, 415, kind)

    def test_an_oversized_request_is_refused_before_it_is_read(self):
        status, _, body = self.request("POST", "/api/ioc", raw=b"", headers_={"Content-Type": "application/json", "Content-Length": str(web.MAX_BODY + 1)})
        self.assertEqual(status, 413)
        self.assertIn("25 MB", json.loads(body)["error"])

    def test_a_request_must_say_how_long_it_is(self):
        for length, expected in (("", 411), ("many", 411), ("-5", 400)):
            status, _, _ = self.request("POST", "/api/ioc", raw=b"", headers_={"Content-Type": "application/json", "Content-Length": length})
            self.assertEqual(status, expected, length)

    def test_broken_json_is_refused(self):
        for raw in (b"{not json", b"[1, 2]", b'"text"', b"\xff\xfe"):
            status, _, _ = self.request("POST", "/api/ioc", raw=raw, headers_={"Content-Type": "application/json"})
            self.assertEqual(status, 400, raw)

    def test_an_unknown_tool_is_not_found(self):
        self.assertEqual(self.post("web", {})[0], 404)
        self.assertEqual(self.post("../ioc", {"content": "x"})[0], 404)

    def test_tools_only_answer_to_post(self):
        self.assertEqual(self.request("GET", "/api/ioc")[0], 404)


class ToolTests(WebCase):
    def test_phish_reads_a_pasted_email(self):
        status, data = self.post("phish", {"content": self.sample("phish/paypal_account_limited.eml"), "filename": "mail.eml"})
        self.assertEqual(status, 200)
        self.assertEqual((data["verdict"], data["score"], data["file"]), ("likely phishing", 100, "mail.eml"))

    def test_phish_reads_an_uploaded_file(self):
        raw = (SAMPLES / "phish" / "github_review_request.eml").read_bytes()
        status, data = self.post("phish", {"content_b64": base64.b64encode(raw).decode(), "filename": "C:\\mail\\review.eml"})
        self.assertEqual(status, 200)
        self.assertEqual(data["file"], "review.eml", "only the file name is kept")
        self.assertLess(data["score"], 25)

    def test_phish_says_when_the_text_is_not_an_email(self):
        status, data = self.post("phish", {"content": "hello there\n\nthis is just a note"})
        self.assertEqual(status, 400)
        self.assertIn("saved email", data["error"])
        self.assertEqual(self.post("phish", {"content_b64": "!!!"})[0], 400)
        # These have a colon on the first line, which used to be enough to pass as an email.
        for text in ("Note: buy milk\n\nand eggs", "see http://site.example/ for more"):
            status, data = self.post("phish", {"content": text})
            self.assertEqual(status, 400, text)
            self.assertIn("not a saved email", data["error"])

    def test_phish_says_when_the_upload_is_an_outlook_msg_file(self):
        raw = bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 504 + "__substg1.0_0037001F: verify".encode("utf-16-le")
        status, data = self.post("phish", {"content_b64": base64.b64encode(raw).decode(), "filename": "mail.msg"})
        self.assertEqual(status, 400)
        self.assertTrue(data["error"].startswith("This is an Outlook .msg file"), data["error"])
        self.assertIn(".eml", data["error"])

    def test_phish_reads_an_email_pasted_with_blank_lines_first(self):
        status, data = self.post("phish", {"content": "\n\n" + self.sample("phish/paypal_account_limited.eml")})
        self.assertEqual((status, data["verdict"], data["score"]), (200, "likely phishing", 100))

    def test_nothing_to_check_is_a_clear_error(self):
        for tool in ("phish", "logs", "ioc", "deps"):
            status, data = self.post(tool, {})
            self.assertEqual(status, 400, tool)
            self.assertIn("Nothing to check", data["error"])
        self.assertEqual(self.post("ioc", {"content": 5})[0], 400)

    def test_logs_reports_attackers_and_a_timeline(self):
        status, data = self.post("logs", {"content": self.sample("logs/access.log")})
        self.assertEqual(status, 200)
        self.assertEqual(len(data["attackers"]), 5)
        timeline = data["timeline"]
        self.assertEqual(len(timeline["normal"]), web.TIMELINE_BUCKETS)
        self.assertEqual(sum(timeline["normal"]) + sum(timeline["attack"]), data["requests"])
        self.assertEqual(sum(timeline["attack"]), sum(client["requests"] for client in data["attackers"]))

    def test_logs_takes_its_thresholds_from_the_request(self):
        log = self.sample("logs/access.log")
        strict = self.post("logs", {"content": log, "login_threshold": 1000, "scan_threshold": 1000})[1]
        self.assertLess(len(strict["attackers"]), 5)
        self.assertEqual(self.post("logs", {"content": log, "login_threshold": "ten"})[0], 400)
        self.assertEqual(self.post("logs", {"content": log, "window_minutes": 0})[0], 400)

    def test_logs_says_when_nothing_is_a_log_line(self):
        status, data = self.post("logs", {"content": "not a log\nstill not\n"})
        self.assertEqual(status, 400)
        self.assertIn("access logs", data["error"])

    def test_a_log_with_one_moment_still_has_a_timeline(self):
        line = '203.0.113.9 - - [24/Nov/2026:10:14:02 +0000] "GET / HTTP/1.1" 200 12 "-" "curl/8"\n'
        data = self.post("logs", {"content": line})[1]
        self.assertEqual(sum(data["timeline"]["normal"]), 1)

    def test_ioc_counts_by_kind_and_gives_a_safe_spelling(self):
        status, data = self.post("ioc", {"content": "see hxxp://evil[.]example/a and 203.0.113.7, also 10.0.0.5 CVE-2026-1234"})
        self.assertEqual(status, 200)
        self.assertEqual(data["counts"]["cve"], 1)
        self.assertEqual(data["counts"]["ipv4"], 1, "private addresses are left out")
        url = next(item for item in data["indicators"] if item["type"] == "url")
        self.assertEqual((url["value"], url["defanged"]), ("http://evil.example/a", "hxxp://evil[.]example/a"))
        with_private = self.post("ioc", {"content": "10.0.0.5", "include_internal": True})[1]
        self.assertEqual(with_private["counts"]["ipv4"], 1)

    def test_deps_checks_a_pasted_lockfile(self):
        status, data = self.post("deps", {"content": self.sample("deps/package-lock.json"), "filename": "package-lock.json"})
        self.assertEqual(status, 200)
        self.assertEqual(data["file"], "package-lock.json")
        names = {finding["package"]["name"] for finding in data["findings"]}
        self.assertEqual(names, {"lodash", "minimist", "flatmap-stream"})
        self.assertEqual(data["counts"]["malicious"], 1)

    def test_deps_reads_every_lockfile_format_by_its_content(self):
        expected = {
            "deps/yarn-classic.lock": "Yarn 1 lockfile",
            "deps/yarn-berry.lock": "Yarn 2+ lockfile",
            "deps/pnpm-lock.yaml": "pnpm lockfile",
        }
        for sample, kind in expected.items():
            status, data = self.post("deps", {"content": self.sample(sample)})
            self.assertEqual(status, 200, sample)
            self.assertEqual((data["format"], data["file"], data["packages"]), (kind, "pasted " + kind, 8))
            self.assertEqual(data["counts"]["malicious"], 1, sample)
        status, data = self.post("deps", {"content": self.sample("deps/poetry.lock"), "filename": "poetry.lock"})
        self.assertEqual((status, data["format"], data["ecosystem"], data["packages"]), (200, "Poetry lockfile", "PyPI", 10))

    def test_deps_says_what_a_pasted_lockfile_cannot_tell_it(self):
        _, data = self.post("deps", {"content": self.sample("deps/yarn-classic.lock")})
        self.assertEqual(len(data["notes"]), 1)
        self.assertIn("package.json", data["notes"][0])
        self.assertEqual({finding["package"]["direct"] for finding in data["findings"]}, {None})

    def test_deps_holds_back_the_names_it_is_told_to(self):
        status, data = self.post("deps", {"content": self.sample("deps/pnpm-lock.yaml"), "exclude": "lodash, *-stream"})
        self.assertEqual((status, data["packages"]), (200, 5))
        self.assertEqual([finding["package"]["name"] for finding in data["findings"]], ["minimist"])
        self.assertEqual(sum("you excluded it" in text for text in data["skipped"]), 3)

    def test_deps_reads_requirements_too(self):
        status, data = self.post("deps", {"content": "requests==2.19.0\nflask==0.12.2\n"})
        self.assertEqual(status, 200)
        self.assertEqual((data["ecosystem"], data["packages"]), ("PyPI", 2))

    def test_deps_errors_name_the_file_not_a_temporary_path(self):
        status, data = self.post("deps", {"content": "{broken", "filename": "package-lock.json"})
        self.assertEqual(status, 400)
        self.assertIn("package-lock.json", data["error"])
        self.assertNotIn("/tmp", data["error"])
        self.assertNotIn("/var/", data["error"])
        self.assertEqual(self.post("deps", {"content": "# nothing pinned\nrequests>=2\n"})[0], 400)

    def test_headers_grades_an_address(self):
        status, data = self.post("headers", {"url": "site.example"})
        self.assertEqual(status, 200)
        self.assertEqual(data["grade"], "F")
        self.assertTrue(data["checks"])

    def test_headers_refuses_things_that_are_not_addresses(self):
        for url in ("", "two words", "a" * 2001):
            self.assertEqual(self.post("headers", {"url": url})[0], 400, url[:20])

    def test_a_network_failure_is_reported_as_one(self):
        status, data = self.post("headers", {"url": "unreachable.example"})
        self.assertEqual(status, 502)
        self.assertIn("name not known", data["error"])

    def test_jwt_finds_a_weak_secret_and_returns_the_parts(self):
        status, data = self.post("jwt", {"token": "Bearer " + self.sample("jwt/weak_secret.jwt")})
        self.assertEqual(status, 200)
        self.assertEqual((data["secret_found"], data["tried"], data["worst_severity"]), ("secret", 74, "high"))
        self.assertEqual(".".join(data["parts"].values()), self.sample("jwt/weak_secret.jwt").strip())

    def test_jwt_options_are_passed_on(self):
        token = self.sample("jwt/weak_secret.jwt")
        self.assertIsNone(self.post("jwt", {"token": token, "no_crack": True})[1]["secret_found"])
        own = self.post("jwt", {"token": token, "wordlist": "nope\nsecret\n"})[1]
        self.assertEqual((own["secret_found"], own["tried"]), ("secret", 2))
        checked = self.post("jwt", {"token": token, "secret": "wrong", "no_crack": True})[1]
        self.assertIs(checked["signature_verified"], False)

    def test_jwt_says_when_there_is_no_token(self):
        self.assertEqual(self.post("jwt", {"token": "   "})[0], 400)
        status, data = self.post("jwt", {"token": "not-a-token"})
        self.assertEqual(status, 400)
        self.assertIn("three parts", data["error"])

    def test_a_bug_in_a_tool_does_not_leak_a_traceback(self):
        def broken(body):
            raise RuntimeError("secret internal detail")

        self.server.app.tools["ioc"], original = broken, self.server.app.tools["ioc"]
        try:
            status, data = self.post("ioc", {"content": "x"})
        finally:
            self.server.app.tools["ioc"] = original
        self.assertEqual(status, 500)
        self.assertNotIn("secret internal detail", data["error"])
        self.assertIn("RuntimeError", data["error"])


class MissingFileTests(unittest.TestCase):
    """A copy of famw that was installed without some of its files says so; it does not crash."""

    def test_a_sample_that_is_not_installed(self):
        with tempfile.TemporaryDirectory() as folder:
            app = web.App(samples_dir=Path(folder))
            with self.assertRaises(web.ApiError) as caught:
                app.sample("jwt/weak_secret.jwt")
        self.assertEqual((caught.exception.status, str(caught.exception)), (404, "That sample is not installed."))

    def test_a_page_file_that_is_not_installed(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(web, "UI_DIR", Path(folder)):
            server = web.make_server(0)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
            try:
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                connection.request("GET", "/")
                self.assertEqual(connection.getresponse().status, 404)
                connection.close()
            finally:
                server.shutdown()
                server.server_close()

    def test_a_log_with_no_readable_times_has_no_timeline(self):
        self.assertIsNone(web.log_timeline(["not a log line", ""], set()))


class CommandTests(unittest.TestCase):
    def run_until_ctrl_c(self, *options, errors=None):
        """Run `famw web` with Ctrl+C pressed the moment it starts serving: (exit code, what it printed, the timer)."""
        out = io.StringIO()
        with mock.patch.object(web.Server, "serve_forever", side_effect=KeyboardInterrupt), mock.patch.object(web.threading, "Timer") as timer:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO() if errors is None else errors):
                code = main(["web", "--port", "0", *options])
        return code, out.getvalue(), timer

    def test_it_says_where_it_is_and_stops_on_ctrl_c(self):
        code, text, timer = self.run_until_ctrl_c("--no-browser")
        self.assertEqual(code, 0)
        port = int(re.search(r"famw web is running at http://127\.0\.0\.1:(\d+)/", text).group(1))
        self.assertIn("Press Ctrl+C to stop.", text)
        self.assertTrue(text.endswith("Stopped.\n"))
        timer.assert_not_called()
        with self.assertRaises(OSError, msg="the port is closed again"):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()

    def test_it_opens_the_browser_at_its_own_address(self):
        code, text, timer = self.run_until_ctrl_c()
        url = re.search(r"http://127\.0\.0\.1:\d+/", text).group(0)
        timer.assert_called_once_with(0.3, web.webbrowser.open, args=(url,))
        timer.return_value.start.assert_called_once_with()

    def test_the_server_listens_on_this_machine_only(self):
        server = web.make_server(0)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
        finally:
            server.server_close()

    def test_a_port_out_of_range_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["web", "--port", "70000", "--no-browser"]), 2)

    def test_a_port_in_use_is_a_clear_error(self):
        taken = web.make_server(0)
        errors = io.StringIO()
        try:
            # Should the second server get the port after all, it stops at once instead of serving for ever.
            code, text, _ = self.run_until_ctrl_c("--port", str(taken.server_port), "--no-browser", errors=errors)
        finally:
            taken.server_close()
        self.assertEqual((code, text), (2, ""), "a second server must not share a port that is taken")
        self.assertIn("--port 0", errors.getvalue())

    def test_on_windows_the_port_is_asked_for_exclusively(self):
        # Windows lets two programs listen on one port when both ask for SO_REUSEADDR, as servers elsewhere do.
        exclusive = -5  # SO_EXCLUSIVEADDRUSE, which only Windows has
        for option, reuse in ((exclusive, False), (None, True)):
            server = web.Server.__new__(web.Server)
            server.socket = mock.Mock(**{"getsockname.return_value": ("127.0.0.1", 8000)})
            server.server_address = ("127.0.0.1", 8000)
            with mock.patch.multiple(web.Server, exclusive_option=option, allow_reuse_address=reuse):
                server.server_bind()
            asked_for = [call.args[1] for call in server.socket.setsockopt.call_args_list]
            self.assertEqual(asked_for, [exclusive] if option else [socket.SO_REUSEADDR])
            server.socket.bind.assert_called_once_with(("127.0.0.1", 8000))

    def test_reuse_and_exclusive_use_are_never_asked_for_together(self):
        self.assertEqual(web.Server.allow_reuse_address, web.Server.exclusive_option is None)
        self.assertEqual(web.Server.exclusive_option, getattr(socket, "SO_EXCLUSIVEADDRUSE", None))


if __name__ == "__main__":
    unittest.main()
