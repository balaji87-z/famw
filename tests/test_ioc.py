import contextlib
import csv
import io
import json
import time
import unittest
from pathlib import Path

from famw import ioc
from famw.cli import main

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "ioc" / "threat_report.txt"


def values(text, kind=None, **kwargs):
    return [i.value for i in ioc.extract(text, **kwargs) if kind is None or i.type == kind]


class RefangTests(unittest.TestCase):
    def test_common_defanged_styles(self):
        cases = {
            "hxxp://evil[.]com/a": "http://evil.com/a",
            "hXXps://evil(.)com": "https://evil.com",
            "h**p://evil{.}com": "http://evil.com",
            "http[:]//evil[dot]com": "http://evil.com",
            "hxxp[://]evil[.]com": "http://evil.com",
            "fxp://files[.]evil[.]com": "ftp://files.evil.com",
            "1[.]2[.]3[.]4": "1.2.3.4",
            "user[@]evil[.]com": "user@evil.com",
            "user(at)evil[dot]com": "user@evil.com",
            "evil\\.com": "evil.com",
            "evil[ . ]com": "evil.com",
            "EVIL[DOT]COM": "EVIL.COM",
            "http:\\/\\/evil.com\\/a": "http://evil.com/a",
        }
        for written, real in cases.items():
            with self.subTest(written=written):
                self.assertEqual(ioc.refang(written), real)

    def test_defang_makes_indicators_unclickable_and_refang_undoes_it(self):
        for value, safe in {
            "http://evil.com/a.php?x=1.2": "hxxp://evil[.]com/a.php?x=1.2",
            "https://203.0.113.4:8443/": "hxxps://203[.]0[.]113[.]4:8443/",
            "evil.co.uk": "evil[.]co[.]uk",
            "203.0.113.4": "203[.]0[.]113[.]4",
            "a.b@evil.com": "a[.]b[@]evil[.]com",
        }.items():
            with self.subTest(value=value):
                self.assertEqual(ioc.defang(value), safe)
                self.assertEqual(ioc.refang(safe), value)


class AddressTests(unittest.TestCase):
    def test_valid_addresses_and_lookalikes(self):
        text = "8.8.8.8, 8.8.4.4. bad: 256.1.1.1 1.2.3 1.2.3.4.5 01.2.3.4 build 10.0.19045.3803 x1.2.3.4"
        self.assertEqual(values(text, "ipv4"), ["8.8.8.8", "8.8.4.4"])

    def test_version_numbers_are_not_addresses(self):
        self.assertEqual(values("Version 1.2.0.4, v2.0.0.1, firmware 3.1.4.1, host 9.9.9.9", "ipv4"), ["9.9.9.9"])

    def test_internal_addresses_are_dropped_unless_asked_for(self):
        text = "10.0.0.5 192.168.1.20 172.16.4.4 127.0.0.1 169.254.1.1 172.32.0.1 fe80::1 ::1"
        self.assertEqual(values(text, "ipv4"), ["172.32.0.1"])
        self.assertEqual(values(text, "ipv6"), [])
        self.assertEqual(len(values(text, include_internal=True)), 8)

    def test_ipv6_is_found_and_times_and_code_are_not(self):
        text = "beacon 2001:DB8:85a3:0:0:8a2e:370:7334 and 2001:4860:4860::8888; at 10:14:02 std::string a::b aa:bb:cc:dd:ee:ff"
        self.assertEqual(values(text, "ipv6"), ["2001:db8:85a3::8a2e:370:7334", "2001:4860:4860::8888"])

    def test_address_with_port(self):
        self.assertEqual(values("connects to 203.0.113.9:4444", "ipv4"), ["203.0.113.9"])


class DomainTests(unittest.TestCase):
    def test_domains_are_found_and_lowercased(self):
        text = "Seen: Evil-Site.com, sub.domain.co.uk and xn--80ak6aa92e.com."
        self.assertEqual(values(text, "domain"), ["evil-site.com", "sub.domain.co.uk", "xn--80ak6aa92e.com"])

    def test_file_names_are_not_domains(self):
        text = "runs setup.sh, README.md, payload.zip, loader.dll, svchost.exe, main.rs, config.json and System.IO.File"
        self.assertEqual(values(text, "domain"), [])

    def test_file_like_ending_counts_when_written_defanged_or_in_a_url(self):
        self.assertEqual(values("panel at evil[.]sh", "domain"), ["evil.sh"])
        self.assertEqual(values("panel at http://get.evil.zip/x", "domain"), ["get.evil.zip"])

    def test_rare_endings_are_known_from_the_public_suffix_list(self):
        text = "c2 at ldrpanel.casa, uploads.shanatan.moe, www.bibou-surf.ovh and loadmercedes.beer; mail ops@betoracle.tips"
        self.assertEqual(values(text, "domain"), ["ldrpanel.casa", "uploads.shanatan.moe", "www.bibou-surf.ovh", "loadmercedes.beer"])
        self.assertEqual(values(text, "email"), ["ops@betoracle.tips"])
        self.assertGreater(len(ioc.known_tlds()), 1400)

    def test_endings_that_do_not_exist_are_not_domains(self):
        self.assertEqual(values("see config.notarealending and module.zzz"), [])

    def test_endings_in_other_scripts_must_exist_too(self):
        self.assertEqual(values("mail.example.xn--p1ai and mail.example.xn--zzzzzz", "domain"), ["mail.example.xn--p1ai"])

    def test_words_from_code_and_app_names_are_not_domains(self):
        text = "os.name, fsrc.read(), array.map(fn), datetime.datetime.now, update.cab, com.bank.android, Main.java"
        self.assertEqual(values(text), [])

    def test_an_ending_that_is_also_a_code_word_counts_when_marked(self):
        text = "beacons to systeminfo.myftp[.]name and http://cvv2.name/gate.php"
        self.assertEqual(sorted(values(text, "domain")), ["cvv2.name", "systeminfo.myftp.name"])

    def test_every_ambiguous_ending_is_a_real_one(self):
        self.assertEqual(ioc.AMBIGUOUS_TLDS - ioc.known_tlds(), set())

    def test_documentation_and_internal_endings_still_count(self):
        self.assertEqual(values("db01.corp.internal and files.example", "domain"), ["db01.corp.internal", "files.example"])

    def test_email_domain_is_not_listed_as_a_separate_domain(self):
        found = ioc.extract("mail boss@corp-mail.example now")
        self.assertEqual([(i.type, i.value) for i in found], [("email", "boss@corp-mail.example")])

    def test_the_part_of_an_email_before_the_at_sign_is_not_a_domain(self):
        found = ioc.extract("mail admin.co@evil.example now")
        self.assertEqual([(i.type, i.value) for i in found], [("email", "admin.co@evil.example")])

    def test_email_with_an_ending_that_does_not_exist_is_not_listed(self):
        self.assertEqual(values("ask who@host.notarealending"), [])

    def test_every_ambiguous_ending_needs_a_mark(self):
        for ending in sorted(ioc.AMBIGUOUS_TLDS):
            with self.subTest(ending=ending):
                self.assertEqual(values(f"seen x9.{ending} today", "domain"), [])
                self.assertEqual(values(f"seen x9[.]{ending} today", "domain"), [f"x9.{ending}"])

    def test_a_defanged_name_marks_its_parent_and_its_subdomains(self):
        self.assertEqual(values("panel at evil[.]sh, later cdn.evil.sh", "domain"), ["evil.sh", "cdn.evil.sh"])
        self.assertEqual(values("panel at cdn[.]evil[.]sh, later evil.sh", "domain"), ["cdn.evil.sh", "evil.sh"])
        self.assertEqual(values("panel at EVIL[.]SH, not other.sh", "domain"), ["evil.sh"])

    def test_an_ending_written_alone_marks_nothing(self):
        self.assertEqual(values("files with the [.]md ending, such as README.md and notes.md"), [])
        self.assertEqual(values("rule /\\.zip$/ matched invoice.zip and photos.zip"), [])

    def test_an_escaped_dot_is_a_dot_but_not_a_mark(self):
        self.assertEqual(values("grep 'setup\\.sh' found setup.sh"), [])
        self.assertEqual(values("markdown writes evil\\.com", "domain"), ["evil.com"])

    def test_an_ending_on_its_own_is_not_a_domain(self):
        text = "registered under co.uk or com.au, like evil.co.uk"
        self.assertEqual(values(text, "domain"), ["evil.co.uk"])

    def test_function_calls_are_not_domains(self):
        text = "logger.info('x'); requests.post(url); match.group(1); self.app.run()"
        self.assertEqual(values(text), [])
        self.assertEqual(values("evil.info (the C2) and bad[.]run(", "domain"), ["evil.info", "bad.run"])

    def test_wildcard_names(self):
        self.assertEqual(values("certificate for *.evil.com", "domain"), ["evil.com"])
        self.assertEqual(values("copy .env.example, then ls /srv/*.config.dev"), [])

    def test_host_of_a_link_without_a_scheme_and_of_a_network_share(self):
        text = 'loads <script src="//cdn.evil.com/x.js"> and copies to \\\\files.evil.net\\share'
        self.assertEqual(values(text, "domain"), ["cdn.evil.com", "files.evil.net"])

    def test_paths_are_not_domains(self):
        text = "/usr/bin/setup.com a//b.com C:\\tools\\evil.com C:\\\\Users\\\\bob\\\\notes.app docs/index.dev"
        self.assertEqual(values(text), [])

    def test_a_name_does_not_start_or_stop_inside_a_longer_word(self):
        self.assertEqual(values("-x.com a..b.com @handle.com evil.com-backup evil.com_old"), [])
        self.assertEqual(values("(evil.com), <b.org>; c.net: d.io.", "domain"), ["evil.com", "b.org", "c.net", "d.io"])

    def test_names_made_of_numbers(self):
        self.assertEqual(values("163.com, 360.cn, 51.la, mail.163.com and a1.2.com", "domain"), ["163.com", "360.cn", "51.la", "mail.163.com", "a1.2.com"])
        self.assertEqual(values("at 10.30.am, 5.45.pm, 10.am or 10.pm; step 1.in the list; costs 9.99.to send; build 12.30.dev"), [])
        self.assertEqual(values("http://1.in/x and 10[.]30[.]am", "domain"), ["1.in", "10.30.am"])

    def test_www_marks_a_name_as_a_domain(self):
        self.assertEqual(values("www.evil.zip served payload.zip, see www.zip", "domain"), ["www.evil.zip"])

    def test_two_sentences_run_together_are_not_a_domain(self):
        self.assertEqual(values("It was dropped.It then ran.In 2024.It stopped.No one saw"), [])
        self.assertEqual(values("Example.COM, Evil-Site.Com and GitHub.Io", "domain"), ["example.com", "evil-site.com", "github.io"])
        self.assertEqual(values("defanged as evil[.]It", "domain"), ["evil.it"])

    def test_label_shapes(self):
        longest = "a" * 63
        self.assertEqual(values(f"_dmarc.evil.example and {longest}.example", "domain"), ["_dmarc.evil.example", f"{longest}.example"])
        self.assertEqual(values(f"a{longest}.example"), [])

    def test_internal_host_endings(self):
        self.assertEqual(values("web.test, printer.local and nas.lan", "domain"), ["web.test", "printer.local", "nas.lan"])


class UrlTests(unittest.TestCase):
    def test_trailing_punctuation_is_not_part_of_the_url(self):
        text = "See http://a.example/x. Also (https://b.example/y), https://c.example/wiki/A_(b) and <http://d.example/z>!"
        self.assertEqual(
            values(text, "url"),
            ["http://a.example/x", "https://b.example/y", "https://c.example/wiki/A_(b)", "http://d.example/z"],
        )

    def test_url_host_is_listed_too(self):
        found = {(i.type, i.value) for i in ioc.extract("hxxp://203[.]0[.]113[.]7/a and hxxps://evil[.]example/b")}
        self.assertIn(("ipv4", "203.0.113.7"), found)
        self.assertIn(("domain", "evil.example"), found)

    def test_file_names_inside_a_url_path_are_not_domains(self):
        self.assertEqual(values("http://a.example/files/other.com/report.pl", "domain"), ["a.example"])

    def test_names_in_the_rest_of_a_url_are_not_domains(self):
        self.assertEqual(values("http://a.example/go?next=other.com#frag.other.net", "domain"), ["a.example"])

    def test_any_scheme_is_a_url_and_its_host_is_listed(self):
        text = "${jndi:ldap://evil.com/a} then ssh://b.evil.com, tcp://c.evil.com:443 and wss://d.evil.sh/ws"
        self.assertEqual(values(text, "url"), ["ldap://evil.com/a", "ssh://b.evil.com", "tcp://c.evil.com:443", "wss://d.evil.sh/ws"])
        self.assertEqual(values(text, "domain"), ["evil.com", "b.evil.com", "c.evil.com", "d.evil.sh"])

    def test_http_inside_a_longer_scheme_is_still_found(self):
        text = "pip install git+https://y.example/b, e.g.http://x.example/a"
        self.assertEqual(values(text, "url"), ["https://y.example/b", "http://x.example/a"])

    def test_url_with_escaped_slashes(self):
        found = [(i.type, i.value) for i in ioc.extract('{"url":"hxxp:\\/\\/evil[.]example\\/a"}')]
        self.assertEqual(found, [("url", "http://evil.example/a"), ("domain", "evil.example")])

    def test_url_host_is_lowercased_and_loses_a_trailing_dot(self):
        self.assertEqual(values("http://EVIL.Example/x and http://other.example./y", "domain"), ["evil.example", "other.example"])

    def test_url_host_that_is_not_a_domain(self):
        text = "http://localhost/x http://foo.notarealending/y http://a..example/q file:///etc/hosts http://[::1/z"
        self.assertEqual(values(text, "domain"), [])
        self.assertEqual(values(text, "url"), ["http://localhost/x", "http://foo.notarealending/y", "http://a..example/q"])

    def test_a_host_seen_only_in_a_url_counts_once(self):
        found = {i.value: i.count for i in ioc.extract("http://a.example/x and http://a.example/y")}
        self.assertEqual(found["a.example"], 1)


class HashAndCveTests(unittest.TestCase):
    MD5 = "9e107d9d372bb6826bd81d3542a419d6"
    SHA1 = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
    SHA256 = "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"

    def test_hash_types_by_length(self):
        found = {i.type: i.value for i in ioc.extract(f"{self.MD5} {self.SHA1.upper()} {self.SHA256}")}
        self.assertEqual(found, {"md5": self.MD5, "sha1": self.SHA1, "sha256": self.SHA256})

    def test_wrong_lengths_and_plain_numbers_are_ignored(self):
        text = f"{self.MD5}a {self.MD5[:-1]} {'0' * 32} {'1234567890' * 4} {'f' * 40}"
        self.assertEqual(values(text), [])

    def test_cve_numbers(self):
        self.assertEqual(
            values("cve-2026-21887, CVE-2025-0411 and CVE\u20112024\u20113094; not CVE-99-1", "cve"),
            ["CVE-2026-21887", "CVE-2025-0411", "CVE-2024-3094"],
        )


class CountingTests(unittest.TestCase):
    def test_repeats_are_merged_and_counted_with_the_first_line(self):
        found = ioc.extract("clean line\nevil.com here\nand EVIL[.]com again\n")
        self.assertEqual([(i.value, i.count, i.first_line) for i in found], [("evil.com", 2, 2)])

    def test_empty_text(self):
        self.assertEqual(ioc.extract(""), [])


class SpeedTests(unittest.TestCase):
    """Inputs that once took time growing with the square of their size. The limits are loose on purpose."""

    def timed(self, text):
        started = time.perf_counter()
        found = ioc.extract(text)
        return found, time.perf_counter() - started

    def test_a_long_list_of_defanged_domains(self):
        found, seconds = self.timed("\n".join(f"host{n}[.]evil{n}[.]com" for n in range(20000)))
        self.assertEqual(len(found), 20000)
        self.assertLess(seconds, 5)

    def test_a_long_unbroken_string(self):
        for filler in ("a" * 200000, "a.b-" * 50000, "ab://" * 40000):
            with self.subTest(filler=filler[:8]):
                found, seconds = self.timed(filler + " then evil[.]com")
                self.assertIn("evil.com", [i.value for i in found])
                self.assertLess(seconds, 5)


class SampleReportTests(unittest.TestCase):
    def test_everything_in_the_sample_report_is_found_and_nothing_else(self):
        found = {}
        for indicator in ioc.extract(SAMPLE.read_text(encoding="utf-8")):
            found.setdefault(indicator.type, []).append(indicator.value)
        self.assertEqual(
            found,
            {
                "url": [
                    "https://invoice-portal.example/view?id=4471",
                    "http://203.0.113.45:8080/view.php",
                    "https://cdn-updates.example/api/v2/ping",
                    "https://advisories.example/ta-2026-118",
                ],
                "domain": [
                    "invoice-portal.example",
                    "cdn-updates.example",
                    "panel.papercrane.sh",
                    "advisories.example",
                ],
                "ipv4": ["203.0.113.45", "198.51.100.23", "198.51.100.24"],
                "ipv6": ["2001:db8:85a3::8a2e:370:7334"],
                "email": ["billing@invoice-portal.example", "support@papercrane.sh", "soc@inbox.example"],
                "md5": ["9e107d9d372bb6826bd81d3542a419d6"],
                "sha1": ["2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"],
                "sha256": ["d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"],
                "cve": ["CVE-2026-21887", "CVE-2025-0411"],
            },
        )


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *argv, stdin=""):
        out = io.StringIO()
        original = ioc.sys.stdin
        ioc.sys.stdin = io.StringIO(stdin)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = main(list(argv))
        finally:
            ioc.sys.stdin = original
        return code, out.getvalue()

    def test_reads_standard_input(self):
        code, text = self.run_cli("ioc", stdin="blocked 203[.]0[.]113[.]9 today")
        self.assertEqual(code, 0)
        self.assertIn("203.0.113.9", text)

    def test_csv_output_with_type_filter_and_defang(self):
        code, text = self.run_cli("ioc", "--csv", "--types", "ip,hash", "--defang", str(SAMPLE))
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(code, 0)
        self.assertEqual({row["type"] for row in rows}, {"ipv4", "ipv6", "md5", "sha1", "sha256"})
        self.assertIn("203[.]0[.]113[.]45", [row["value"] for row in rows])
        sha256 = next(row for row in rows if row["type"] == "sha256")
        self.assertEqual(sha256["count"], "2")

    def test_json_output(self):
        code, text = self.run_cli("ioc", "--json", "--types", "cve", str(SAMPLE))
        self.assertEqual([item["value"] for item in json.loads(text)], ["CVE-2026-21887", "CVE-2025-0411"])

    def test_json_output_can_be_defanged(self):
        code, text = self.run_cli("ioc", "--json", "--defang", stdin="evil.com 203.0.113.9 CVE-2026-1234")
        self.assertEqual(code, 0)
        self.assertEqual([item["value"] for item in json.loads(text)], ["evil[.]com", "203[.]0[.]113[.]9", "CVE-2026-1234"])

    def test_unknown_type_is_an_error(self):
        code, _ = self.run_cli("ioc", "--types", "bananas", str(SAMPLE))
        self.assertEqual(code, 2)

    def test_nothing_found(self):
        code, text = self.run_cli("ioc", stdin="nothing to see here")
        self.assertEqual((code, text.strip()), (0, "No indicators found."))


if __name__ == "__main__":
    unittest.main()
