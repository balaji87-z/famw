import contextlib
import csv
import io
import json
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

    def test_unknown_type_is_an_error(self):
        code, _ = self.run_cli("ioc", "--types", "bananas", str(SAMPLE))
        self.assertEqual(code, 2)

    def test_nothing_found(self):
        code, text = self.run_cli("ioc", stdin="nothing to see here")
        self.assertEqual((code, text.strip()), (0, "No indicators found."))


if __name__ == "__main__":
    unittest.main()
