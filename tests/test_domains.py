import unittest

from famw import domains
from famw.domains import edit_distance, lookalike, parse_suffix_list, registrable_domain, shared_host, suffix_list


class RegistrableDomainTests(unittest.TestCase):
    def test_plain_and_two_level_suffixes(self):
        self.assertEqual(registrable_domain("mail.example.com"), "example.com")
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("Example.COM."), "example.com")
        self.assertEqual(registrable_domain("localhost"), "localhost")

    def test_ip_addresses_are_returned_unchanged(self):
        self.assertEqual(registrable_domain("203.0.113.9"), "203.0.113.9")

    def test_endings_the_old_short_list_did_not_know(self):
        cases = {
            "mail.example.ac.ke": "example.ac.ke",
            "www.example.com.kw": "example.com.kw",
            "a.b.example.k12.ca.us": "example.k12.ca.us",
            "shop.example.gv.at": "example.gv.at",
            "x.example.kyoto.jp": "example.kyoto.jp",
            "deep.name.example.museum": "example.museum",
        }
        for host, expected in cases.items():
            self.assertEqual(registrable_domain(host), expected, host)

    def test_rules_with_a_star_and_their_exceptions(self):
        # "*.ck" makes every name directly under .ck a registry ending, except "www.ck".
        self.assertEqual(registrable_domain("a.b.c.ck"), "b.c.ck")
        self.assertEqual(registrable_domain("a.www.ck"), "www.ck")
        self.assertEqual(registrable_domain("a.b.kawasaki.jp"), "a.b.kawasaki.jp")
        self.assertEqual(registrable_domain("x.a.b.kawasaki.jp"), "a.b.kawasaki.jp")
        self.assertEqual(registrable_domain("x.city.kawasaki.jp"), "city.kawasaki.jp")

    def test_names_in_other_scripts_match_in_either_spelling(self):
        self.assertEqual(registrable_domain("shop.example.公司.cn"), "example.公司.cn")
        self.assertEqual(registrable_domain("shop.example.xn--55qx5d.cn"), "example.xn--55qx5d.cn")
        self.assertEqual(registrable_domain("www.пример.рф"), "пример.рф")

    def test_a_registry_ending_on_its_own_and_an_unknown_ending(self):
        self.assertEqual(registrable_domain("co.uk"), "co.uk")
        self.assertEqual(registrable_domain("uk"), "uk")
        self.assertEqual(registrable_domain("db.corp.internal"), "corp.internal")
        self.assertEqual(registrable_domain("a.b.example"), "b.example")

    def test_company_run_endings_are_left_to_the_hosting_list(self):
        # The list's second section ("github.io", "uk.com") is not used for splitting.
        self.assertEqual(registrable_domain("someone.github.io"), "github.io")
        self.assertEqual(registrable_domain("shop.example.uk.com"), "uk.com")
        self.assertEqual(shared_host("someone.github.io"), "github.io")


class SuffixListTests(unittest.TestCase):
    def test_the_bundled_list_is_whole_and_keeps_its_notice(self):
        text = domains.SUFFIX_LIST_FILE.read_text(encoding="utf-8")
        self.assertIn("Mozilla Public", text[:200])
        self.assertIn("https://mozilla.org/MPL/2.0/", text[:300])
        known = suffix_list()
        self.assertRegex(known.version, r"^20\d\d-\d\d-\d\d_\d\d-\d\d-\d\d_UTC$")
        self.assertRegex(known.date, r"^20\d\d-\d\d-\d\d$")
        self.assertGreater(len(known.rules), 6000)
        self.assertGreater(len(known.tlds), 1400)
        self.assertTrue({"com", "co.uk", "com.br", "xn--55qx5d.cn"} <= known.rules)
        self.assertIn("ck", known.wildcards)
        self.assertIn("www.ck", known.exceptions)
        self.assertNotIn("github.io", known.rules)
        self.assertIs(suffix_list(), known, "the file is read once")

    def test_reading_the_list_format(self):
        known = parse_suffix_list(
            """
            // VERSION: 2030-01-02_03-04-05_UTC
            // ===BEGIN ICANN DOMAINS===
            // a comment
            com
            co.uk  trailing words are ignored
            *.ck
            !www.ck
            公司.cn
            // ===END ICANN DOMAINS===
            // ===BEGIN PRIVATE DOMAINS===
            github.io
            // ===END PRIVATE DOMAINS===
            """
        )
        self.assertEqual((known.version, known.date), ("2030-01-02_03-04-05_UTC", "2030-01-02"))
        self.assertEqual(known.rules, {"com", "co.uk", "xn--55qx5d.cn"})
        self.assertEqual((known.wildcards, known.exceptions), ({"ck"}, {"www.ck"}))
        self.assertEqual(known.tlds, {"com", "uk", "ck", "cn"})

    def test_a_file_without_the_registry_section_is_refused(self):
        with self.assertRaises(ValueError):
            parse_suffix_list("com\nco.uk\n")

    def test_the_lists_own_test_cases(self):
        # From tests/test_psl.txt in the list's repository; None means "no registrable part".
        cases = {
            "COM": None,
            "example.COM": "example.com",
            "WwW.example.COM": "example.com",
            "example.local": "example.local",
            "a.b.example.local": "example.local",
            "biz": None,
            "b.domain.biz": "domain.biz",
            "uk.com": "uk.com",
            "jp": None,
            "www.test.jp": "test.jp",
            "ac.jp": None,
            "www.test.ac.jp": "test.ac.jp",
            "kyoto.jp": None,
            "c.kobe.jp": None,
            "a.b.c.kobe.jp": "b.c.kobe.jp",
            "city.kobe.jp": "city.kobe.jp",
            "www.city.kobe.jp": "city.kobe.jp",
            "test.ck": None,
            "a.b.test.ck": "b.test.ck",
            "www.www.ck": "www.ck",
            "us": None,
            "www.test.us": "test.us",
            "www.test.ak.us": "test.ak.us",
            "www.test.k12.ak.us": "test.k12.ak.us",
            "www.食狮.com.cn": "食狮.com.cn",
            "www.公司.cn": None,
            "www.食狮.公司.cn": "食狮.公司.cn",
            "www.xn--85x722f.xn--55qx5d.cn": "xn--85x722f.xn--55qx5d.cn",
            "www.食狮.中国": "食狮.中国",
            "xn--fiqs8s": None,
        }
        for host, expected in cases.items():
            if expected is None:
                # This function returns the name unchanged when nothing can be cut from it.
                expected = host.lower()
                if host == "www.公司.cn":
                    expected = "www.公司.cn"
            self.assertEqual(registrable_domain(host), expected, host)


class EditDistanceTests(unittest.TestCase):
    def test_counts_single_edits_and_swaps(self):
        self.assertEqual(edit_distance("paypal", "paypal"), 0)
        self.assertEqual(edit_distance("paypall", "paypal"), 1)
        self.assertEqual(edit_distance("paypla", "paypal"), 1)
        self.assertEqual(edit_distance("gogle", "google"), 1)
        self.assertEqual(edit_distance("kitten", "sitting"), 3)


class LookalikeTests(unittest.TestCase):
    def assertBrand(self, host, brand):
        match = lookalike(host)
        self.assertIsNotNone(match, f"{host} should imitate {brand}")
        self.assertEqual(match[0], brand)

    def test_real_brand_domains_are_never_flagged(self):
        for host in ("paypal.com", "www.paypal.com", "login.microsoftonline.com", "api.github.com", "amazon.co.uk"):
            self.assertIsNone(lookalike(host), host)

    def test_character_swaps(self):
        self.assertBrand("paypa1.com", "paypal")
        self.assertBrand("arnazon-orders.net", "amazon")
        self.assertBrand("g00gle.co", "google")
        self.assertBrand("micr0soft-login.com", "microsoft")

    def test_brand_name_on_someone_elses_domain(self):
        self.assertBrand("paypal-secure-login.com", "paypal")
        self.assertBrand("paypal.com.account-check.xyz", "paypal")
        self.assertBrand("ups-delivery.info", "ups")

    def test_one_character_away(self):
        self.assertBrand("paypall.com", "paypal")
        self.assertBrand("gihtub.com", "github")

    def test_ordinary_words_containing_short_brand_names_are_left_alone(self):
        for host in ("purchase.com", "pineapple.org", "groups.io", "startups.dev", "example.com", "zoominfo.com"):
            self.assertIsNone(lookalike(host), host)

    def test_digits_around_the_brand_name_do_not_hide_it(self):
        self.assertBrand("na-apple14.xyz", "apple")
        self.assertBrand("365microsoft-login.net", "microsoft")

    def test_brand_in_the_chosen_part_of_a_shared_hosting_name(self):
        self.assertBrand("my-coinbase.vercel.app", "coinbase")
        self.assertBrand("www.ww-facebook.blogspot.com", "facebook")
        self.assertBrand("netflixclone-drab.vercel.app", "netflix")
        self.assertBrand("paypal-verify.s3.amazonaws.com", "paypal")

    def test_shared_hosting_names_without_a_brand_are_left_alone(self):
        for host in ("someone.github.io", "bucket.s3.amazonaws.com", "shop.pages.dev", "midnq-5bi-bsqg.pages.dev"):
            self.assertIsNone(lookalike(host), host)

    def test_shared_host_names_the_platform(self):
        self.assertEqual(shared_host("x.pages.dev"), "pages.dev")
        self.assertEqual(shared_host("a.b.blogspot.com"), "blogspot.com")
        self.assertIsNone(shared_host("pages.dev"))
        self.assertIsNone(shared_host("www.example.com"))

    def test_ip_addresses_are_ignored(self):
        self.assertIsNone(lookalike("203.0.113.9"))


if __name__ == "__main__":
    unittest.main()
