import unittest

from famw.domains import edit_distance, lookalike, registrable_domain


class RegistrableDomainTests(unittest.TestCase):
    def test_plain_and_two_level_suffixes(self):
        self.assertEqual(registrable_domain("mail.example.com"), "example.com")
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("Example.COM."), "example.com")
        self.assertEqual(registrable_domain("localhost"), "localhost")

    def test_ip_addresses_are_returned_unchanged(self):
        self.assertEqual(registrable_domain("203.0.113.9"), "203.0.113.9")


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

    def test_ip_addresses_are_ignored(self):
        self.assertIsNone(lookalike("203.0.113.9"))


if __name__ == "__main__":
    unittest.main()
