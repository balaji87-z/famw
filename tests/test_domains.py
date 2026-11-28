import unittest

from famw.domains import edit_distance, lookalike, registrable_domain, shared_host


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
