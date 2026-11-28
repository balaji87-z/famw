import io
import json
import unittest
from contextlib import redirect_stdout
from email.message import EmailMessage
from pathlib import Path

from famw import phish
from famw.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "phish"


def make_message(
    sender='"Alex Doe" <alex@example.org>',
    subject="Hello",
    text="Just checking in.",
    html=None,
    auth="mx.test; spf=pass; dkim=pass; dmarc=pass",
    **headers,
):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "someone@inbox.example"
    msg["Subject"] = subject
    if auth:
        msg["Authentication-Results"] = auth
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


def codes(report):
    return {finding.code for finding in report.findings}


class SampleFileTests(unittest.TestCase):
    def test_phishing_sample_is_called_likely_phishing(self):
        report = phish.analyze_file(SAMPLES / "paypal_account_limited.eml")
        self.assertEqual(report.verdict, "likely phishing")
        self.assertEqual(report.authentication["spf"], "fail")
        self.assertEqual(report.authentication["dmarc"], "fail")
        self.assertEqual(report.authentication["checked_by"], "mx.inbox.example")
        self.assertTrue(
            {
                "display-name-brand",
                "from-lookalike",
                "dmarc-fail",
                "spf-fail",
                "link-mismatch",
                "link-lookalike",
                "link-ip",
                "link-shortener",
                "reply-to-mismatch",
                "pressure-wording",
            }.issubset(codes(report))
        )

    def test_real_notification_has_no_findings(self):
        report = phish.analyze_file(SAMPLES / "github_review_request.eml")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 0)
        self.assertEqual(report.verdict, "no strong signs of phishing")
        self.assertEqual(len(report.links), 2)

    def test_payment_request_with_macro_file_is_suspicious(self):
        report = phish.analyze_file(SAMPLES / "invoice_from_ceo.eml")
        self.assertEqual(report.verdict, "suspicious")
        self.assertEqual(codes(report), {"reply-to-mismatch", "attachment-macro", "pressure-wording"})
        self.assertEqual(report.attachments[0].filename, "Invoice_4471.docm")


class SenderTests(unittest.TestCase):
    def test_brand_in_display_name_from_another_domain(self):
        report = phish.analyze_message(make_message(sender='"Microsoft Account Team" <no-reply@mail-secure.example>'))
        self.assertIn("display-name-brand", codes(report))

    def test_brand_sending_from_its_own_domain_is_fine(self):
        report = phish.analyze_message(make_message(sender='"PayPal" <service@intl.paypal.com>'))
        self.assertEqual(report.findings, [])

    def test_person_called_chase_is_not_a_bank(self):
        report = phish.analyze_message(make_message(sender='"Chase Williams" <chase.w@example.org>'))
        self.assertNotIn("display-name-brand", codes(report))
        report = phish.analyze_message(make_message(sender='"Chase Bank Alerts" <alerts@example.org>'))
        self.assertIn("display-name-brand", codes(report))

    def test_display_name_showing_another_address(self):
        report = phish.analyze_message(make_message(sender='"ceo@bigcorp.example" <someone@elsewhere.example>'))
        self.assertIn("display-name-address", codes(report))

    def test_two_companies_under_a_rare_country_ending_are_different_domains(self):
        # ".com.kw" is a registry ending, so these are two registrations, not two hosts of one.
        report = phish.analyze_message(
            make_message(sender='"Accounts" <accounts@supplier.com.kw>', Reply_To="accounts@supp1ier-pay.com.kw")
        )
        self.assertIn("reply-to-mismatch", codes(report))
        same = phish.analyze_message(
            make_message(sender='"Accounts" <accounts@mail.supplier.com.kw>', Reply_To="billing@supplier.com.kw")
        )
        self.assertNotIn("reply-to-mismatch", codes(same))

    def test_missing_from_header(self):
        msg = make_message()
        del msg["From"]
        self.assertIn("from-missing", codes(phish.analyze_message(msg)))

    def test_return_path_on_another_domain_is_only_a_low_note(self):
        report = phish.analyze_message(make_message(Return_Path="<bounces@mailer.example.net>"))
        self.assertEqual(codes(report), {"return-path-mismatch"})
        self.assertEqual(report.verdict, "no strong signs of phishing")


class AuthenticationTests(unittest.TestCase):
    def test_only_the_top_results_header_is_trusted(self):
        msg = EmailMessage()
        msg["Authentication-Results"] = "mx.receiver.example; spf=fail; dkim=fail; dmarc=fail"
        msg["Authentication-Results"] = "forged.example; spf=pass; dkim=pass; dmarc=pass"
        msg["From"] = "a@example.org"
        msg.set_content("x")
        auth = phish.parse_authentication(msg)
        self.assertEqual((auth["spf"], auth["dkim"], auth["dmarc"]), ("fail", "fail", "fail"))
        self.assertEqual(auth["checked_by"], "mx.receiver.example")

    def test_one_passing_dkim_signature_is_enough(self):
        msg = make_message(auth="mx.test; dkim=fail header.d=list.example; dkim=pass header.d=example.org; spf=pass")
        self.assertEqual(phish.parse_authentication(msg)["dkim"], "pass")

    def test_received_spf_is_used_when_there_is_no_results_header(self):
        msg = make_message(auth=None, Received_SPF="softfail (domain does not designate 203.0.113.9)")
        report = phish.analyze_message(msg)
        self.assertEqual(report.authentication["spf"], "softfail")
        self.assertIn("spf-fail", codes(report))

    def test_no_results_at_all_is_reported_without_adding_to_the_score(self):
        report = phish.analyze_message(make_message(auth=None))
        self.assertEqual(codes(report), {"auth-missing"})
        self.assertEqual(report.score, 0)


class LinkTests(unittest.TestCase):
    def report_for(self, html):
        return phish.analyze_message(make_message(html=f"<html><body>{html}</body></html>"))

    def test_text_that_names_a_file_is_not_a_domain_mismatch(self):
        report = self.report_for('<a href="https://files.example.org/d/1">report.pdf</a>')
        self.assertEqual(report.findings, [])

    def test_same_site_different_subdomain_is_not_a_mismatch(self):
        report = self.report_for('<a href="https://click.example.org/t/abc">www.example.org</a>')
        self.assertEqual(report.findings, [])

    def test_at_sign_trick(self):
        report = self.report_for('<a href="https://www.paypal.com@evil.example/login">Sign in</a>')
        self.assertIn("link-userinfo", codes(report))
        self.assertEqual(report.links[0].host, "evil.example")

    def test_javascript_link(self):
        report = self.report_for('<a href="javascript:steal()">Open</a>')
        self.assertIn("link-scheme", codes(report))

    def test_safelinks_wrapper_is_unwrapped_before_checking(self):
        wrapped = (
            "https://eur01.safelinks.protection.outlook.com/?url=http%3A%2F%2F203.0.113.7%2Fpay&amp;data=05"
        )
        report = self.report_for(f'<a href="{wrapped}">Pay invoice</a>')
        self.assertIn("link-ip", codes(report))
        self.assertEqual(report.links[0].host, "203.0.113.7")

    def test_proofpoint_and_google_wrappers_are_unwrapped(self):
        self.assertEqual(
            phish.unwrap_url("https://urldefense.com/v3/__http://203.0.113.7/pay__;!!AbC!xyz$"),
            "http://203.0.113.7/pay",
        )
        self.assertEqual(
            phish.unwrap_url("https://www.google.com/url?q=http://evil.example/a&sa=D"), "http://evil.example/a"
        )
        self.assertEqual(phish.unwrap_url("https://example.org/?url=http://x.example"), "https://example.org/?url=http://x.example")

    def test_free_hosting_page_is_a_low_note_and_brand_on_it_is_high(self):
        report = self.report_for('<a href="https://team-notes.pages.dev/">Open</a>')
        self.assertEqual(codes(report), {"link-free-hosting"})
        self.assertEqual(report.verdict, "no strong signs of phishing")
        report = self.report_for('<a href="https://my-coinbase.vercel.app/">Open</a>')
        self.assertEqual(codes(report), {"link-free-hosting", "link-lookalike"})
        self.assertEqual(report.verdict, "suspicious")

    def test_punycode_port_and_risky_ending(self):
        report = self.report_for(
            '<a href="https://xn--pypal-4ve.example/">a</a>'
            '<a href="https://portal.example.org:8443/">b</a>'
            '<a href="https://free-prizes.top/">c</a>'
        )
        self.assertTrue({"link-punycode", "link-port", "link-tld"}.issubset(codes(report)))

    def test_form_inside_the_email(self):
        report = self.report_for('<form action="https://collect.example/x"><input name="password"></form>')
        self.assertIn("html-form", codes(report))

    def test_links_in_plain_text_are_found_and_mail_links_skipped(self):
        msg = make_message(text="See http://203.0.113.50/a. Or write to mailto:x@example.org")
        report = phish.analyze_message(msg)
        self.assertEqual([link.url for link in report.links], ["http://203.0.113.50/a"])
        self.assertIn("link-ip", codes(report))

    def test_script_and_style_content_is_not_treated_as_visible_text(self):
        report = self.report_for("<style>a{background:url(http://203.0.113.9/x.png)}</style><p>Hi</p>")
        self.assertEqual(report.links, [])


class AttachmentTests(unittest.TestCase):
    def report_for(self, filename):
        msg = make_message()
        msg.add_attachment(b"placeholder", maintype="application", subtype="octet-stream", filename=filename)
        return phish.analyze_message(msg)

    def test_attachment_kinds(self):
        expected = {
            "Invoice.pdf.exe": "attachment-double-extension",
            "setup.js": "attachment-executable",
            "Payroll.xlsm": "attachment-macro",
            "voicemail.html": "attachment-html",
            "scan.iso": "attachment-archive",
        }
        for filename, code in expected.items():
            with self.subTest(filename=filename):
                self.assertIn(code, codes(self.report_for(filename)))

    def test_ordinary_document_is_listed_but_not_flagged(self):
        report = self.report_for("minutes.pdf")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.attachments[0].size, len(b"placeholder"))


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(list(argv))
        return code, out.getvalue()

    def test_exit_code_and_text_report(self):
        code, text = self.run_cli("phish", str(SAMPLES / "paypal_account_limited.eml"))
        self.assertEqual(code, 1)
        self.assertIn("LIKELY PHISHING", text)
        code, text = self.run_cli("phish", str(SAMPLES / "github_review_request.eml"))
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, text = self.run_cli("phish", "--json", str(SAMPLES / "invoice_from_ceo.eml"))
        data = json.loads(text)
        self.assertEqual(code, 1)
        self.assertEqual(data["verdict"], "suspicious")
        self.assertEqual(data["attachments"][0]["filename"], "Invoice_4471.docm")

    def test_missing_file_is_an_error_not_a_crash(self):
        import contextlib

        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = self.run_cli("phish", "does-not-exist.eml")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
