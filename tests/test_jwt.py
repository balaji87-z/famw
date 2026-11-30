import base64
import contextlib
import hashlib
import hmac
import io
import json
import tempfile
import unittest
from pathlib import Path

from famw import jwt
from famw.cli import main

NOW = 1795000000.0  # a fixed "current time" so the tests do not depend on today


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def token(header=None, payload=None, secret=None, digest=hashlib.sha256, signature=None):
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    payload = {} if payload is None else payload
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    signing = f"{head}.{body}"
    if signature is not None:
        return f"{signing}.{signature}"
    if secret is None:
        return signing + "."
    return f"{signing}.{b64(hmac.new(secret.encode(), signing.encode(), digest).digest())}"


def report(header=None, payload=None, secret=None, signature=None, **kwargs):
    kwargs.setdefault("now", NOW)
    return jwt.inspect(token(header, payload, secret, signature=signature), **kwargs)


def codes(report_):
    return {finding.code for finding in report_.findings}


def finding(report_, code):
    return next(item for item in report_.findings if item.code == code)


class ReadingTests(unittest.TestCase):
    def test_decodes_sections_that_left_their_padding_out(self):
        self.assertEqual(jwt.b64url_decode(b64(b"abcde")), b"abcde")
        self.assertEqual(jwt.b64url_decode(b64(b"abcde") + "="), b"abcde")

    def test_rejects_text_that_is_not_base64url(self):
        with self.assertRaises(ValueError):
            jwt.b64url_decode("not base64!")

    def test_needs_three_parts(self):
        with self.assertRaisesRegex(ValueError, "three parts"):
            jwt.split_token("eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ")

    def test_says_which_part_is_not_json(self):
        broken = f"{b64(b'not json')}.{b64(b'{}')}."
        with self.assertRaisesRegex(ValueError, "header"):
            jwt.split_token(broken)
        broken = f"{b64(b'{}')}.{b64(b'not json')}."
        with self.assertRaisesRegex(ValueError, "payload"):
            jwt.split_token(broken)

    def test_rejects_a_payload_that_is_not_an_object(self):
        with self.assertRaisesRegex(ValueError, "not a JSON object"):
            jwt.split_token(f"{b64(b'{}')}.{b64(b'[1,2]')}.")

    def test_finds_a_token_inside_surrounding_text(self):
        good = token(payload={"sub": "1"}, secret="x")
        self.assertEqual(jwt.find_token(f"Authorization: Bearer {good}\n"), good)
        self.assertEqual(jwt.find_token(f'  "access_token": "{good}",'), good)

    def test_reads_a_token_from_a_file(self):
        good = token(payload={"sub": "1"}, secret="x")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "token.txt"
            path.write_text(f"{good}\n", encoding="utf-8")
            self.assertEqual(jwt.load(str(path)), (good, str(path)))

    def test_an_empty_file_is_an_error_not_a_crash(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.txt"
            path.write_text("\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "no token found"):
                jwt.load(str(path))


class SignatureTests(unittest.TestCase):
    def test_unsigned_token_is_a_high_finding(self):
        found = report({"alg": "none", "typ": "JWT"}, {"exp": NOW + 60, "iss": "a", "aud": "b", "jti": "c"})
        self.assertIn("alg-none", codes(found))
        self.assertEqual(finding(found, "alg-none").severity, "high")

    def test_upper_case_none_counts_too(self):
        self.assertIn("alg-none", codes(report({"alg": "None"}, {})))

    def test_a_header_with_no_algorithm_is_flagged(self):
        self.assertIn("alg-missing", codes(report({"typ": "JWT"}, {})))

    def test_an_algorithm_with_no_signature_is_flagged(self):
        self.assertIn("signature-empty", codes(report({"alg": "HS256"}, {})))

    def test_a_guessable_secret_is_found(self):
        found = report(payload={"sub": "1"}, secret="password123")
        self.assertEqual(found.secret_found, "password123")
        self.assertTrue(found.signature_verified)
        self.assertEqual(finding(found, "weak-secret").severity, "high")

    def test_a_strong_secret_is_not_found(self):
        found = report(payload={"sub": "1"}, secret="c7dc1f3d9b0e4a6f8c2d5e7a1b3c9f4e")
        self.assertIsNone(found.secret_found)
        self.assertNotIn("weak-secret", codes(found))

    def test_the_supplied_secret_is_checked(self):
        good = token(payload={"sub": "1"}, secret="c7dc1f3d9b0e4a6f8c2d5e7a1b3c9f4e")
        matched = jwt.inspect(good, secret="c7dc1f3d9b0e4a6f8c2d5e7a1b3c9f4e", now=NOW)
        self.assertTrue(matched.signature_verified)
        self.assertIn("signature-valid", codes(matched))
        wrong = jwt.inspect(good, secret="something else", now=NOW)
        self.assertFalse(wrong.signature_verified)
        self.assertIn("signature-invalid", codes(wrong))

    def test_hs384_and_hs512_are_checked_too(self):
        for name, digest in (("HS384", hashlib.sha384), ("HS512", hashlib.sha512)):
            made = token({"alg": name}, {"sub": "1"}, secret="letmein", digest=digest)
            self.assertEqual(jwt.inspect(made, now=NOW).secret_found, "letmein", name)

    def test_a_changed_payload_no_longer_matches(self):
        original = token(payload={"role": "user"}, secret="secret")
        head, _, signature = original.split(".")
        tampered = f"{head}.{b64(json.dumps({'role': 'admin'}).encode())}.{signature}"
        self.assertIsNone(jwt.inspect(tampered, now=NOW).secret_found)

    def test_an_empty_wordlist_turns_guessing_off(self):
        found = jwt.inspect(token(payload={"sub": "1"}, secret="secret"), wordlist=[], now=NOW)
        self.assertIsNone(found.secret_found)

    def test_rsa_signatures_are_reported_as_unchecked(self):
        found = report({"alg": "RS256"}, {"sub": "1"}, signature="aaaa")
        self.assertIn("asymmetric", codes(found))
        self.assertIsNone(found.signature_verified)

    def test_an_unknown_algorithm_is_flagged(self):
        self.assertIn("alg-unknown", codes(report({"alg": "HS1"}, {"sub": "1"}, signature="aaaa")))


class HeaderTests(unittest.TestCase):
    def test_header_fields_that_choose_the_key_are_high(self):
        for name, value in (("jku", "https://evil.example/k"), ("x5u", "https://evil.example/c"), ("jwk", {"kty": "oct"}), ("x5c", ["MIIB"])):
            found = report({"alg": "HS256", name: value}, {"sub": "1"}, secret="x")
            self.assertEqual(finding(found, f"key-source-{name}").severity, "high", name)

    def test_a_key_id_that_tries_path_traversal_is_flagged(self):
        self.assertIn("kid-injection", codes(report({"alg": "HS256", "kid": "../../etc/passwd"}, {}, secret="x")))

    def test_a_key_id_that_tries_sql_is_flagged(self):
        self.assertIn("kid-injection", codes(report({"alg": "HS256", "kid": "a' UNION SELECT 'x"}, {}, secret="x")))

    def test_an_ordinary_key_id_is_not_flagged(self):
        self.assertNotIn("kid-injection", codes(report({"alg": "HS256", "kid": "auth-2026-11"}, {}, secret="x")))

    def test_critical_header_fields_are_reported(self):
        self.assertIn("crit", codes(report({"alg": "HS256", "crit": ["exp"]}, {}, secret="x")))


class LifetimeTests(unittest.TestCase):
    def test_a_token_with_no_expiry_is_high(self):
        found = report(payload={"sub": "1"}, secret="x")
        self.assertEqual(finding(found, "no-expiry").severity, "high")

    def test_an_expired_token_is_reported_with_how_long_ago(self):
        found = report(payload={"exp": NOW - 2 * 86400}, secret="x")
        self.assertIn("2 days ago", finding(found, "expired").title)

    def test_a_token_still_valid_is_not_called_expired(self):
        self.assertNotIn("expired", codes(report(payload={"exp": NOW + 600}, secret="x")))

    def test_a_long_lifetime_is_reported(self):
        week = report(payload={"iat": NOW, "exp": NOW + 7 * 86400}, secret="x")
        self.assertEqual(finding(week, "long-life").severity, "low")
        year = report(payload={"iat": NOW, "exp": NOW + 365 * 86400}, secret="x")
        self.assertEqual(finding(year, "long-life").severity, "medium")

    def test_a_short_lifetime_is_not_reported(self):
        self.assertNotIn("long-life", codes(report(payload={"iat": NOW, "exp": NOW + 900}, secret="x")))

    def test_a_token_issued_in_the_future_is_flagged(self):
        self.assertIn("issued-in-future", codes(report(payload={"iat": NOW + 3600, "exp": NOW + 7200}, secret="x")))

    def test_not_yet_valid_is_only_information(self):
        found = report(payload={"nbf": NOW + 3600, "exp": NOW + 7200}, secret="x")
        self.assertEqual(finding(found, "not-yet-valid").severity, "info")

    def test_a_time_claim_that_is_not_a_number_is_flagged(self):
        found = report(payload={"exp": "2026-11-28"}, secret="x")
        self.assertIn("time-not-number-exp", codes(found))


class PayloadTests(unittest.TestCase):
    def test_a_secret_in_the_payload_is_high(self):
        found = report(payload={"sub": "1", "password": "hunter2"}, secret="x")
        self.assertEqual(finding(found, "secret-in-payload").severity, "high")

    def test_a_secret_nested_deeper_is_found_with_its_path(self):
        found = report(payload={"user": {"profile": {"api_key": "k"}}}, secret="x")
        self.assertIn("user.profile.api_key", finding(found, "secret-in-payload").title)

    def test_ordinary_claims_are_not_called_secrets(self):
        found = report(payload={"sub": "1", "name": "Ada", "email": "a@b.example"}, secret="x")
        self.assertNotIn("secret-in-payload", codes(found))

    def test_missing_issuer_and_audience_are_reported_together(self):
        found = report(payload={"sub": "1"}, secret="x")
        self.assertIn("iss and no aud", finding(found, "no-audience").title)

    def test_a_named_issuer_and_audience_pass(self):
        found = report(payload={"iss": "a", "aud": "b", "jti": "c", "exp": NOW + 60}, secret="x")
        self.assertNotIn("no-audience", codes(found))
        self.assertNotIn("no-jti", codes(found))


class OutputTests(unittest.TestCase):
    def test_findings_are_ordered_worst_first(self):
        found = report({"alg": "none"}, {"password": "x"})
        severities = [item.severity for item in found.findings]
        self.assertEqual(severities, sorted(severities, key=lambda name: jwt.SEVERITY_ORDER[name]))
        self.assertEqual(found.worst, "high")

    def test_the_text_report_shows_times_in_words(self):
        text = jwt.render_text(report(payload={"exp": NOW + 60}, secret="x"))
        self.assertIn("2026-11-", text)
        self.assertIn("Findings", text)

    def test_json_output_names_the_worst_severity(self):
        data = report({"alg": "none"}, {}).to_dict()
        self.assertEqual(data["worst_severity"], "high")

    def test_a_token_with_nothing_wrong_says_so(self):
        found = report({"alg": "HS256", "kid": "auth-1"},
                       {"iss": "a", "aud": "b", "sub": "c", "jti": "d", "iat": NOW, "exp": NOW + 900},
                       secret="c7dc1f3d9b0e4a6f8c2d5e7a1b3c9f4e")
        self.assertEqual(found.findings, [])
        self.assertEqual(found.worst, "none")
        self.assertIn("none", jwt.render_text(found))


class CommandTests(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["jwt", *argv])
        return code, out.getvalue()

    def test_a_bad_token_exits_with_one(self):
        code, text = self.run_cli("samples/jwt/unsigned_admin.jwt")
        self.assertEqual(code, 1)
        self.assertIn("not signed", text)

    def test_a_well_formed_token_exits_with_zero(self):
        code, _ = self.run_cli("samples/jwt/well_formed_rs256.jwt")
        self.assertEqual(code, 0)

    def test_json_output_is_valid_json(self):
        _, text = self.run_cli("samples/jwt/weak_secret.jwt", "--json")
        self.assertEqual(json.loads(text)["secret_found"], "secret")

    def test_two_tokens_give_two_reports(self):
        _, text = self.run_cli("samples/jwt/weak_secret.jwt", "samples/jwt/unsigned_admin.jwt", "--json")
        self.assertEqual(len(json.loads(text)), 2)

    def test_no_crack_skips_guessing(self):
        _, text = self.run_cli("samples/jwt/weak_secret.jwt", "--no-crack", "--json")
        self.assertIsNone(json.loads(text)["secret_found"])

    def test_a_wordlist_file_is_used(self):
        made = token(payload={"sub": "1"}, secret="company-dev-key")
        with tempfile.TemporaryDirectory() as folder:
            words = Path(folder) / "words.txt"
            words.write_text("nope\ncompany-dev-key\n", encoding="utf-8")
            _, text = self.run_cli(made, "--wordlist", str(words), "--json")
        self.assertEqual(json.loads(text)["secret_found"], "company-dev-key")

    def test_opposite_options_are_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["jwt", "x.y.z", "--no-crack", "--wordlist", "/nowhere"]), 2)

    def test_a_malformed_token_exits_with_two(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["jwt", "not-a-token"]), 2)


if __name__ == "__main__":
    unittest.main()
