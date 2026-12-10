import unittest
from pathlib import Path

from phishcheck.analyzer import analyze, lookalike_brand, registered_domain

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


class HelperTests(unittest.TestCase):
    def test_lookalike_digit_swap(self):
        self.assertEqual(lookalike_brand("paypa1-support.example"), "paypal")

    def test_lookalike_rn_for_m(self):
        self.assertEqual(lookalike_brand("rnicrosoft.example"), "microsoft")

    def test_real_brand_not_flagged(self):
        self.assertIsNone(lookalike_brand("paypal.com"))

    def test_unrelated_domain(self):
        self.assertIsNone(lookalike_brand("baruch.cuny.edu"))

    def test_registered_domain(self):
        self.assertEqual(registered_domain("mail.news.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(registered_domain("login.paypal.com"), "paypal.com")


class SampleTests(unittest.TestCase):
    def test_legit_is_safe(self):
        self.assertEqual(analyze(SAMPLES / "legit_newsletter.eml").verdict, "PROBABLY SAFE")

    def test_paypal_lookalike_is_phishing(self):
        r = analyze(SAMPLES / "paypal_lookalike.eml")
        self.assertEqual(r.verdict, "LIKELY PHISHING")
        checks = {f.check for f in r.findings}
        for expected in ("Lookalike domain", "Link text mismatch", "Reply-To mismatch",
                         "IP-address link", "Risky attachment"):
            self.assertIn(expected, checks)

    def test_invoice_double_extension(self):
        r = analyze(SAMPLES / "fake_invoice.eml")
        self.assertTrue(r.attachments[0].risky)
        self.assertNotEqual(r.verdict, "PROBABLY SAFE")


if __name__ == "__main__":
    unittest.main()
