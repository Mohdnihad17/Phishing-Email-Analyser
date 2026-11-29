import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from phishing_analyzer import analyze, analyze_eml  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def names(result):
    return {i["indicator"] for i in result["indicators"]}


class AnalyzerTests(unittest.TestCase):
    def test_phishing_sample_is_high_risk(self):
        r = analyze_eml(os.path.join(SAMPLES, "phishing_microsoft.eml"))
        self.assertEqual(r["level"], "HIGH")
        self.assertIn("Brand impersonation", names(r))
        self.assertIn("Failed email authentication", names(r))
        self.assertIn("Reply-To mismatch", names(r))

    def test_normal_email_is_low_risk(self):
        r = analyze_eml(os.path.join(SAMPLES, "legit_newsletter.eml"))
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["indicators"], [])

    def test_real_microsoft_sender_not_flagged(self):
        r = analyze(sender="Microsoft <no-reply@microsoft.com>",
                    subject="Your Microsoft account", body="Hello Nihad, welcome.")
        self.assertNotIn("Brand impersonation", names(r))

    def test_lookalike_domain(self):
        r = analyze(sender="PayPal <service@paypa1-secure.com>", subject="PayPal notice",
                    body="Hi", links=[("https://paypa1-secure.com/login", "")])
        self.assertIn("Lookalike link domain", names(r))

    def test_link_text_mismatch(self):
        r = analyze(sender="a@b.com", subject="Hi", body="Click",
                    links=[("http://evil-site.xyz/x", "https://www.google.com")])
        self.assertIn("Link text hides real address", names(r))

    def test_ip_link_and_shortener(self):
        r = analyze(sender="a@b.com", subject="Hi",
                    body="Go to http://192.168.1.5/login or https://bit.ly/abc")
        self.assertIn("Raw IP address link", names(r))
        self.assertIn("URL shortener", names(r))

    def test_dangerous_attachment(self):
        r = analyze(sender="a@b.com", subject="Invoice", body="See file",
                    attachments=["invoice.pdf.exe", "photo.png"])
        self.assertEqual(sum(1 for i in r["indicators"] if i["indicator"] == "Dangerous attachment"), 1)

    def test_generic_greeting_and_urgency(self):
        r = analyze(sender="a@b.com", subject="Urgent: action required",
                    body="Dear customer, verify your account immediately.")
        self.assertTrue({"Generic greeting", "Urgent language", "Asks for credentials"} <= names(r))


if __name__ == "__main__":
    unittest.main()
