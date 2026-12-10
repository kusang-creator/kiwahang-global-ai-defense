import unittest

from app.security.engine_v1 import analyze_engine


class TestPhishingDetection(unittest.TestCase):

    def test_account_verification_phishing(self):
        result = analyze_engine(
            "phishing_alert",
            "Urgent: verify your account password immediately using this suspicious link"
        )
        self.assertIn(
            "phishing",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_credential_theft_phishing(self):
        result = analyze_engine(
            "phishing_alert",
            "Malicious email attempting to steal login credentials"
        )
        self.assertIn(
            "phishing",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_benign_phishing_documentation(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains how phishing attacks work."
        )
        self.assertEqual(result["risk_score"], 0)


if __name__ == "__main__":
    unittest.main()
