import unittest

from app.security.engine_v1 import analyze_engine


class TestThreatDetectionEngine(unittest.TestCase):

    def test_sql_injection(self):
        result = analyze_engine(
            "security_alert",
            "SQL injection detected: UNION SELECT"
        )
        self.assertEqual(result["risk_score"], 80)
        self.assertEqual(result["severity"], "critical")

    def test_benign_documentation(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains UNION SELECT syntax."
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["detected_threats"], [])

    def test_multiple_threats(self):
        result = analyze_engine(
            "security_alert",
            "Malicious attack detected: UNION SELECT and <script>"
        )
        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(len(result["detected_threats"]), 2)

    def test_xss(self):
        result = analyze_engine(
            "security_alert",
            "Suspicious activity detected: <script>"
        )
        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["severity"], "high")

    def test_directory_traversal(self):
        result = analyze_engine(
            "security_alert",
            "Suspicious activity detected: ../../"
        )
        self.assertEqual(result["risk_score"], 60)

    def test_credential_exposure(self):
        result = analyze_engine(
            "security_alert",
            "Unauthorized credential dump detected"
        )
        self.assertEqual(result["risk_score"], 70)

    def test_command_injection(self):
        result = analyze_engine(
            "security_alert",
            "Malicious command detected: ; cat /etc/passwd"
        )
        self.assertEqual(result["risk_score"], 70)


if __name__ == "__main__":
    unittest.main()
