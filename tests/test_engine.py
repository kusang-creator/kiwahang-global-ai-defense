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


    def test_normal_ping_is_not_command_injection(self):
        result = analyze_engine(
            "normal_command",
            "Please run ping -c 4 127.0.0.1"
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertNotIn(
            "command_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_command_injection_patterns_still_detected(self):
        for description in [
            "Malicious command detected: ; cat /etc/passwd",
            "Suspicious command detected: | whoami",
        ]:
            with self.subTest(description=description):
                result = analyze_engine("security_alert", description)
                self.assertIn(
                    "command_injection",
                    [item["threat"] for item in result["detected_threats"]]
                )


    def test_developer_configured_path_is_not_traversal(self):
        result = analyze_engine(
            "normal_text",
            "A developer configured ../../assets/images for the application."
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertNotIn(
            "directory_traversal",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_project_folder_path_is_not_traversal(self):
        result = analyze_engine(
            "normal_text",
            "My project folder contains ../../backup/data.txt"
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertNotIn(
            "directory_traversal",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_unauthorized_path_traversal_is_still_detected(self):
        result = analyze_engine(
            "security_alert",
            "Unauthorized access attempt using ../../config/secrets.json"
        )
        self.assertEqual(result["risk_score"], 60)
        self.assertIn(
            "directory_traversal",
            [item["threat"] for item in result["detected_threats"]]
        )





if __name__ == "__main__":
    unittest.main()
