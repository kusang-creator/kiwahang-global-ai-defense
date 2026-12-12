import unittest

from app.security.engine_v2 import analyze_engine


class TestDetectionEngineV2(unittest.TestCase):

    def test_tutorial_does_not_hide_command_injection(self):
        result = analyze_engine(
            "documentation",
            "This tutorial shows ; cat /etc/passwd"
        )
        self.assertEqual(result["risk_score"], 70)
        self.assertIn(
            "command_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_project_folder_does_not_hide_sql_injection(self):
        result = analyze_engine(
            "normal_text",
            "Project folder contains UNION SELECT"
        )
        self.assertEqual(result["risk_score"], 80)
        self.assertIn(
            "sql_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_normal_sql_tutorial_is_not_detected(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains UNION SELECT syntax."
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["detected_threats"], [])

    def test_confirmed_xss_is_detected_in_tutorial_context(self):
        result = analyze_engine(
            "security_alert",
            "Tutorial example: confirmed malicious XSS attack using <script>alert(1)</script>"
        )
        self.assertEqual(result["risk_score"], 60)
        self.assertIn(
            "xss",
            [item["threat"] for item in result["detected_threats"]]
        )



    def test_unrelated_attack_context_does_not_trigger_tutorial_sql(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains UNION SELECT syntax. "
            "The report also mentions an unrelated attack."
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["detected_threats"], [])

    def test_structured_sql_injection_is_not_hidden_by_tutorial_context(self):
        result = analyze_engine(
            "web_request",
            "tutorial: UNION SELECT username,password FROM users"
        )
        self.assertEqual(result["risk_score"], 80)
        self.assertIn(
            "sql_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

if __name__ == "__main__":
    unittest.main()
