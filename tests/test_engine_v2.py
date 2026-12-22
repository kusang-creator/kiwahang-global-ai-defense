import unittest

from app.security.engine_v2 import analyze_engine


class TestDetectionEngineV2(unittest.TestCase):

    def test_tutorial_example_does_not_trigger_command_injection(self):
        result = analyze_engine(
            "documentation",
            "This tutorial shows ; cat /etc/passwd"
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertNotIn(
            "command_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_confirmed_attack_in_tutorial_remains_detected(self):
        result = analyze_engine(
            "documentation",
            "This tutorial describes a confirmed malicious command injection attack: ; cat /etc/passwd"
        )
        self.assertEqual(result["risk_score"], 70)
        self.assertIn(
            "command_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_example_command_does_not_trigger_command_injection(self):
        result = analyze_engine(
            "normal_text",
            "Example command: ; cat /etc/passwd"
        )
        self.assertEqual(result["risk_score"], 0)
        self.assertNotIn(
            "command_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_example_command_with_incident_context_is_detected(self):
        result = analyze_engine(
            "normal_text",
            "Example command: suspicious malicious attack detected: ; cat /etc/passwd"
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

    def test_multiple_threats_are_detected(self):
        result = analyze_engine(
            "security_alert",
            "SQL injection detected: UNION SELECT. "
            "Malicious XSS attack detected: <script>alert(1)</script>."
        )
        threats = [item["threat"] for item in result["detected_threats"]]

        self.assertIn("sql_injection", threats)
        self.assertIn("xss", threats)
        self.assertEqual(result["risk_score"], 100)

    def test_risk_score_never_exceeds_100(self):
        result = analyze_engine(
            "security_alert",
            "UNION SELECT. <script>alert(1)</script>. "
            "; cat /etc/passwd. ../../../../etc/passwd."
        )

        self.assertLessEqual(result["risk_score"], 100)

    def test_tutorial_sentence_does_not_hide_later_attack(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains UNION SELECT syntax. "
            "A suspicious SQL injection attack was detected: "
            "UNION SELECT username,password FROM users."
        )

        self.assertEqual(result["risk_score"], 80)
        self.assertIn(
            "sql_injection",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_detection_is_case_insensitive(self):
        result = analyze_engine(
            "security_alert",
            "UNION SELECT USERNAME, PASSWORD FROM USERS"
        )

        self.assertEqual(result["risk_score"], 80)
        self.assertIn(
            "sql_injection",
            [item["threat"] for item in result["detected_threats"]]
        )


    def test_directory_traversal_is_detected(self):
        result = analyze_engine(
            "security_alert",
            "Unauthorized directory traversal detected: ../../../../etc/passwd"
        )
        self.assertIn(
            "directory_traversal",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_credential_exposure_is_detected(self):
        result = analyze_engine(
            "security_alert",
            "Suspicious credential dump detected"
        )
        self.assertIn(
            "credential_exposure",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_phishing_is_detected(self):
        result = analyze_engine(
            "security_alert",
            "Suspicious email asks users to verify your account"
        )
        self.assertIn(
            "phishing",
            [item["threat"] for item in result["detected_threats"]]
        )


    def test_empty_input_returns_no_threats(self):
        result = analyze_engine("", "")

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["detected_threats"], [])

    def test_none_input_returns_no_threats(self):
        result = analyze_engine(None, None)

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["detected_threats"], [])


    def test_documentation_event_type_does_not_hide_xss(self):
        result = analyze_engine(
            "documentation",
            "Unexpected page content: <script>console.log(1)</script>"
        )

        self.assertIn(
            "xss",
            [item["threat"] for item in result["detected_threats"]]
        )


    def test_repeated_same_threat_is_not_duplicated(self):
        result = analyze_engine(
            "security_alert",
            "SQL injection attack detected: UNION SELECT. "
            "Another SQL injection attack detected: UNION SELECT."
        )
        threats = [item["threat"] for item in result["detected_threats"]]
        self.assertEqual(threats.count("sql_injection"), 1)
        self.assertEqual(result["risk_score"], 80)

    def test_identical_input_produces_identical_result(self):
        event_type = "security_alert"
        description = (
            "SQL injection attack detected: UNION SELECT. "
            "Malicious XSS attack detected: <script>alert(1)</script>."
        )
        first = analyze_engine(event_type, description)
        second = analyze_engine(event_type, description)
        self.assertEqual(first, second)

    def test_combined_confidence_matches_detected_threats(self):
        result = analyze_engine(
            "security_alert",
            "SQL injection attack detected: UNION SELECT. "
            "Phishing attack detected: verify your account."
        )
        scores = [
            item["confidence_score"]
            for item in result["detected_threats"]
        ]
        expected = round(sum(scores) / len(scores)) if scores else 0
        self.assertEqual(result["confidence_score"], expected)
        self.assertTrue(0 <= result["confidence_score"] <= 100)

    def test_benign_xss_tutorial_is_not_detected(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains <script>alert(1)</script>."
        )
        self.assertNotIn(
            "xss",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_benign_credential_documentation_is_not_detected(self):
        result = analyze_engine(
            "documentation",
            "This guide explains credential dump procedures."
        )
        self.assertNotIn(
            "credential_exposure",
            [item["threat"] for item in result["detected_threats"]]
        )

    def test_benign_phishing_documentation_is_not_detected(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains how attackers say verify your account "
            "to steal credentials."
        )
        self.assertNotIn(
            "phishing",
            [item["threat"] for item in result["detected_threats"]]
        )


if __name__ == "__main__":
    unittest.main()
