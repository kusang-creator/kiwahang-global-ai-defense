import unittest

from app.security.engine_v1 import (
    analyze_engine,
    get_severity,
    get_confidence_level,
)


class TestEngineScoring(unittest.TestCase):

    def test_severity_boundaries(self):
        cases = [
            (80, "critical"),
            (50, "high"),
            (20, "medium"),
            (19, "low"),
            (0, "low"),
        ]

        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(get_severity(score), expected)

    def test_confidence_boundaries(self):
        cases = [
            (85, "high"),
            (65, "moderate"),
            (64, "low"),
            (1, "low"),
            (0, "none"),
        ]

        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(
                    get_confidence_level(score),
                    expected
                )

    def test_incident_context_increases_confidence(self):
        result = analyze_engine(
            "security_test",
            "UNION SELECT"
        )

        self.assertEqual(result["confidence_score"], 85)

        incident_result = analyze_engine(
            "security_alert",
            "SQL injection detected: UNION SELECT"
        )

        self.assertEqual(incident_result["confidence_score"], 95)

    def test_benign_and_incident_context_conflict(self):
        result = analyze_engine(
            "documentation",
            "This tutorial explains UNION SELECT, "
            "but suspicious attack activity was detected."
        )

        self.assertEqual(result["risk_score"], 80)
        self.assertEqual(result["confidence_score"], 80)
        self.assertEqual(result["confidence_level"], "moderate")


if __name__ == "__main__":
    unittest.main()
