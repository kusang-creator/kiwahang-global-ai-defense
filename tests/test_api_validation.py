import unittest
from pydantic import ValidationError

from app.main import SecurityEvent, InvestigationUpdate


class TestSecurityEventValidation(unittest.TestCase):
    def valid_event(self):
        return {
            "event_type": "security_alert",
            "description": "Suspicious activity detected",
        }

    def test_valid_event(self):
        event = SecurityEvent(**self.valid_event())
        self.assertEqual(event.source, "unknown")

    def test_required_text_is_trimmed(self):
        event = SecurityEvent(
            event_type="  security_alert  ",
            description="  Suspicious activity  ",
            source="  test  ",
        )
        self.assertEqual(event.event_type, "security_alert")
        self.assertEqual(event.description, "Suspicious activity")
        self.assertEqual(event.source, "test")

    def test_whitespace_only_required_text_is_rejected(self):
        for field in ("event_type", "description", "source"):
            data = self.valid_event()
            data[field] = "   "
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    SecurityEvent(**data)

    def test_event_type_max_length(self):
        data = self.valid_event()
        data["event_type"] = "a" * 101
        with self.assertRaises(ValidationError):
            SecurityEvent(**data)

    def test_description_max_length(self):
        data = self.valid_event()
        data["description"] = "a" * 5001
        with self.assertRaises(ValidationError):
            SecurityEvent(**data)

    def test_source_max_length(self):
        data = self.valid_event()
        data["source"] = "a" * 101
        with self.assertRaises(ValidationError):
            SecurityEvent(**data)


class TestInvestigationValidation(unittest.TestCase):
    def test_optional_blank_text_becomes_none(self):
        update = InvestigationUpdate(
            status="Investigating",
            note="   ",
            assigned_to=" ",
            summary="",
        )
        self.assertIsNone(update.note)
        self.assertIsNone(update.assigned_to)
        self.assertIsNone(update.summary)

    def test_optional_text_is_trimmed(self):
        update = InvestigationUpdate(
            status="Investigating",
            note="  Check logs  ",
            assigned_to="  Admin  ",
            summary="  Review incident  ",
        )
        self.assertEqual(update.note, "Check logs")
        self.assertEqual(update.assigned_to, "Admin")
        self.assertEqual(update.summary, "Review incident")

    def test_optional_text_length_limits(self):
        cases = [
            ("note", "a" * 501),
            ("assigned_to", "a" * 101),
            ("summary", "a" * 1001),
        ]
        for field, value in cases:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError):
                    InvestigationUpdate(
                        status="Investigating",
                        **{field: value},
                    )


    def test_omitted_fields_are_not_marked_as_provided(self):
        update = InvestigationUpdate(status="New")

        self.assertNotIn("assigned_to", update.__fields_set__)
        self.assertNotIn("summary", update.__fields_set__)

    def test_explicit_null_fields_are_marked_as_provided(self):
        update = InvestigationUpdate(
            status="New",
            assigned_to=None,
            summary=None,
        )

        self.assertIn("assigned_to", update.__fields_set__)
        self.assertIn("summary", update.__fields_set__)
        self.assertIsNone(update.assigned_to)
        self.assertIsNone(update.summary)

    def test_blank_fields_are_marked_as_provided(self):
        update = InvestigationUpdate(
            status="New",
            assigned_to=" ",
            summary="",
        )

        self.assertIn("assigned_to", update.__fields_set__)
        self.assertIn("summary", update.__fields_set__)
        self.assertIsNone(update.assigned_to)
        self.assertIsNone(update.summary)


if __name__ == "__main__":
    unittest.main()
