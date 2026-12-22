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
class TestAdminLoginValidation(unittest.TestCase):
    def test_valid_login_credentials(self):
        from app.main import AdminLogin

        login = AdminLogin(username="admin", password="secure-password")
        self.assertEqual(login.username, "admin")
        self.assertEqual(login.password, "secure-password")

    def test_username_is_trimmed(self):
        from app.main import AdminLogin

        login = AdminLogin(username="  admin  ", password="secure-password")
        self.assertEqual(login.username, "admin")

    def test_whitespace_only_username_is_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="   ", password="secure-password")

    def test_whitespace_only_password_is_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="admin", password="   ")

    def test_password_surrounding_spaces_are_preserved(self):
        from app.main import AdminLogin

        login = AdminLogin(username="admin", password="  secure-password  ")
        self.assertEqual(login.password, "  secure-password  ")

    def test_empty_username_is_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="", password="secure-password")

    def test_empty_password_is_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="admin", password="")

    def test_username_over_max_length_is_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="a" * 101, password="secure-password")

    def test_password_over_max_length_is_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="admin", password="a" * 201)

    def test_missing_required_fields_are_rejected(self):
        from app.main import AdminLogin

        with self.assertRaises(ValidationError):
            AdminLogin(username="admin")

        with self.assertRaises(ValidationError):
            AdminLogin(password="secure-password")
if __name__ == "__main__":
    unittest.main()


class TestStrictStringValidation(unittest.TestCase):
    def test_security_event_rejects_non_string_values(self):
        cases = [
            ("event_type", 123),
            ("event_type", True),
            ("description", 123),
            ("description", False),
            ("source", 123),
            ("source", True),
        ]

        for field, value in cases:
            with self.subTest(field=field, value=value):
                data = {
                    "event_type": "alert",
                    "description": "test",
                }
                data[field] = value

                with self.assertRaises(ValidationError):
                    SecurityEvent(**data)

    def test_investigation_rejects_non_string_optional_values(self):
        cases = [
            ("note", 123),
            ("note", True),
            ("assigned_to", 123),
            ("assigned_to", False),
            ("summary", 123),
            ("summary", True),
        ]

        for field, value in cases:
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValidationError):
                    InvestigationUpdate(
                        status="New",
                        **{field: value},
                    )

    def test_investigation_still_accepts_explicit_null(self):
        update = InvestigationUpdate(
            status="New",
            note=None,
            assigned_to=None,
            summary=None,
        )

        self.assertIsNone(update.note)
        self.assertIsNone(update.assigned_to)
        self.assertIsNone(update.summary)

    def test_admin_login_rejects_non_string_values(self):
        from app.main import AdminLogin

        cases = [
            ("username", 123, "secure-password"),
            ("username", True, "secure-password"),
            ("password", "admin", 123),
            ("password", "admin", False),
        ]

        for field, first, second in cases:
            with self.subTest(field=field):
                data = {"username": first, "password": second}

                with self.assertRaises(ValidationError):
                    AdminLogin(**data)
