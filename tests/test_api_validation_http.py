import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.security.auth import require_csrf


class TestHTTPStrictValidation(unittest.TestCase):
    def setUp(self):
        app.dependency_overrides.clear()
        app.dependency_overrides[require_csrf] = lambda: "admin"
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        self.client.close()

    def test_login_rejects_non_string_username(self):
        with patch("app.main.reserve_login_attempt") as reserve:
            response = self.client.post(
                "/auth/login",
                json={"username": 123, "password": "valid-password"},
            )

        self.assertEqual(response.status_code, 422)
        reserve.assert_not_called()

    def test_event_endpoint_rejects_non_string_fields(self):
        payload = {
            "event_type": 123,
            "description": "Suspicious activity",
            "source": "test",
            "severity": "high",
        }

        with patch("app.main.log_event") as log_event:
            response = self.client.post("/events", json=payload)

        self.assertEqual(response.status_code, 422)
        log_event.assert_not_called()

    def test_investigation_endpoint_rejects_non_string_optional_fields(self):
        payload = {
            "status": "Investigating",
            "note": 123,
        }

        with patch("app.main.update_investigation_status") as update:
            response = self.client.patch(
                "/events/1/investigation",
                json=payload,
            )

        self.assertEqual(response.status_code, 422)
        update.assert_not_called()

    def test_investigation_endpoint_accepts_explicit_null_summary(self):
        with patch(
            "app.main.update_investigation_status",
            return_value={"status": "Investigating"},
        ) as update:
            response = self.client.patch(
                "/events/1/investigation",
                json={
                    "status": "Investigating",
                    "summary": None,
                },
            )

        self.assertEqual(response.status_code, 200)
        update.assert_called_once()
        self.assertTrue(
            update.call_args.kwargs["summary_provided"]
        )
        self.assertIsNone(update.call_args.kwargs["summary"])


if __name__ == "__main__":
    unittest.main()
