import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.security.auth import require_auth


class TestIOCCorrelationAPI(unittest.TestCase):

    def setUp(self):
        app.dependency_overrides.clear()
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def enable_auth(self):
        app.dependency_overrides[require_auth] = lambda: "test-admin"

    def test_ioc_matches_requires_authentication(self):
        response = self.client.get("/events/1/ioc-matches")
        self.assertEqual(response.status_code, 401)

    @patch("app.main.get_event_by_id")
    def test_missing_event_returns_404(self, mock_get_event):
        self.enable_auth()
        mock_get_event.return_value = None

        response = self.client.get("/events/999/ioc-matches")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json()["detail"],
            "Security event not found",
        )

    @patch("app.main.correlate_event")
    @patch("app.main.get_event_by_id")
    def test_authenticated_user_can_get_ioc_matches(
        self, mock_get_event, mock_correlate
    ):
        self.enable_auth()

        mock_get_event.return_value = {
            "id": 1,
            "event_type": "suspicious_activity",
            "source": "192.0.2.10",
            "description": "Connection to bad.example",
        }

        mock_correlate.return_value = {
            "indicators_found": [
                {"ioc_type": "ip", "ioc_value": "192.0.2.10"}
            ],
            "matches": [
                {
                    "id": 5,
                    "ioc_type": "ip",
                    "ioc_value": "192.0.2.10",
                    "source": "manual",
                    "confidence": 90,
                    "is_active": 1,
                }
            ],
            "match_count": 1,
        }

        response = self.client.get("/events/1/ioc-matches")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["event_id"], 1)
        self.assertEqual(response.json()["match_count"], 1)
        mock_correlate.assert_called_once_with(mock_get_event.return_value)


if __name__ == "__main__":
    unittest.main()
