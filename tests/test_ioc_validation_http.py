import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.security.auth import require_csrf


class TestIOCStrictHTTPValidation(unittest.TestCase):
    def setUp(self):
        app.dependency_overrides.clear()
        app.dependency_overrides[require_csrf] = lambda: "test-admin"
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        self.client.close()

    def test_ioc_value_rejects_integer(self):
        with patch("app.security.ioc_api.add_ioc") as add:
            response = self.client.post(
                "/intelligence/iocs",
                json={
                    "ioc_type": "domain",
                    "ioc_value": 123,
                },
            )

        self.assertEqual(response.status_code, 422)
        add.assert_not_called()

    def test_source_rejects_boolean(self):
        with patch("app.security.ioc_api.add_ioc") as add:
            response = self.client.post(
                "/intelligence/iocs",
                json={
                    "ioc_type": "domain",
                    "ioc_value": "example-test.com",
                    "source": True,
                },
            )

        self.assertEqual(response.status_code, 422)
        add.assert_not_called()

    def test_notes_reject_integer(self):
        with patch("app.security.ioc_api.add_ioc") as add:
            response = self.client.post(
                "/intelligence/iocs",
                json={
                    "ioc_type": "domain",
                    "ioc_value": "example-test.com",
                    "notes": 123,
                },
            )

        self.assertEqual(response.status_code, 422)
        add.assert_not_called()

    def test_confidence_rejects_boolean(self):
        with patch("app.security.ioc_api.add_ioc") as add:
            response = self.client.post(
                "/intelligence/iocs",
                json={
                    "ioc_type": "domain",
                    "ioc_value": "example-test.com",
                    "confidence": True,
                },
            )

        self.assertEqual(response.status_code, 422)
        add.assert_not_called()


if __name__ == "__main__":
    unittest.main()
