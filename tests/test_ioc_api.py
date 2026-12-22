import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.security.auth import require_auth, require_csrf


class TestIOCAPI(unittest.TestCase):

    def setUp(self):
        app.dependency_overrides.clear()
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()

    def enable_auth(self):
        app.dependency_overrides[require_auth] = lambda: "test-admin"
        app.dependency_overrides[require_csrf] = lambda: "test-admin"

    def test_list_iocs_requires_authentication(self):
        response = self.client.get("/intelligence/iocs")
        self.assertEqual(response.status_code, 401)

    def test_create_ioc_requires_authentication(self):
        response = self.client.post(
            "/intelligence/iocs",
            json={
                "ioc_type": "domain",
                "ioc_value": "example-test.com",
            },
        )
        self.assertEqual(response.status_code, 401)

    @patch("app.security.ioc_api.add_ioc")
    def test_authenticated_user_can_create_ioc(self, mock_add):
        self.enable_auth()
        mock_add.return_value = {
            "id": 1,
            "ioc_type": "domain",
            "ioc_value": "example-test.com",
            "is_active": 1,
        }

        response = self.client.post(
            "/intelligence/iocs",
            json={
                "ioc_type": "domain",
                "ioc_value": "example-test.com",
                "source": "manual",
                "confidence": 80,
            },
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(
            response.json()["ioc"]["ioc_value"],
            "example-test.com",
        )
        mock_add.assert_called_once()

    @patch("app.security.ioc_api.list_iocs")
    def test_authenticated_user_can_list_iocs(self, mock_list):
        self.enable_auth()
        mock_list.return_value = [
            {
                "id": 1,
                "ioc_type": "domain",
                "ioc_value": "example-test.com",
                "is_active": 1,
            }
        ]

        response = self.client.get("/intelligence/iocs")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        mock_list.assert_called_once()

    @patch("app.security.ioc_api.get_ioc")
    def test_authenticated_user_can_get_ioc(self, mock_get):
        self.enable_auth()
        mock_get.return_value = {
            "id": 1,
            "ioc_type": "domain",
            "ioc_value": "example-test.com",
            "is_active": 1,
        }

        response = self.client.get("/intelligence/iocs/1")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["ioc"]["id"], 1)

    @patch("app.security.ioc_api.set_ioc_active")
    def test_authenticated_user_can_update_ioc_status(self, mock_update):
        self.enable_auth()
        mock_update.return_value = {
            "id": 1,
            "ioc_type": "domain",
            "ioc_value": "example-test.com",
            "is_active": 0,
        }

        response = self.client.patch(
            "/intelligence/iocs/1/status",
            json={"is_active": False},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["ioc"]["is_active"], 0)
        mock_update.assert_called_once_with(1, False)



    @patch("app.security.ioc_api.add_ioc")
    @patch("app.security.auth.get_session_payload")
    def test_create_ioc_without_csrf_token_is_rejected(
        self, mock_session, mock_add
    ):
        mock_session.return_value = {
            "sub": "test-admin",
            "csrf": "correct-csrf-token",
            "sid": "test-session-id",
        }
        self.client.cookies.set("kiwahang_session", "test-session-token")

        response = self.client.post(
            "/intelligence/iocs",
            json={
                "ioc_type": "domain",
                "ioc_value": "example-test.com",
            },
        )

        self.assertEqual(response.status_code, 403)
        mock_add.assert_not_called()

    @patch("app.security.ioc_api.set_ioc_active")
    @patch("app.security.auth.get_session_payload")
    def test_update_ioc_with_invalid_csrf_token_is_rejected(
        self, mock_session, mock_update
    ):
        mock_session.return_value = {
            "sub": "test-admin",
            "csrf": "correct-csrf-token",
            "sid": "test-session-id",
        }
        self.client.cookies.set("kiwahang_session", "test-session-token")

        response = self.client.patch(
            "/intelligence/iocs/1/status",
            headers={"X-CSRF-Token": "wrong-csrf-token"},
            json={"is_active": False},
        )

        self.assertEqual(response.status_code, 403)
        mock_update.assert_not_called()


    @patch("app.security.ioc_api.list_iocs")
    def test_list_iocs_database_error_returns_500_without_details(self, mock_list):
        self.enable_auth()
        mock_list.side_effect = RuntimeError(
            "database failure: /private/path/kiwahang.db"
        )
        client = TestClient(app, raise_server_exceptions=False)

        response = client.get("/intelligence/iocs")

        self.assertEqual(response.status_code, 500)
        self.assertNotIn("/private/path/kiwahang.db", response.text)

    @patch("app.security.ioc_api.get_ioc")
    def test_get_ioc_database_error_returns_500_without_details(self, mock_get):
        self.enable_auth()
        mock_get.side_effect = RuntimeError(
            "database failure: /private/path/kiwahang.db"
        )
        client = TestClient(app, raise_server_exceptions=False)

        response = client.get("/intelligence/iocs/1")

        self.assertEqual(response.status_code, 500)
        self.assertNotIn("/private/path/kiwahang.db", response.text)

    @patch("app.security.ioc_api.add_ioc")
    def test_create_ioc_database_error_returns_500_without_details(self, mock_add):
        self.enable_auth()
        mock_add.side_effect = RuntimeError(
            "database failure: /private/path/kiwahang.db"
        )
        client = TestClient(app, raise_server_exceptions=False)

        response = client.post(
            "/intelligence/iocs",
            json={
                "ioc_type": "domain",
                "ioc_value": "example-test.com",
            },
        )

        self.assertEqual(response.status_code, 500)
        self.assertNotIn("/private/path/kiwahang.db", response.text)

    @patch("app.security.ioc_api.set_ioc_active")
    def test_update_ioc_database_error_returns_500_without_details(self, mock_update):
        self.enable_auth()
        mock_update.side_effect = RuntimeError(
            "database failure: /private/path/kiwahang.db"
        )
        client = TestClient(app, raise_server_exceptions=False)

        response = client.patch(
            "/intelligence/iocs/1/status",
            json={"is_active": False},
        )

        self.assertEqual(response.status_code, 500)
        self.assertNotIn("/private/path/kiwahang.db", response.text)

if __name__ == "__main__":
    unittest.main()
