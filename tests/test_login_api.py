import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.security.auth import SESSION_COOKIE_NAME


class TestLoginAPI(unittest.TestCase):
    def setUp(self):
        app.dependency_overrides.clear()
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        self.client.close()

    def test_invalid_credentials_return_401(self):
        with patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", return_value=False), \
             patch("app.main.finalize_login_attempt") as mock_finalize:
            response = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "wrong-password"},
            )

        self.assertEqual(response.status_code, 401)
        mock_finalize.assert_called_once_with(123, "testclient", False)

    def test_locked_client_receives_429(self):
        with patch("app.main.reserve_login_attempt", return_value=(None, 120)):
            response = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "wrong-password"},
            )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "120")

    def test_successful_login_sets_session_cookie(self):
        with patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", return_value=True), \
             patch("app.main.finalize_login_attempt") as mock_finalize, \
             patch(
                 "app.main.create_session",
                 return_value=("test-session-token", "test-csrf-token"),
             ):

            response = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "correct-password"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["authenticated"])
        self.assertEqual(response.json()["csrf_token"], "test-csrf-token")

        cookie = response.headers.get("set-cookie", "").lower()
        self.assertIn(SESSION_COOKIE_NAME.lower(), cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)

        mock_finalize.assert_called_once_with(123, "testclient", True)


    def test_session_creation_failure_marks_login_attempt_failed(self):
        with patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", return_value=True), \
             patch("app.main.finalize_login_attempt") as mock_finalize, \
             patch("app.main.create_session", side_effect=RuntimeError("session store unavailable")):
            with self.assertRaisesRegex(RuntimeError, "session store unavailable"):
                self.client.post(
                    "/auth/login",
                    json={"username": "admin", "password": "correct-password"},
                )

        mock_finalize.assert_called_once_with(123, "testclient", False)

    def test_secure_cookie_flag_when_enabled(self):
        with patch("app.main.COOKIE_SECURE", True), \
             patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", return_value=True), \
             patch("app.main.finalize_login_attempt"), \
             patch(
                 "app.main.create_session",
                 return_value=("test-session-token", "test-csrf-token"),
             ):
            response = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "correct-password"},
            )

        self.assertEqual(response.status_code, 200)
        cookie = response.headers.get("set-cookie", "").lower()
        self.assertIn("secure", cookie)


    def test_password_verification_exception_marks_attempt_failed(self):
        with patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", side_effect=RuntimeError("verification failed")), \
             patch("app.main.finalize_login_attempt") as mock_finalize:
            with self.assertRaisesRegex(RuntimeError, "verification failed"):
                self.client.post(
                    "/auth/login",
                    json={"username": "admin", "password": "correct-password"},
                )

        mock_finalize.assert_called_once_with(123, "testclient", False)

    def test_password_error_is_preserved_if_finalize_also_fails(self):
        with patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", side_effect=RuntimeError("verification failed")), \
             patch("app.main.finalize_login_attempt", side_effect=RuntimeError("database unavailable")) as mock_finalize:
            with self.assertRaisesRegex(RuntimeError, "verification failed"):
                self.client.post(
                    "/auth/login",
                    json={"username": "admin", "password": "correct-password"},
                )

        mock_finalize.assert_called_once_with(123, "testclient", False)

    def test_login_finalize_failure_revokes_created_session(self):
        with patch("app.main.reserve_login_attempt", return_value=(123, 0)), \
             patch("app.main.verify_admin_password", return_value=True), \
             patch("app.main.create_session", return_value=("test-session-token", "test-csrf-token")), \
             patch("app.main.finalize_login_attempt", side_effect=RuntimeError("finalize failed")) as mock_finalize, \
             patch("app.main.revoke_created_session") as mock_revoke:
            with self.assertRaisesRegex(RuntimeError, "finalize failed"):
                self.client.post(
                    "/auth/login",
                    json={"username": "admin", "password": "correct-password"},
                )

        mock_finalize.assert_called_once_with(123, "testclient", True)
        mock_revoke.assert_called_once_with("test-session-token")

    def test_finalize_error_is_preserved_if_session_revoke_also_fails(self):
        with (
            patch("app.main.reserve_login_attempt", return_value=(123, 0)),
            patch("app.main.verify_admin_password", return_value=True),
            patch("app.main.create_session", return_value=("test-session-token", "test-csrf-token")),
            patch("app.main.finalize_login_attempt", side_effect=RuntimeError("finalize failed")),
            patch("app.main.revoke_created_session", side_effect=RuntimeError("revoke failed")) as mock_revoke,
        ):
            with self.assertRaisesRegex(RuntimeError, "finalize failed"):
                self.client.post(
                    "/auth/login",
                    json={"username": "admin", "password": "correct-password"},
                )
        mock_revoke.assert_called_once_with("test-session-token")

    def test_logout_revokes_session_and_clears_cookie(self):
        self.client.cookies.set(SESSION_COOKIE_NAME, "test-session-token")

        with patch(
            "app.security.auth.get_session_payload",
            return_value={"sub": "admin", "csrf": "test-csrf-token", "sid": "test-session-id"},
        ), patch("app.main.revoke_current_session") as mock_revoke:
            response = self.client.post(
                "/auth/logout",
                headers={"X-CSRF-Token": "test-csrf-token"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["authenticated"])
        mock_revoke.assert_called_once()

        cookie = response.headers.get("set-cookie", "").lower()
        self.assertIn(SESSION_COOKIE_NAME.lower(), cookie)
        self.assertIn("max-age=0", cookie)

    def test_logout_without_csrf_token_is_rejected(self):
        self.client.cookies.set(
            SESSION_COOKIE_NAME,
            "test-session-token",
        )

        with patch(
            "app.security.auth.get_session_payload",
            return_value={
                "sub": "admin",
                "csrf": "test-csrf-token",
                "sid": "test-session-id",
            },
        ), patch(
            "app.main.revoke_current_session"
        ) as mock_revoke:
            response = self.client.post("/auth/logout")

        self.assertEqual(response.status_code, 403)
        mock_revoke.assert_not_called()
if __name__ == "__main__":
    unittest.main()
