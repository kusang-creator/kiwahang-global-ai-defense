import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.security.auth import SESSION_COOKIE_NAME


class TestSecurityHeaders(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def assert_common_security_headers(self, response):
        self.assertEqual(
            response.headers.get("X-Content-Type-Options"),
            "nosniff",
        )
        self.assertEqual(
            response.headers.get("X-Frame-Options"),
            "DENY",
        )
        self.assertEqual(
            response.headers.get("Referrer-Policy"),
            "strict-origin-when-cross-origin",
        )
        self.assertEqual(
            response.headers.get("Permissions-Policy"),
            "camera=(), microphone=(), geolocation=()",
        )

    def test_dashboard_has_security_headers_and_csp(self):
        # Unauthenticated dashboard access must be rejected.
        unauthenticated = self.client.get("/dashboard")
        self.assertEqual(unauthenticated.status_code, 401)

        # Use the real login endpoint to establish an authenticated session.
        with (
            patch("app.main.reserve_login_attempt", return_value=(123, 0)),
            patch("app.main.verify_admin_password", return_value=True),
            patch("app.main.finalize_login_attempt"),
        ):
            login = self.client.post(
                "/auth/login",
                json={"username": "admin", "password": "test-password"},
            )

        self.assertEqual(login.status_code, 200)
        self.assertIn(SESSION_COOKIE_NAME, self.client.cookies)

        try:
            response = self.client.get("/dashboard")
            self.assertEqual(response.status_code, 200)
            self.assert_common_security_headers(response)

            csp = response.headers.get("Content-Security-Policy")
            self.assertIsNotNone(csp)

            for directive in (
                "default-src 'self'",
                "script-src 'self'",
                "style-src 'self'",
                "img-src 'self' data:",
                "font-src 'self' data:",
                "connect-src 'self'",
                "object-src 'none'",
                "base-uri 'self'",
                "form-action 'self'",
                "frame-ancestors 'none'",
            ):
                with self.subTest(directive=directive):
                    self.assertIn(directive, csp)

            self.assertNotIn("'unsafe-inline'", csp)
            self.assertNotIn("'unsafe-eval'", csp)
        finally:
            csrf = login.json().get("csrf_token")
            if csrf:
                self.client.post(
                    "/auth/logout",
                    headers={"X-CSRF-Token": csrf},
                )

    def test_static_html_files_have_content_security_policy(self):
        for path in ("/static/index.html", "/static/index_v03_backup.html"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIsNotNone(response.headers.get("Content-Security-Policy"))

    def test_static_javascript_has_common_security_headers(self):
        response = self.client.get("/static/dashboard.js")

        self.assertEqual(response.status_code, 200)
        self.assert_common_security_headers(response)
        self.assertIn("javascript", response.headers.get("content-type", ""))

    def test_health_endpoint_has_common_security_headers(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assert_common_security_headers(response)
        self.assertEqual(response.json()["status"], "healthy")


if __name__ == "__main__":
    unittest.main()
