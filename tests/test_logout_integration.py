import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.database import database
from app.database.init_db import initialize_database
from app.main import app
from app.security.auth import (
    SESSION_COOKIE_NAME,
    create_session,
    get_session_payload,
)
from app.security.auth_store import is_session_active


class TestLogoutIntegration(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_logout.db"

        self.db_patch = patch.object(database, "DB_PATH", self.db_path)
        self.db_patch.start()

        initialize_database()
        app.dependency_overrides.clear()
        self.client = TestClient(app)

    def tearDown(self):
        app.dependency_overrides.clear()
        self.client.close()
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_logout_revokes_real_database_session(self):
        token, csrf_token = create_session()
        self.client.cookies.set(SESSION_COOKIE_NAME, token)

        payload = get_session_payload(
            type("RequestWithCookies", (), {
                "cookies": {SESSION_COOKIE_NAME: token}
            })()
        )

        self.assertTrue(
            is_session_active(payload["sid"], payload["sub"])
        )

        response = self.client.post(
            "/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(
            is_session_active(payload["sid"], payload["sub"])
        )

        self.client.cookies.set(SESSION_COOKIE_NAME, token)
        session_response = self.client.get("/auth/session")

        self.assertEqual(session_response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
