import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.database import database
from app.database.init_db import initialize_database
from app.security.auth_store import (
    is_session_active,
    login_lock_remaining,
    record_login_attempt,
    register_session,
    revoke_session,
)


class AuthStoreTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"
        self.db_patch = patch.object(database, "DB_PATH", self.db_path)
        self.db_patch.start()
        initialize_database()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_registered_session_is_active(self):
        register_session("test-session", "admin", 9999999999)
        self.assertTrue(is_session_active("test-session", "admin"))

    def test_revoked_session_is_inactive(self):
        register_session("test-session", "admin", 9999999999)
        revoke_session("test-session")
        self.assertFalse(is_session_active("test-session", "admin"))

    def test_unknown_session_is_inactive(self):
        self.assertFalse(is_session_active("unknown-session", "admin"))

    def test_expired_session_is_inactive(self):
        register_session("expired-session", "admin", 1)
        self.assertFalse(is_session_active("expired-session", "admin"))

    def test_login_lock_starts_after_five_failures(self):
        for _ in range(4):
            record_login_attempt("test-client", False)

        self.assertEqual(login_lock_remaining("test-client"), 0)

        record_login_attempt("test-client", False)
        self.assertGreater(login_lock_remaining("test-client"), 0)

    def test_successful_login_clears_failed_attempts(self):
        for _ in range(5):
            record_login_attempt("test-client", False)

        record_login_attempt("test-client", True)
        self.assertEqual(login_lock_remaining("test-client"), 0)


if __name__ == "__main__":
    unittest.main()
