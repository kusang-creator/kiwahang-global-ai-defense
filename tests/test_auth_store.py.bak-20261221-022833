import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.database import database
from app.database.init_db import initialize_database
from app.security.auth_store import (
    is_session_active,
    cleanup_expired_sessions,
    hash_session_id,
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


class AtomicLoginReservationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "atomic_login.db"
        self.db_patch = patch.object(database, "DB_PATH", self.db_path)
        self.db_patch.start()
        initialize_database()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_fifth_reservation_allowed_and_sixth_locked(self):
        from app.security.auth_store import reserve_login_attempt

        for _ in range(5):
            reservation_id, lock_remaining = reserve_login_attempt("atomic-client")
            self.assertIsNotNone(reservation_id)
            self.assertEqual(lock_remaining, 0)

        reservation_id, lock_remaining = reserve_login_attempt("atomic-client")
        self.assertIsNone(reservation_id)
        self.assertGreater(lock_remaining, 0)

    def test_concurrent_reservations_never_exceed_limit(self):
        from concurrent.futures import ThreadPoolExecutor
        from app.security.auth_store import reserve_login_attempt

        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(
                executor.map(
                    lambda _: reserve_login_attempt("concurrent-client"),
                    range(10),
                )
            )

        self.assertEqual(sum(item[0] is not None for item in results), 5)
        self.assertEqual(sum(item[0] is None for item in results), 5)

    def test_successful_finalize_does_not_remove_other_reservations(self):
        from app.security.auth_store import (
            reserve_login_attempt,
            finalize_login_attempt,
        )

        first_id, _ = reserve_login_attempt("parallel-client")
        second_id, _ = reserve_login_attempt("parallel-client")

        finalize_login_attempt(first_id, "parallel-client", True)

        connection = database.get_connection()
        try:
            rows = connection.execute(
                """
                SELECT id, successful
                FROM login_attempts
                WHERE client_key = ?
                ORDER BY id
                """,
                ("parallel-client",),
            ).fetchall()
        finally:
            connection.close()

        states = {row["id"]: row["successful"] for row in rows}
        self.assertEqual(states[first_id], 1)
        self.assertEqual(states[second_id], 0)

    def test_failed_finalize_updates_only_its_reservation(self):
        from app.security.auth_store import (
            reserve_login_attempt,
            finalize_login_attempt,
        )

        first_id, _ = reserve_login_attempt("specific-client")
        second_id, _ = reserve_login_attempt("specific-client")

        finalize_login_attempt(first_id, "specific-client", False)

        connection = database.get_connection()
        try:
            rows = connection.execute(
                """
                SELECT id, successful
                FROM login_attempts
                WHERE client_key = ?
                """,
                ("specific-client",),
            ).fetchall()
        finally:
            connection.close()

        states = {row["id"]: row["successful"] for row in rows}
        self.assertEqual(states[first_id], 0)
        self.assertEqual(states[second_id], 0)

        finalize_login_attempt(second_id, "specific-client", True)

        connection = database.get_connection()
        try:
            result = connection.execute(
                "SELECT successful FROM login_attempts WHERE id = ?",
                (second_id,),
            ).fetchone()
        finally:
            connection.close()

        self.assertEqual(result["successful"], 1)

    def test_stale_pending_cleanup_preserves_other_records(self):
        from app.security.auth_store import reserve_login_attempt

        now = 2_000_000
        connection = database.get_connection()
        try:
            connection.executemany(
                """
                INSERT INTO login_attempts
                    (client_key, attempted_at, successful, status)
                VALUES (?, ?, ?, ?)
                """,
                [
                    ("cleanup-client", now - 901, 0, "pending"),
                    ("cleanup-client", now - 899, 0, "pending"),
                    ("cleanup-client", now - 901, 0, "failed"),
                    ("cleanup-client", now - 901, 1, "success"),
                    ("other-client", now - 901, 0, "pending"),
                ],
            )
            connection.commit()
        finally:
            connection.close()

        with patch("app.security.auth_store.time.time", return_value=now):
            reservation_id, lock_remaining = reserve_login_attempt("cleanup-client")

        self.assertIsNotNone(reservation_id)
        self.assertEqual(lock_remaining, 0)

        connection = database.get_connection()
        try:
            rows = connection.execute(
                """
                SELECT client_key, attempted_at, status
                FROM login_attempts
                ORDER BY id
                """
            ).fetchall()
        finally:
            connection.close()

        records = [(row["client_key"], row["attempted_at"], row["status"]) for row in rows]
        self.assertNotIn(("cleanup-client", now - 901, "pending"), records)
        self.assertIn(("cleanup-client", now - 899, "pending"), records)
        self.assertIn(("cleanup-client", now - 901, "failed"), records)
        self.assertIn(("cleanup-client", now - 901, "success"), records)
        self.assertIn(("other-client", now - 901, "pending"), records)
        self.assertIn(("cleanup-client", now, "pending"), records)

    def test_stale_pending_reservations_do_not_cause_lockout(self):
        from app.security.auth_store import reserve_login_attempt

        now = 2_000_000
        connection = database.get_connection()
        try:
            connection.executemany(
                """
                INSERT INTO login_attempts
                    (client_key, attempted_at, successful, status)
                VALUES (?, ?, 0, 'pending')
                """,
                [("stale-client", now - 901)] * 5,
            )
            connection.commit()
        finally:
            connection.close()

        with patch("app.security.auth_store.time.time", return_value=now):
            reservation_id, lock_remaining = reserve_login_attempt("stale-client")

        self.assertIsNotNone(reservation_id)
        self.assertEqual(lock_remaining, 0)

        connection = database.get_connection()
        try:
            rows = connection.execute(
                """
                SELECT status, attempted_at
                FROM login_attempts
                WHERE client_key = ?
                """,
                ("stale-client",),
            ).fetchall()
        finally:
            connection.close()

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "pending")
        self.assertEqual(rows[0]["attempted_at"], now)


class LoginAttemptMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "legacy.db"
        self.db_patch = patch.object(database, "DB_PATH", self.db_path)
        self.db_patch.start()

        connection = database.get_connection()
        try:
            connection.execute("""
                CREATE TABLE login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_key TEXT NOT NULL,
                    attempted_at INTEGER NOT NULL,
                    successful INTEGER NOT NULL DEFAULT 0
                )
            """)
            connection.execute("""
                INSERT INTO login_attempts
                    (client_key, attempted_at, successful)
                VALUES
                    ('client-a', 100, 1),
                    ('client-a', 101, 0),
                    ('client-b', 102, 1)
            """)
            connection.commit()
        finally:
            connection.close()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_legacy_records_are_migrated_and_migration_is_idempotent(self):
        initialize_database()

        connection = database.get_connection()
        try:
            rows = connection.execute("""
                SELECT client_key, successful, status
                FROM login_attempts
                ORDER BY id
            """).fetchall()

            self.assertEqual(
                [(row["successful"], row["status"]) for row in rows],
                [(1, "success"), (0, "failed"), (1, "success")],
            )

            connection.execute("""
                INSERT INTO login_attempts
                    (client_key, attempted_at, successful, status)
                VALUES ('client-pending', 103, 0, 'pending')
            """)
            connection.commit()

            initialize_database()
            pending_status = connection.execute(
                "SELECT status FROM login_attempts WHERE client_key = 'client-pending'"
            ).fetchone()["status"]
            self.assertEqual(pending_status, "pending")

            count = connection.execute(
                "SELECT COUNT(*) FROM login_attempts"
            ).fetchone()[0]
            self.assertEqual(count, 4)

            columns = [
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(login_attempts)"
                ).fetchall()
            ]

            self.assertEqual(columns.count("status"), 1)
        finally:
            connection.close()


class SessionCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "cleanup.db"
        self.db_patch = patch.object(database, "DB_PATH", self.db_path)
        self.db_patch.start()
        initialize_database()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_cleanup_removes_only_expired_and_old_revoked_sessions(self):
        now = 2_000_000_000
        retention = 100

        register_session("expired-session", "admin", now - 1)
        register_session("active-session", "admin", now + 100)
        register_session("old-revoked-session", "admin", now + 100)
        register_session("recent-revoked-session", "admin", now + 100)

        connection = database.get_connection()
        try:
            connection.execute(
                "UPDATE admin_sessions SET revoked_at = ? WHERE session_id_hash = ?",
                (now - 101, hash_session_id("old-revoked-session")),
            )
            connection.execute(
                "UPDATE admin_sessions SET revoked_at = ? WHERE session_id_hash = ?",
                (now - 50, hash_session_id("recent-revoked-session")),
            )
            connection.commit()
        finally:
            connection.close()

        deleted = cleanup_expired_sessions(
            now=now,
            revoked_retention_seconds=retention,
        )

        self.assertEqual(deleted, 2)
        self.assertTrue(is_session_active("active-session", "admin"))

        connection = database.get_connection()
        try:
            remaining = {
                row["session_id_hash"]
                for row in connection.execute(
                    "SELECT session_id_hash FROM admin_sessions"
                ).fetchall()
            }
        finally:
            connection.close()

        self.assertEqual(
            remaining,
            {
                hash_session_id("active-session"),
                hash_session_id("recent-revoked-session"),
            },
        )


    def test_expired_revoked_session_is_deleted_immediately(self):
        now = 2_000_000_000
        retention = 100

        register_session("expired-revoked-session", "admin", now - 1)

        connection = database.get_connection()
        try:
            connection.execute(
                "UPDATE admin_sessions SET revoked_at = ? WHERE session_id_hash = ?",
                (now - 10, hash_session_id("expired-revoked-session")),
            )
            connection.commit()
        finally:
            connection.close()

        deleted = cleanup_expired_sessions(
            now=now,
            revoked_retention_seconds=retention,
        )

        self.assertEqual(deleted, 1)
        self.assertFalse(
            is_session_active("expired-revoked-session", "admin")
        )

if __name__ == "__main__":
    unittest.main()
