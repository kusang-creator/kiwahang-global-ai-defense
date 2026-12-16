import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.database import investigations


class TestInvestigationHistory(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_kiwahang.db"

        self.connection_patch = patch(
            "app.database.investigations.get_connection",
            side_effect=self.connect,
        )
        self.connection_patch.start()
        self.addCleanup(self.connection_patch.stop)
        self.addCleanup(self.temp_dir.cleanup)

        connection = self.connect()
        try:
            connection.executescript("""
                CREATE TABLE security_events (
                    id INTEGER PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    source TEXT,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'low',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE event_investigations (
                    event_id INTEGER PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT 'New',
                    assigned_to TEXT,
                    summary TEXT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE investigation_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id INTEGER NOT NULL,
                    old_status TEXT,
                    new_status TEXT NOT NULL,
                    note TEXT,
                    changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    field_name TEXT,
                    old_value TEXT,
                    new_value TEXT
                );

                INSERT INTO security_events
                    (id, event_type, source, description, severity)
                VALUES
                    (1, 'test_event', 'unittest', 'Test event', 'high');

                INSERT INTO event_investigations
                    (event_id, status, assigned_to, summary)
                VALUES
                    (1, 'New', 'Original Analyst', 'Original Summary');
            """)
            connection.commit()
        finally:
            connection.close()

    def connect(self):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def get_history(self):
        connection = self.connect()
        try:
            rows = connection.execute("""
                SELECT *
                FROM investigation_history
                WHERE event_id = 1
                ORDER BY id ASC
            """).fetchall()
            return [dict(row) for row in rows]
        finally:
            connection.close()

    def test_assigned_analyst_change_is_logged(self):
        result = investigations.update_investigation_status(
            1, "New", assigned_to="New Analyst"
        )

        self.assertEqual(result["assigned_to"], "New Analyst")

        history = self.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["field_name"], "assigned_to")
        self.assertEqual(history[0]["old_value"], "Original Analyst")
        self.assertEqual(history[0]["new_value"], "New Analyst")

    def test_summary_change_is_logged(self):
        result = investigations.update_investigation_status(
            1, "New", summary="Updated Summary"
        )

        self.assertEqual(result["summary"], "Updated Summary")

        history = self.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["field_name"], "summary")
        self.assertEqual(history[0]["old_value"], "Original Summary")
        self.assertEqual(history[0]["new_value"], "Updated Summary")

    def test_status_change_and_note_are_logged(self):
        investigations.update_investigation_status(
            1, "Investigating", note="Manual review started"
        )

        history = self.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["old_status"], "New")
        self.assertEqual(history[0]["new_status"], "Investigating")
        self.assertEqual(history[0]["note"], "Manual review started")
        self.assertEqual(history[0]["field_name"], "status")

    def test_note_without_status_change_is_logged(self):
        investigations.update_investigation_status(
            1, "New", note="Review note"
        )

        history = self.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["field_name"], "note")
        self.assertEqual(history[0]["note"], "Review note")

    def test_no_change_creates_no_history(self):
        investigations.update_investigation_status(1, "New")

        self.assertEqual(self.get_history(), [])

    def test_invalid_status_is_rejected(self):
        with self.assertRaises(ValueError):
            investigations.update_investigation_status(1, "Invalid")

        self.assertEqual(self.get_history(), [])

    def test_unknown_event_returns_none(self):
        result = investigations.update_investigation_status(
            999, "Investigating"
        )

        self.assertIsNone(result)
        self.assertEqual(self.get_history(), [])


    def test_assigned_analyst_can_be_cleared_and_logged(self):
        result = investigations.update_investigation_status(
            1,
            "New",
            assigned_to=None,
            assigned_to_provided=True,
        )

        self.assertIsNone(result["assigned_to"])

        history = self.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["field_name"], "assigned_to")
        self.assertEqual(history[0]["old_value"], "Original Analyst")
        self.assertIsNone(history[0]["new_value"])

    def test_summary_can_be_cleared_and_logged(self):
        result = investigations.update_investigation_status(
            1,
            "New",
            summary=None,
            summary_provided=True,
        )

        self.assertIsNone(result["summary"])

        history = self.get_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["field_name"], "summary")
        self.assertEqual(history[0]["old_value"], "Original Summary")
        self.assertIsNone(history[0]["new_value"])


    def test_failed_history_insert_rolls_back_all_changes(self):
        connection = self.connect()
        try:
            connection.execute("""
                CREATE TRIGGER reject_history_insert
                BEFORE INSERT ON investigation_history
                BEGIN
                    SELECT RAISE(ABORT, 'Simulated history failure');
                END;
            """)
            connection.commit()
        finally:
            connection.close()

        with self.assertRaises(sqlite3.IntegrityError):
            investigations.update_investigation_status(
                1,
                "Investigating",
                assigned_to="Changed Analyst",
            )

        connection = self.connect()
        try:
            row = connection.execute("""
                SELECT status, assigned_to, summary
                FROM event_investigations
                WHERE event_id = 1
            """).fetchone()

            self.assertEqual(row["status"], "New")
            self.assertEqual(row["assigned_to"], "Original Analyst")
            self.assertEqual(row["summary"], "Original Summary")
        finally:
            connection.close()

        self.assertEqual(self.get_history(), [])


if __name__ == "__main__":
    unittest.main()
