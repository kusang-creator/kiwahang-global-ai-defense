import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.database import iocs
from app.security import ioc_correlation


class TestIOCCorrelation(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_correlation.db"

        self.patches = [
            patch("app.database.iocs.get_connection", side_effect=self.connect),
            patch(
                "app.security.ioc_correlation.get_connection",
                side_effect=self.connect,
            ),
        ]

        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

        self.addCleanup(self.temp_dir.cleanup)

        connection = self.connect()
        try:
            connection.execute("""
                CREATE TABLE threat_iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'manual',
                    confidence INTEGER,
                    first_seen TEXT,
                    last_seen TEXT,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    notes TEXT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(ioc_type, ioc_value)
                )
            """)
            connection.commit()
        finally:
            connection.close()

    def connect(self):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def test_extracts_all_four_ioc_types(self):
        text = (
            "Source 198.51.100.10 contacted bad.example "
            "https://evil.example/path and hash "
            + "a" * 64
        )

        found = ioc_correlation.extract_indicators(text)
        values = {
            (item["ioc_type"], item["ioc_value"])
            for item in found
        }

        self.assertIn(("ip", "198.51.100.10"), values)
        self.assertIn(("domain", "bad.example"), values)
        self.assertIn(("url", "https://evil.example/path"), values)
        self.assertIn(("hash", "a" * 64), values)

    def test_matches_active_iocs(self):
        iocs.add_ioc("ip", "198.51.100.10", confidence=90)
        iocs.add_ioc("domain", "bad.example", confidence=85)
        iocs.add_ioc("url", "https://evil.example/path", confidence=95)
        iocs.add_ioc("hash", "a" * 64, confidence=80)

        event = {
            "event_type": "suspicious_connection",
            "source": "198.51.100.10",
            "description": (
                "Visited bad.example and https://evil.example/path "
                "with file hash " + "a" * 64
            ),
        }

        result = ioc_correlation.correlate_event(event)

        self.assertEqual(result["match_count"], 4)
        self.assertEqual(len(result["matches"]), 4)

    def test_inactive_ioc_is_not_matched(self):
        item = iocs.add_ioc("ip", "198.51.100.20")
        iocs.set_ioc_active(item["id"], False)

        result = ioc_correlation.correlate_event({
            "event_type": "connection",
            "source": "198.51.100.20",
            "description": "Connection observed",
        })

        self.assertEqual(result["match_count"], 0)
        self.assertEqual(len(result["indicators_found"]), 1)

    def test_unlisted_indicator_is_not_matched(self):
        result = ioc_correlation.correlate_event({
            "event_type": "connection",
            "source": "198.51.100.30",
            "description": "Normal connection",
        })

        self.assertEqual(result["match_count"], 0)

    def test_empty_event_returns_empty_result(self):
        result = ioc_correlation.correlate_event({
            "event_type": "",
            "source": "",
            "description": "",
        })

        self.assertEqual(result["indicators_found"], [])
        self.assertEqual(result["matches"], [])
        self.assertEqual(result["match_count"], 0)

    def test_invalid_event_input_is_rejected(self):
        with self.assertRaises(TypeError):
            ioc_correlation.correlate_event("not an event")


if __name__ == "__main__":
    unittest.main()
