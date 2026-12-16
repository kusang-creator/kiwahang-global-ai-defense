import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.database import iocs
from app.main import app
from app.security.auth import require_auth


class TestIOCCorrelationIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "integration.db"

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

        app.dependency_overrides.clear()
        app.dependency_overrides[require_auth] = lambda: "test-admin"
        self.addCleanup(app.dependency_overrides.clear)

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

        self.client = TestClient(app)

    def connect(self):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    @patch("app.main.get_event_by_id")
    def test_real_ioc_match_through_api(self, mock_get_event):
        iocs.add_ioc("domain", "bad.example", confidence=95)

        mock_get_event.return_value = {
            "id": 1,
            "event_type": "suspicious_activity",
            "source": "unknown",
            "description": "Connection to bad.example detected",
        }

        response = self.client.get("/events/1/ioc-matches")

        self.assertEqual(response.status_code, 200)

        result = response.json()
        self.assertEqual(result["event_id"], 1)
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["matches"][0]["ioc_type"], "domain")
        self.assertEqual(result["matches"][0]["ioc_value"], "bad.example")
        self.assertEqual(result["matches"][0]["confidence"], 95)


    @patch("app.main.get_event_by_id")
    def test_real_ipv6_ioc_match_through_api(self, mock_get_event):
        iocs.add_ioc("ip", "2001:db8::1", confidence=90)

        mock_get_event.return_value = {
            "id": 2,
            "event_type": "suspicious_connection",
            "source": "2001:db8::1",
            "description": "IPv6 connection detected",
        }

        response = self.client.get("/events/2/ioc-matches")

        self.assertEqual(response.status_code, 200)

        result = response.json()
        self.assertEqual(result["event_id"], 2)
        self.assertEqual(result["match_count"], 1)
        self.assertEqual(result["matches"][0]["ioc_type"], "ip")
        self.assertEqual(result["matches"][0]["ioc_value"], "2001:db8::1")
        self.assertEqual(result["matches"][0]["confidence"], 90)


if __name__ == "__main__":
    unittest.main()
