import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.database import iocs


class TestIOCManagement(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_iocs.db"

        self.connection_patch = patch(
            "app.database.iocs.get_connection",
            side_effect=self.connect,
        )
        self.connection_patch.start()

        self.addCleanup(self.connection_patch.stop)
        self.addCleanup(self.temp_dir.cleanup)

        connection = self.connect()
        try:
            connection.execute("""
                CREATE TABLE threat_iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'manual' CHECK(source != 'blocked'),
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

    def test_all_ioc_types_can_be_added(self):
        cases = [
            ("ip", "198.51.100.10"),
            ("domain", "Example.COM"),
            ("url", "https://example.com/test"),
            ("hash", "a" * 64),
        ]

        for ioc_type, value in cases:
            with self.subTest(ioc_type=ioc_type):
                item = iocs.add_ioc(ioc_type, value)
                self.assertIsNotNone(item["id"])
                self.assertEqual(item["ioc_type"], ioc_type)

    def test_ioc_normalization(self):
        self.assertEqual(
            iocs.normalize_ioc("domain", "Example.COM"),
            "example.com",
        )

        self.assertEqual(
            iocs.normalize_ioc("hash", "A" * 64),
            "a" * 64,
        )

    def test_invalid_ioc_is_rejected(self):
        cases = [
            ("ip", "999.999.999.999"),
            ("domain", "invalid_domain"),
            ("url", "ftp://example.com"),
            ("hash", "not-a-valid-hash"),
            ("unknown", "example.com"),
        ]

        for ioc_type, value in cases:
            with self.subTest(ioc_type=ioc_type):
                with self.assertRaises(ValueError):
                    iocs.add_ioc(ioc_type, value)

    def test_url_hostname_validation(self):
        invalid_urls = [
            "https://exa mple.com",
            "https://-bad.example",
        ]

        for url in invalid_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    iocs.normalize_ioc("url", url)

        self.assertEqual(
            iocs.normalize_ioc("url", "https://example.com/path"),
            "https://example.com/path",
        )

    def test_non_duplicate_constraint_violation_is_not_ignored(self):
        with self.assertRaises(sqlite3.IntegrityError):
            iocs.add_ioc("domain", "blocked-example.com", source="blocked")

    def test_ignored_insert_without_existing_row_raises_clear_error(self):
        connection = self.connect()
        try:
            connection.execute("""
                CREATE TRIGGER ignore_selected_ioc_insert
                BEFORE INSERT ON threat_iocs
                WHEN NEW.source = 'silent-ignore'
                BEGIN
                    SELECT RAISE(IGNORE);
                END
            """)
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(RuntimeError, "IOC insert was ignored"):
            iocs.add_ioc(
                "domain", "ignored-example.com", source="silent-ignore"
            )

    def test_duplicate_ioc_is_prevented(self):
        first = iocs.add_ioc("ip", "198.51.100.20")
        second = iocs.add_ioc("ip", "198.51.100.20")

        self.assertEqual(first["id"], second["id"])

        items = iocs.list_iocs(active_only=False)
        self.assertEqual(len(items), 1)

    def test_duplicate_ioc_preserves_original_metadata(self):
        first = iocs.add_ioc(
            "domain",
            "duplicate.example",
            source="original-feed",
            confidence=70,
            notes="Original metadata",
        )

        second = iocs.add_ioc(
            "domain",
            "duplicate.example",
            source="new-feed",
            confidence=95,
            notes="Updated metadata",
        )

        self.assertEqual(first["id"], second["id"])
        self.assertEqual(second["source"], "original-feed")
        self.assertEqual(second["confidence"], 70)
        self.assertEqual(second["notes"], "Original metadata")

        items = iocs.list_iocs(active_only=False)
        self.assertEqual(len(items), 1)

    def test_get_existing_ioc(self):
        item = iocs.add_ioc("domain", "example.com")

        result = iocs.get_ioc(item["id"])

        self.assertEqual(result["ioc_value"], "example.com")

    def test_unknown_ioc_returns_none(self):
        self.assertIsNone(iocs.get_ioc(999))

    def test_ioc_can_be_deactivated_and_activated(self):
        item = iocs.add_ioc("ip", "198.51.100.30")

        inactive = iocs.set_ioc_active(item["id"], False)
        self.assertEqual(inactive["is_active"], 0)

        active = iocs.set_ioc_active(item["id"], True)
        self.assertEqual(active["is_active"], 1)

    def test_unknown_ioc_cannot_be_updated(self):
        result = iocs.set_ioc_active(999, False)
        self.assertIsNone(result)

    def test_invalid_confidence_is_rejected(self):
        for confidence in (-1, 101, True, "80"):
            with self.subTest(confidence=confidence):
                with self.assertRaises(ValueError):
                    iocs.add_ioc(
                        "ip",
                        "198.51.100.40",
                        confidence=confidence,
                    )

    def test_invalid_limit_is_rejected(self):
        for limit in (0, 501, True, "100"):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    iocs.list_iocs(limit=limit)

    def test_active_filter(self):
        first = iocs.add_ioc("ip", "198.51.100.50")
        iocs.add_ioc("ip", "198.51.100.51")

        iocs.set_ioc_active(first["id"], False)

        active = iocs.list_iocs(active_only=True)
        all_items = iocs.list_iocs(active_only=False)

        self.assertEqual(len(active), 1)
        self.assertEqual(len(all_items), 2)



    def test_ip_normalization_edge_cases(self):
        self.assertEqual(
            iocs.normalize_ioc("ip", "2001:0DB8:0000:0000:0000:0000:0000:0001"),
            "2001:db8::1",
        )
        self.assertEqual(
            iocs.normalize_ioc("ip", "192.0.2.10"),
            "192.0.2.10",
        )

        invalid_ips = [
            "192.0.2.999",
            "2001:db8::gg",
            "fe80::1%eth0",
            "192.0.2.1/24",
            "",
        ]

        for value in invalid_ips:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    iocs.normalize_ioc("ip", value)

    def test_domain_rejects_malformed_labels(self):
        invalid_domains = [
            "example..com",
            ".example.com",
            "example-.com",
            "-example.com",
            "example.com..",
            "localhost",
        ]

        for domain in invalid_domains:
            with self.subTest(domain=domain):
                with self.assertRaises(ValueError):
                    iocs.normalize_ioc("domain", domain)

    def test_url_rejects_port_zero(self):
        with self.assertRaises(ValueError):
            iocs.normalize_ioc("url", "https://example.com:0")

    def test_url_rejects_invalid_ports_and_credentials(self):
        invalid_urls = [
            "https://example.com:99999/path",
            "https://example.com:abc/path",
            "https://user:password@example.com/path",
            "https://user@example.com/path",
        ]

        for url in invalid_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    iocs.normalize_ioc("url", url)

    def test_url_rejects_ipv6_zone_identifiers(self):
        invalid_urls = [
            "https://[fe80::1%25eth0]/",
            "https://[fe80::1%eth0]/",
        ]

        for value in invalid_urls:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    iocs.normalize_ioc("url", value)

    def test_url_rejects_multiple_trailing_dots(self):
        with self.assertRaises(ValueError):
            iocs.normalize_ioc("url", "https://example.com../path")

        self.assertEqual(
            iocs.normalize_ioc("url", "https://Example.COM./path"),
            "https://example.com/path",
        )

    def test_url_normalizes_trailing_dot_and_accepts_ipv6(self):
        self.assertEqual(
            iocs.normalize_ioc("url", "https://Example.COM./path"),
            "https://example.com/path",
        )
        self.assertEqual(
            iocs.normalize_ioc("url", "https://[2001:db8::1]:443/path"),
            "https://[2001:db8::1]:443/path",
        )

if __name__ == "__main__":
    unittest.main()
