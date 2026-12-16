import unittest

from app.security.ioc_correlation import extract_indicators


class TestIOCCorrelationEdgeCases(unittest.TestCase):

    def test_extracts_ipv6_address(self):
        found = extract_indicators(
            "Suspicious connection from 2001:db8::1"
        )

        values = {
            (item["ioc_type"], item["ioc_value"])
            for item in found
        }

        self.assertIn(("ip", "2001:db8::1"), values)

    def test_removes_trailing_url_punctuation(self):
        found = extract_indicators(
            "Suspicious link: https://evil.example/path)."
        )

        values = {
            (item["ioc_type"], item["ioc_value"])
            for item in found
        }

        self.assertIn(
            ("url", "https://evil.example/path"),
            values,
        )


if __name__ == "__main__":
    unittest.main()
