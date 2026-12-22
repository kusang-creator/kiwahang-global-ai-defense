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


    def test_does_not_extract_ipv6_substring_from_invalid_token(self):
        found = extract_indicators("Invalid address: gggg::1")

        self.assertNotIn(
            ("ip", "::1"),
            {
                (item["ioc_type"], item["ioc_value"])
                for item in found
            },
        )



    def test_does_not_extract_invalid_ipv4_address(self):
        found = extract_indicators("Invalid address: 999.999.999.999")
        self.assertNotIn(
            ("ip", "999.999.999.999"),
            {(item["ioc_type"], item["ioc_value"]) for item in found},
        )

    def test_does_not_extract_invalid_ipv6_address(self):
        found = extract_indicators("Invalid address: gggg::1")
        self.assertNotIn(
            ("ip", "gggg::1"),
            {(item["ioc_type"], item["ioc_value"]) for item in found},
        )


    def test_extracts_url_and_its_domain_separately(self):
        found = extract_indicators("Visit https://evil-example.com/login")
        indicators = {
            (item["ioc_type"], item["ioc_value"])
            for item in found
        }

        self.assertIn(
            ("url", "https://evil-example.com/login"),
            indicators,
        )
        self.assertIn(
            ("domain", "evil-example.com"),
            indicators,
        )


    def test_does_not_extract_ip_from_cidr_notation(self):
        samples = [
            "192.0.2.1/24",
            "198.51.100.10/32",
            "2001:db8::1/64",
        ]

        for sample in samples:
            with self.subTest(sample=sample):
                found = extract_indicators(sample)
                self.assertFalse(
                    any(item["ioc_type"] == "ip" for item in found)
                )

if __name__ == "__main__":
    unittest.main()
