
import unittest
from datetime import datetime

from pydantic import ValidationError

from backend.app.schemas.threat_intelligence import (
    ThreatIndicatorCreate,
)


class TestThreatIndicatorValidation(unittest.TestCase):

    def create_indicator(self, indicator_type, value):
        return ThreatIndicatorCreate(
            indicator_type=indicator_type,
            indicator_value=value,
            source_name="SENTINEL_LAB",
            confidence=85,
        )

    def test_valid_ipv4(self):
        indicator = self.create_indicator("IP", "192.0.2.10")
        self.assertEqual(indicator.indicator_value, "192.0.2.10")

    def test_valid_ipv6(self):
        indicator = self.create_indicator("IP", "2001:db8::1")
        self.assertEqual(indicator.indicator_value, "2001:db8::1")

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValidationError):
            self.create_indicator("IP", "999.999.999.999")

    def test_domain_normalised(self):
        indicator = self.create_indicator(
            "DOMAIN",
            "Example.COM."
        )
        self.assertEqual(indicator.indicator_value, "example.com")

    def test_invalid_domain_rejected(self):
        with self.assertRaises(ValidationError):
            self.create_indicator("DOMAIN", "invalid_domain")

    def test_valid_url(self):
        indicator = self.create_indicator(
            "URL",
            "https://example.com/path"
        )
        self.assertEqual(
            indicator.indicator_value,
            "https://example.com/path"
        )

    def test_invalid_url_rejected(self):
        with self.assertRaises(ValidationError):
            self.create_indicator("URL", "not-a-url")

    def test_valid_sha256_hash(self):
        value = "a" * 64
        indicator = self.create_indicator("HASH", value)
        self.assertEqual(indicator.indicator_value, value)

    def test_hash_normalised_to_lowercase(self):
        value = "A" * 64
        indicator = self.create_indicator("HASH", value)
        self.assertEqual(indicator.indicator_value, "a" * 64)

    def test_invalid_hash_rejected(self):
        with self.assertRaises(ValidationError):
            self.create_indicator("HASH", "invalidhash")

    def test_invalid_confidence_rejected(self):
        with self.assertRaises(ValidationError):
            ThreatIndicatorCreate(
                indicator_type="IP",
                indicator_value="192.0.2.10",
                source_name="SENTINEL_LAB",
                confidence=150,
            )

    def test_timezone_required_for_first_seen(self):
        with self.assertRaises(ValidationError):
            ThreatIndicatorCreate(
                indicator_type="IP",
                indicator_value="192.0.2.10",
                source_name="SENTINEL_LAB",
                first_seen=datetime(2026, 12, 31, 10, 0, 0),
            )


if __name__ == "__main__":
    unittest.main()
