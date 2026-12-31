
import unittest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models.threat_intelligence import ThreatIndicatorRecord
from backend.app.schemas.threat_intelligence import ThreatIndicatorCreate
from backend.app.services.threat_intelligence_ingestion import (
    ingest_threat_indicator,
)


class TestThreatIntelligenceIngestion(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        cls.SessionLocal = sessionmaker(
            bind=cls.engine,
            autoflush=False,
            autocommit=False,
        )

        Base.metadata.create_all(bind=cls.engine)

    @classmethod
    def tearDownClass(cls):
        Base.metadata.drop_all(bind=cls.engine)
        cls.engine.dispose()

    def setUp(self):
        self.db = self.SessionLocal()

    def tearDown(self):
        self.db.rollback()
        self.db.query(ThreatIndicatorRecord).delete()
        self.db.commit()
        self.db.close()

    def create_indicator(self, source="TEST_FEED"):
        return ThreatIndicatorCreate(
            indicator_type="IP",
            indicator_value="192.0.2.10",
            source_name=source,
            source_url="https://example.com/feed",
            confidence=85,
        )

    def test_indicator_is_saved(self):
        result = ingest_threat_indicator(
            self.create_indicator(),
            self.db,
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["indicator_type"], "IP")
        self.assertEqual(result["indicator_value"], "192.0.2.10")

        record = self.db.query(ThreatIndicatorRecord).one()

        self.assertEqual(record.source_name, "TEST_FEED")
        self.assertEqual(record.confidence, 85)
        self.assertEqual(
            record.source_url,
            "https://example.com/feed",
        )
        self.assertIsNotNone(record.raw_data)

    def test_duplicate_indicator_is_detected(self):
        indicator = self.create_indicator()

        first = ingest_threat_indicator(indicator, self.db)
        second = ingest_threat_indicator(indicator, self.db)

        self.assertEqual(first["status"], "success")
        self.assertEqual(second["status"], "duplicate")
        self.assertEqual(
            first["indicator_id"],
            second["indicator_id"],
        )

        self.assertEqual(
            self.db.query(ThreatIndicatorRecord).count(),
            1,
        )

    def test_same_indicator_from_different_sources_is_saved(self):
        first = ingest_threat_indicator(
            self.create_indicator("FEED_A"),
            self.db,
        )

        second = ingest_threat_indicator(
            self.create_indicator("FEED_B"),
            self.db,
        )

        self.assertEqual(first["status"], "success")
        self.assertEqual(second["status"], "success")

        self.assertEqual(
            self.db.query(ThreatIndicatorRecord).count(),
            2,
        )

    def test_invalid_indicator_cannot_be_ingested(self):
        with self.assertRaises(Exception):
            ThreatIndicatorCreate(
                indicator_type="IP",
                indicator_value="invalid-ip",
                source_name="TEST_FEED",
            )

        self.assertEqual(
            self.db.query(ThreatIndicatorRecord).count(),
            0,
        )


if __name__ == "__main__":
    unittest.main()
