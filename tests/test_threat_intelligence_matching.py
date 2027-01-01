
import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models.evidence import EvidenceRecord
from backend.app.models.incident import IncidentRecord
from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.models.threat_intelligence import ThreatIndicatorRecord
from backend.app.services.threat_intelligence_matching import (
    find_threat_intelligence_matches,
)


class TestThreatIntelligenceMatching(unittest.TestCase):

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
        self.db.query(EvidenceRecord).delete()
        self.db.query(IncidentRecord).delete()
        self.db.query(TelemetryEventRecord).delete()
        self.db.query(ThreatIndicatorRecord).delete()
        self.db.commit()
        self.db.close()

    def add_indicator(self, value="192.0.2.55", expires_at=None):
        indicator = ThreatIndicatorRecord(
            indicator_type="IP",
            indicator_value=value,
            source_name="TEST_FEED",
            confidence=85,
            expires_at=expires_at,
        )
        self.db.add(indicator)
        self.db.commit()
        return indicator

    def add_telemetry(self, source_ip=None, destination_ip=None):
        event = TelemetryEventRecord(
            timestamp=datetime.now(timezone.utc),
            source_type="NETWORK",
            source_vendor="TEST",
            event_type="CONNECTION",
            source_ip=source_ip,
            destination_ip=destination_ip,
            normalised_data="{}",
        )
        self.db.add(event)
        self.db.commit()
        return event

    def add_incident(self):
        incident = IncidentRecord(
            incident_type="NETWORK_ACTIVITY",
            severity="MEDIUM",
            source_ip="192.0.2.10",
            destination_ip="192.0.2.55",
            destination_port=443,
            description="Synthetic test incident",
        )
        self.db.add(incident)
        self.db.commit()
        return incident

    def associate_telemetry(self, incident, event):
        evidence = EvidenceRecord(
            incident_id=incident.id,
            telemetry_event_id=event.id,
            evidence_type="NETWORK_TELEMETRY",
            source="TEST",
            description="Synthetic telemetry evidence",
        )
        self.db.add(evidence)
        self.db.commit()
        return evidence

    def test_source_ip_match(self):
        indicator = self.add_indicator()
        event = self.add_telemetry(source_ip="192.0.2.55")

        matches = find_threat_intelligence_matches(self.db)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["indicator_id"], indicator.id)
        self.assertEqual(matches[0]["telemetry_event_id"], event.id)
        self.assertIn("source_ip", matches[0]["matched_fields"])

    def test_destination_ip_match(self):
        self.add_indicator()
        self.add_telemetry(destination_ip="192.0.2.55")

        matches = find_threat_intelligence_matches(self.db)

        self.assertEqual(len(matches), 1)
        self.assertIn("destination_ip", matches[0]["matched_fields"])

    def test_unmatched_indicator_returns_no_results(self):
        self.add_indicator()
        self.add_telemetry(source_ip="192.0.2.99")

        matches = find_threat_intelligence_matches(self.db)

        self.assertEqual(matches, [])

    def test_expired_indicator_is_ignored(self):
        self.add_indicator(
            expires_at=datetime.now(timezone.utc) - timedelta(days=1)
        )
        self.add_telemetry(source_ip="192.0.2.55")

        matches = find_threat_intelligence_matches(self.db)

        self.assertEqual(matches, [])

    def test_incident_scoped_matching_returns_associated_telemetry(self):
        self.add_indicator()

        incident = self.add_incident()
        event = self.add_telemetry(source_ip="192.0.2.55")

        self.associate_telemetry(incident, event)

        matches = find_threat_intelligence_matches(
            self.db,
            incident_id=incident.id,
        )

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["telemetry_event_id"], event.id)

    def test_incident_scoped_matching_excludes_other_incidents(self):
        self.add_indicator()

        incident_one = self.add_incident()
        incident_two = self.add_incident()

        event_one = self.add_telemetry(source_ip="192.0.2.55")
        event_two = self.add_telemetry(source_ip="192.0.2.55")

        self.associate_telemetry(incident_one, event_one)
        self.associate_telemetry(incident_two, event_two)

        matches = find_threat_intelligence_matches(
            self.db,
            incident_id=incident_one.id,
        )

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["telemetry_event_id"], event_one.id)
        self.assertNotEqual(
            matches[0]["telemetry_event_id"],
            event_two.id,
        )


if __name__ == "__main__":
    unittest.main()
