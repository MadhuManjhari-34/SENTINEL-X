
import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models.incident import IncidentRecord
from backend.app.models.evidence import EvidenceRecord
from backend.app.services.ingestion import analyse_network_events
from backend.app.schemas.events import NetworkEvent


class TestNetworkIngestion(unittest.TestCase):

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

        from backend.app.models.events import NetworkEventRecord
        self.db.query(NetworkEventRecord).delete()

        self.db.commit()
        self.db.close()

    def create_events(self, ports, source_ip, destination_ip):
        start = datetime(2026, 12, 31, 10, 0, tzinfo=timezone.utc)

        return [
            NetworkEvent(
                timestamp=start + timedelta(seconds=index),
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=port,
                protocol="TCP",
                flags="SYN",
            )
            for index, port in enumerate(ports)
        ]

    def test_syn_flood_creates_incident_and_evidence(self):
        events = self.create_events(
            [443, 443, 443, 443, 443],
            "10.0.0.5",
            "192.0.2.10",
        )

        result = analyse_network_events(events, self.db)

        self.assertEqual(result["alerts_generated"], 1)
        self.assertEqual(result["incidents_created"], 1)
        self.assertEqual(result["evidence_records_created"], 5)

        incident = self.db.query(IncidentRecord).one()

        self.assertEqual(
            incident.incident_type,
            "SYN_FLOOD_INDICATOR",
        )
        self.assertEqual(incident.destination_port, 443)

        evidence = self.db.query(EvidenceRecord).all()

        self.assertEqual(len(evidence), 5)
        self.assertTrue(
            all(item.event_id is not None for item in evidence)
        )

    def test_port_scan_creates_incident_without_port_error(self):
        events = self.create_events(
            [21, 22, 23, 80, 443],
            "10.0.0.8",
            "192.0.2.20",
        )

        result = analyse_network_events(events, self.db)

        self.assertEqual(result["alerts_generated"], 1)
        self.assertEqual(result["incidents_created"], 1)
        self.assertEqual(result["evidence_records_created"], 5)

        incident = self.db.query(IncidentRecord).one()

        self.assertEqual(
            incident.incident_type,
            "PORT_SCAN_INDICATOR",
        )
        self.assertIsNone(incident.destination_port)

        evidence = self.db.query(EvidenceRecord).all()

        self.assertEqual(len(evidence), 5)
        self.assertTrue(
            all(item.event_id is not None for item in evidence)
        )


if __name__ == "__main__":
    unittest.main()
