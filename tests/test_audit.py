
import json
import unittest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models import (
    NetworkEventRecord,
    IncidentRecord,
    EvidenceRecord,
    AuditRecord,
)
from backend.app.services.audit import record_audit_event


class TestAuditService(unittest.TestCase):

    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        Base.metadata.create_all(bind=self.engine)

        self.Session = sessionmaker(
            bind=self.engine,
            autoflush=False,
            autocommit=False,
        )

        self.db = self.Session()

        self.incident = IncidentRecord(
            incident_type="SYN_FLOOD_INDICATOR",
            severity="HIGH",
            source_ip="10.0.0.5",
            destination_ip="192.0.2.10",
            destination_port=443,
            description="Repeated TCP SYN requests detected.",
            status="OPEN",
        )

        self.db.add(self.incident)
        self.db.commit()
        self.db.refresh(self.incident)

    def tearDown(self):
        self.db.close()
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()

    def test_audit_record_is_created(self):
        record = record_audit_event(
            db=self.db,
            incident_id=self.incident.id,
            event_type="INVESTIGATION_COMPLETED",
            decision="REQUIRES_HUMAN_REVIEW",
            details={
                "evidence_count": 5,
                "execution_mode": "READ_ONLY",
            },
        )

        self.db.commit()

        saved_record = self.db.get(AuditRecord, record.id)

        self.assertIsNotNone(saved_record)
        self.assertEqual(
            saved_record.event_type,
            "INVESTIGATION_COMPLETED",
        )
        self.assertEqual(
            saved_record.decision,
            "REQUIRES_HUMAN_REVIEW",
        )

    def test_audit_record_links_to_incident(self):
        record_audit_event(
            db=self.db,
            incident_id=self.incident.id,
            event_type="POLICY_EVALUATED",
            decision="APPROVAL_REQUIRED",
            details={"action": "GENERATE_INCIDENT_REPORT"},
        )

        self.db.commit()

        records = self.db.execute(
            select(AuditRecord).where(
                AuditRecord.incident_id == self.incident.id
            )
        ).scalars().all()

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].incident_id, self.incident.id)

    def test_audit_details_are_stored_as_json(self):
        details = {
            "evidence_count": 5,
            "human_review_required": True,
        }

        record = record_audit_event(
            db=self.db,
            incident_id=self.incident.id,
            event_type="INVESTIGATION_COMPLETED",
            decision="REQUIRES_HUMAN_REVIEW",
            details=details,
        )

        self.db.commit()

        saved_record = self.db.get(AuditRecord, record.id)
        stored_details = json.loads(saved_record.details)

        self.assertEqual(stored_details, details)

    def test_default_actor_is_recorded(self):
        record = record_audit_event(
            db=self.db,
            incident_id=self.incident.id,
            event_type="POLICY_EVALUATED",
            decision="APPROVAL_REQUIRED",
            details={"execution_authorized": False},
        )

        self.db.commit()

        saved_record = self.db.get(AuditRecord, record.id)

        self.assertEqual(
            saved_record.actor,
            "SENTINEL_X_SYSTEM",
        )


if __name__ == "__main__":
    unittest.main()
