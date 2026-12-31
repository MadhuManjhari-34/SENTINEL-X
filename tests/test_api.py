
import unittest
from urllib import response
from datetime import datetime, timezone

from fastapi import telemetry
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.database.connection import Base, get_db
from backend.app.models import telemetry
from backend.app.models.incident import IncidentRecord
from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.models.evidence import EvidenceRecord
from backend.app.models.audit import AuditRecord

class TestSentinelXAPI(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        cls.TestSessionLocal = sessionmaker(
            bind=cls.engine,
            autoflush=False,
            autocommit=False,
        )

        Base.metadata.create_all(bind=cls.engine)

        def override_get_db():
            db = cls.TestSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=cls.engine)
        cls.engine.dispose()

    def setUp(self):
        db = self.TestSessionLocal()

        incident = IncidentRecord(
            incident_type="SYN_FLOOD_INDICATOR",
            severity="HIGH",
            source_ip="10.0.0.5",
            destination_ip="192.0.2.10",
            destination_port=443,
            description="Test SYN flood indicator.",
            status="OPEN",
        )

        db.add(incident)
        db.commit()
        self.incident_id = incident.id
        db.close()

    def tearDown(self):
        db = self.TestSessionLocal()

        db.query(EvidenceRecord).delete()
        db.query(AuditRecord).delete()
        db.query(TelemetryEventRecord).delete()
        db.query(IncidentRecord).delete()

        db.commit()
        db.close()

    def test_health_endpoint(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "healthy")

    def test_root_endpoint(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["project"], "SENTINEL X")

    def test_nonexistent_incident_returns_404(self):
        response = self.client.get(
            "/api/v1/incidents/99999/investigation"
        )

        self.assertEqual(response.status_code, 404)

    def test_investigation_endpoint(self):
        response = self.client.get(
            f"/api/v1/incidents/{self.incident_id}/investigation"
        )

        self.assertEqual(response.status_code, 200)

        result = response.json()

        self.assertIn("investigation", result)
        self.assertIn("orchestration", result["investigation"])
        self.assertEqual(
            result["investigation"]["orchestration"]["overall_status"],
            "INSUFFICIENT_EVIDENCE",
        )


    
    def test_audit_history_endpoint(self):
        # Run investigation using POST.
        investigation_response = self.client.post(
            f"/api/v1/incidents/{self.incident_id}/investigate"
        )

        self.assertEqual(investigation_response.status_code, 200)

        # Retrieve audit history using GET.
        response = self.client.get(
            f"/api/v1/incidents/{self.incident_id}/audit"
        )

        self.assertEqual(response.status_code, 200)

        result = response.json()

        self.assertEqual(result["incident_id"], self.incident_id)
        self.assertEqual(result["total_audit_records"], 1)
        self.assertEqual(
            result["audit_history"][0]["event_type"],
            "INVESTIGATION_COMPLETED",
        )

    def test_zeek_ingestion_endpoint(self):
        response = self.client.post(
        "/api/v1/telemetry/zeek/ingest",
        json={"file_name": "zeek_sample.jsonl"},
        )

        self.assertEqual(response.status_code, 200)

        result = response.json()

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["result"]["source"], "ZEEK")
        self.assertEqual(result["result"]["events_processed"], 1)
        self.assertEqual(result["result"]["events_saved"], 1)

    def test_zeek_ingestion_rejects_invalid_path(self):
        response = self.client.post(
            "/api/v1/telemetry/zeek/ingest",
            json={"file_name": "../zeek_sample.jsonl"},
        )

        self.assertEqual(response.status_code, 400)


    def create_test_telemetry(self):
        db = self.TestSessionLocal()

        telemetry = TelemetryEventRecord(
            timestamp=datetime(2026, 12, 31, 18, 0, 0, tzinfo=timezone.utc),
            source_type="NETWORK",
            source_vendor="ZEEK",
            event_type="CONNECTION",
            source_ip="192.0.2.10",
            destination_ip="192.0.2.20",
            destination_port=443,
            protocol="tcp",
            raw_data='{"uid":"Ctest001"}',
            normalised_data='{"event_type":"CONNECTION"}',
        )

        db.add(telemetry)
        db.commit()
        db.refresh(telemetry)

        telemetry_id = telemetry.id
        db.close()

        return telemetry_id

    def test_associate_telemetry_with_incident(self):
        telemetry_id = self.create_test_telemetry()

        response = self.client.post(
            f"/api/v1/incidents/{self.incident_id}/evidence/telemetry",
            json={"telemetry_event_id": telemetry_id},
        )

        self.assertEqual(response.status_code, 200)

        result = response.json()

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["incident_id"], self.incident_id)
        self.assertEqual(result["telemetry_event_id"], telemetry_id)
        self.assertEqual(result["source"], "ZEEK")
        self.assertEqual(result["event_type"], "CONNECTION")


    def test_duplicate_telemetry_association_returns_409(self):
        telemetry_id = self.create_test_telemetry()

        url = (
            f"/api/v1/incidents/{self.incident_id}"
            "/evidence/telemetry"
        )

        first_response = self.client.post(
            url,
            json={"telemetry_event_id": telemetry_id},
        )

        second_response = self.client.post(
            url,
            json={"telemetry_event_id": telemetry_id},
        )

        self.assertEqual(first_response.status_code, 200)
        self.assertEqual(second_response.status_code, 409)

    def test_missing_telemetry_returns_404(self):
        response = self.client.post(
            f"/api/v1/incidents/{self.incident_id}/evidence/telemetry",
            json={"telemetry_event_id": 99999},
        )

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "Telemetry event not found")

    def test_missing_incident_returns_404(self):
        telemetry_id = self.create_test_telemetry()

        response = self.client.post(
            "/api/v1/incidents/99999/evidence/telemetry",
            json={"telemetry_event_id": telemetry_id},
        )


        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "Incident not found")

    def test_endpoint_ingestion_endpoint(self):
        response = self.client.post(
            "/api/v1/telemetry/endpoint/ingest",
            json={"file_name": "endpoint_sample.jsonl"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "success")
        self.assertEqual(
            response.json()["result"]["events_saved"], 3
        )


    def test_endpoint_ingestion_rejects_invalid_path(self):
        response = self.client.post(
            "/api/v1/telemetry/endpoint/ingest",
            json={"file_name": "../outside.jsonl"},
        )

        self.assertEqual(response.status_code, 400)


    def test_endpoint_ingestion_missing_file_returns_404(self):
        response = self.client.post(
            "/api/v1/telemetry/endpoint/ingest",
            json={"file_name": "missing_endpoint.jsonl"},
        )

        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
