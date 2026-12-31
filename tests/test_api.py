
import unittest
from urllib import response

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.database.connection import Base, get_db
from backend.app.models.incident import IncidentRecord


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

   


if __name__ == "__main__":
    unittest.main()
