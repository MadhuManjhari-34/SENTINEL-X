
import unittest
import tempfile
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.services.endpoint_ingestion import (
    ingest_windows_endpoint_logs,
)


class TestEndpointIngestion(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=cls.engine)

        cls.TestSessionLocal = sessionmaker(
            bind=cls.engine,
            autoflush=False,
            autocommit=False,
        )

    @classmethod
    def tearDownClass(cls):
        Base.metadata.drop_all(bind=cls.engine)
        cls.engine.dispose()

    def setUp(self):
        self.db = self.TestSessionLocal()

    def tearDown(self):
        self.db.rollback()
        self.db.query(TelemetryEventRecord).delete()
        self.db.commit()
        self.db.close()

    def test_three_endpoint_events_are_saved(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "data"
            / "endpoint_sample.jsonl"
        )

        result = ingest_windows_endpoint_logs(path, self.db)

        self.assertEqual(result["events_processed"], 3)
        self.assertEqual(result["events_saved"], 3)

        records = self.db.scalars(
            select(TelemetryEventRecord)
        ).all()

        self.assertEqual(len(records), 3)

    def test_endpoint_source_and_vendor_are_saved(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "data"
            / "endpoint_sample.jsonl"
        )

        ingest_windows_endpoint_logs(path, self.db)

        record = self.db.scalar(
            select(TelemetryEventRecord).limit(1)
        )

        self.assertEqual(record.source_type, "ENDPOINT")
        self.assertEqual(record.source_vendor, "WINDOWS_SECURITY")

    def test_normalised_event_types_are_saved(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "data"
            / "endpoint_sample.jsonl"
        )

        ingest_windows_endpoint_logs(path, self.db)

        records = self.db.scalars(
            select(TelemetryEventRecord).order_by(
                TelemetryEventRecord.id
            )
        ).all()

        self.assertEqual(
            [record.event_type for record in records],
            [
                "LOGON_SUCCESS",
                "LOGON_FAILURE",
                "PROCESS_CREATION",
            ],
        )

    def test_missing_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_path = Path(temp_dir) / "missing.jsonl"

            with self.assertRaises(FileNotFoundError):
                ingest_windows_endpoint_logs(
                    missing_path,
                    self.db,
                )

    def test_invalid_file_does_not_save_records(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            invalid_path = Path(temp_dir) / "invalid.jsonl"
            invalid_path.write_text(
                '{"event_id": 9999, "timestamp": "2026-12-31T10:00:00Z"}\n',
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                ingest_windows_endpoint_logs(
                    invalid_path,
                    self.db,
                )

        count = self.db.scalar(
            select(TelemetryEventRecord)
        )

        self.assertIsNone(count)


if __name__ == "__main__":
    unittest.main()
