
import json
import unittest
import tempfile
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.database.connection import Base
from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.models.incident import IncidentRecord
from backend.app.models.evidence import EvidenceRecord
from backend.app.models.events import NetworkEventRecord
from backend.app.services.zeek_ingestion import ingest_zeek_logs


class TestZeekIngestion(unittest.TestCase):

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
        self.temp_dir = tempfile.TemporaryDirectory()
        self.zeek_file = Path(self.temp_dir.name) / "conn.log"

    def tearDown(self):
        self.db.rollback()
        self.db.query(TelemetryEventRecord).delete()
        self.db.commit()
        self.db.close()
        self.temp_dir.cleanup()

    def test_zeek_connection_is_saved(self):

        sample_event = {
            "ts": 1798740000.0,
            "uid": "Ctest001",
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 51514,
            "id.resp_h": "192.0.2.20",
            "id.resp_p": 443,
            "proto": "tcp",
            "service": "https",
            "conn_state": "SF",
            "orig_bytes": 1200,
            "resp_bytes": 4500,
        }

        self.zeek_file.write_text(
            json.dumps(sample_event) + "\n",
            encoding="utf-8",
        )

        result = ingest_zeek_logs(
            self.zeek_file,
            self.db,
        )

        self.assertEqual(result["source"], "ZEEK")
        self.assertEqual(result["events_processed"], 1)
        self.assertEqual(result["events_saved"], 1)

        record = self.db.query(
            TelemetryEventRecord
        ).one()

        self.assertEqual(record.source_vendor, "ZEEK")
        self.assertEqual(record.event_type, "CONNECTION")
        self.assertEqual(record.source_ip, "192.0.2.10")
        self.assertEqual(record.destination_ip, "192.0.2.20")
        self.assertEqual(record.destination_port, 443)
        self.assertEqual(record.protocol, "tcp")


    
    def test_multiple_zeek_connections_are_saved(self):

        events = [
            {
                "ts": 1798740000.0,
                "uid": "Ctest001",
                "id.orig_h": "192.0.2.10",
                "id.orig_p": 51514,
                "id.resp_h": "192.0.2.20",
                "id.resp_p": 443,
                "proto": "tcp",
            },
            {
                "ts": 1798740005.0,
                "uid": "Ctest002",
                "id.orig_h": "192.0.2.11",
                "id.orig_p": 51515,
                "id.resp_h": "192.0.2.21",
                "id.resp_p": 80,
                "proto": "tcp",
            },
        ]

        self.zeek_file.write_text(
            "\n".join(json.dumps(event) for event in events) + "\n",
            encoding="utf-8",
        )

        result = ingest_zeek_logs(self.zeek_file, self.db)

        self.assertEqual(result["events_processed"], 2)
        self.assertEqual(result["events_saved"], 2)

        records = self.db.query(TelemetryEventRecord).all()

        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].destination_port, 443)
        self.assertEqual(records[1].destination_port, 80)

    
    def test_invalid_zeek_json_is_rejected(self):

        self.zeek_file.write_text(
            '{"ts": invalid_json}\n',
            encoding="utf-8",
        )

        with self.assertRaises(ValueError):
            ingest_zeek_logs(self.zeek_file, self.db)

        records = self.db.query(TelemetryEventRecord).all()
        self.assertEqual(len(records), 0)


    
    def test_missing_zeek_file_is_rejected(self):

        missing_file = Path(self.temp_dir.name) / "missing.log"

        with self.assertRaises(FileNotFoundError):
            ingest_zeek_logs(missing_file, self.db)

        records = self.db.query(TelemetryEventRecord).all()
        self.assertEqual(len(records), 0)

if __name__ == "__main__":
    unittest.main()
