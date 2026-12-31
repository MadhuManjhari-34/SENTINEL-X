
import json
import tempfile
import unittest
from pathlib import Path

from backend.app.services.endpoint_parser import (
    parse_windows_endpoint_event,
    parse_windows_endpoint_jsonl,
)


class TestWindowsEndpointParser(unittest.TestCase):

    def test_sample_file_parses_three_events(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "data"
            / "endpoint_sample.jsonl"
        )

        events = parse_windows_endpoint_jsonl(path)

        self.assertEqual(len(events), 3)
        self.assertEqual(events[0].event_type, "LOGON_SUCCESS")
        self.assertEqual(events[1].event_type, "LOGON_FAILURE")
        self.assertEqual(events[2].event_type, "PROCESS_CREATION")

    def test_successful_logon_event(self):
        event = parse_windows_endpoint_event({
            "timestamp": "2026-12-31T10:00:00Z",
            "event_id": 4624,
            "computer": "LAB-PC-01",
        })

        self.assertEqual(event.source_type, "ENDPOINT")
        self.assertEqual(event.event_type, "LOGON_SUCCESS")

    def test_failed_logon_event(self):
        event = parse_windows_endpoint_event({
            "timestamp": "2026-12-31T10:02:00Z",
            "event_id": 4625,
            "computer": "LAB-PC-01",
        })

        self.assertEqual(event.event_type, "LOGON_FAILURE")

    def test_process_creation_event(self):
        event = parse_windows_endpoint_event({
            "timestamp": "2026-12-31T10:05:00Z",
            "event_id": 4688,
            "process": "example.exe",
        })

        self.assertEqual(event.event_type, "PROCESS_CREATION")

    def test_unsupported_event_id_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_windows_endpoint_event({
                "timestamp": "2026-12-31T10:00:00Z",
                "event_id": 9999,
            })

    def test_invalid_json_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "invalid.jsonl"
            path.write_text("{invalid json}\n", encoding="utf-8")

            with self.assertRaises(ValueError):
                parse_windows_endpoint_jsonl(path)

    def test_missing_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "missing.jsonl"

            with self.assertRaises(FileNotFoundError):
                parse_windows_endpoint_jsonl(path)


if __name__ == "__main__":
    unittest.main()
