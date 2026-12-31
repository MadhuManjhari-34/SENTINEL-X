import json
from pathlib import Path

from sqlalchemy.orm import Session

from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.services.zeek_parser import parse_zeek_jsonl


def ingest_zeek_logs(
    file_path: str | Path,
    db: Session,
) -> dict:
    """Parse and persist Zeek connection telemetry."""

    events = parse_zeek_jsonl(file_path)

    records = []

    for event in events:
        event_data = event.model_dump(
            mode="json",
            exclude={"raw_data"},
        )

        record = TelemetryEventRecord(
            timestamp=event.timestamp,
            source_type=event.source_type,
            source_vendor=event.source_vendor,
            event_type=event.event_type,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            raw_data=json.dumps(event.raw_data),
            normalised_data=json.dumps(event_data),
            destination_port=event.destination_port,
            protocol=event.protocol,
        )

        records.append(record)

    try:
        db.add_all(records)
        db.commit()

    except Exception:
        db.rollback()
        raise

    return {
        "source": "ZEEK",
        "events_processed": len(events),
        "events_saved": len(records),
    }