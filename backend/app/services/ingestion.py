
import json
from collections import Counter

from sqlalchemy.orm import Session

from backend.app.schemas.events import NetworkEvent
from backend.app.models.events import NetworkEventRecord
from backend.app.models.incident import IncidentRecord
from backend.app.models.evidence import EvidenceRecord

from src.detector import detect_syn_flood, detect_port_scan


def analyse_network_events(
    events: list[NetworkEvent],
    db: Session,
) -> dict:
    """Persist events, detect threats and create traceable evidence."""

    normalised_events = [
        event.model_dump(mode="json", exclude_none=True)
        for event in events
    ]

    # 1. Save network events and obtain their database IDs.
    database_records = [
        NetworkEventRecord(
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            destination_port=event.destination_port,
            protocol=event.protocol,
            flags=event.flags,
        )
        for event in events
    ]

    db.add_all(database_records)
    db.flush()

    # Map each normalised event to its original database record.
    event_record_pairs = list(zip(normalised_events, database_records))

    # 2. Run detection engine.
    alerts = []
    alerts.extend(detect_syn_flood(normalised_events))
    alerts.extend(detect_port_scan(normalised_events))

    # 3. Create incidents and evidence with event provenance.
    incident_records = []
    evidence_records = []

    for alert in alerts:
        incident = IncidentRecord(
            incident_type=alert["type"],
            severity=alert["severity"],
            source_ip=alert["source_ip"],
            destination_ip=alert["destination_ip"],
            destination_port=alert["destination_port"],
            description=alert["description"],
            status="OPEN",
        )

        db.add(incident)
        db.flush()

        incident_records.append(incident)

        matching_pairs = [
            (event, record)
            for event, record in event_record_pairs
            if (
                event["source_ip"] == alert["source_ip"]
                and event["destination_ip"] == alert["destination_ip"]
                and event["destination_port"] == alert["destination_port"]
                and event["protocol"] == "TCP"
                and event.get("flags") == "SYN"
            )
        ]

        for event, record in matching_pairs:
            evidence = EvidenceRecord(
                incident_id=incident.id,
                event_id=record.id,
                evidence_type="NETWORK_EVENT",
                source="SENTINEL_X_NETWORK_INGESTION",
                description=(
                    f"Network event from {event['source_ip']} "
                    f"to {event['destination_ip']}:{event['destination_port']}"
                ),
                raw_data=json.dumps(event),
            )

            evidence_records.append(evidence)

    db.add_all(evidence_records)
    db.commit()

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    return {
        "events_processed": len(normalised_events),
        "events_saved": len(database_records),
        "alerts_generated": len(alerts),
        "incidents_created": len(incident_records),
        "evidence_records_created": len(evidence_records),
        "severity_summary": dict(severity_counts),
        "alerts": alerts,
    }
