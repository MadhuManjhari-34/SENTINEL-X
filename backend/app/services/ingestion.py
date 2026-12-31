
import json
from collections import Counter
from datetime import datetime

from sqlalchemy.orm import Session

from backend.app.schemas.events import NetworkEvent
from backend.app.models.events import NetworkEventRecord
from backend.app.models.incident import IncidentRecord
from backend.app.models.evidence import EvidenceRecord

from backend.app.services.correlation import correlate_alerts
from src.detector import detect_syn_flood, detect_port_scan


def parse_timestamp(value: str) -> datetime:
    """Convert ISO timestamps into comparable datetime objects."""

    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def analyse_network_events(
    events: list[NetworkEvent],
    db: Session,
) -> dict:
    """Persist events, correlate alerts and create traceable evidence."""

    normalised_events = [
        event.model_dump(mode="json", exclude_none=True)
        for event in events
    ]

    # 1. Save network events and obtain database IDs.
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
    event_record_pairs = list(
        zip(normalised_events, database_records)
    )

    # 2. Run detection engine.
    alerts = []
    alerts.extend(detect_syn_flood(normalised_events))
    alerts.extend(detect_port_scan(normalised_events))

    # 3. Correlate related alerts.
    correlated_incidents = correlate_alerts(alerts)

    incident_records = []
    evidence_records = []

    # 4. Create one incident per correlated group.
    for correlated in correlated_incidents:

        incident_ports = correlated["destination_ports"]

        destination_port = (
            incident_ports[0]
            if len(incident_ports) == 1
            else None
        )

        incident = IncidentRecord(
            incident_type=", ".join(
                correlated["incident_types"]
            ),
            severity=correlated["severity"],
            source_ip=correlated["source_ip"],
            destination_ip=correlated["destination_ip"],
            destination_port=destination_port,
            description=correlated["description"],
            status="OPEN",
        )

        db.add(incident)
        db.flush()

        incident_records.append(incident)

        # 5. Identify original events supporting each alert.
        matching_record_ids = set()

        for alert in correlated["alerts"]:

            alert_timestamps = {
                parse_timestamp(timestamp)
                for timestamp in alert.get(
                    "event_timestamps", []
                )
            }

            alert_ports = set(
                alert.get("ports_contacted", [])
            )

            if alert.get("destination_port") is not None:
                alert_ports.add(alert["destination_port"])

            for event, record in event_record_pairs:

                if event["source_ip"] != alert["source_ip"]:
                    continue

                if event["destination_ip"] != alert["destination_ip"]:
                    continue

                if event["protocol"] != "TCP":
                    continue

                if event.get("flags") != "SYN":
                    continue

                if (
                    alert_ports
                    and event["destination_port"] not in alert_ports
                ):
                    continue

                event_timestamp = parse_timestamp(
                    event["timestamp"]
                )

                if (
                    alert_timestamps
                    and event_timestamp not in alert_timestamps
                ):
                    continue

                matching_record_ids.add(record.id)

        # 6. Create evidence with original event provenance.
        for event, record in event_record_pairs:

            if record.id not in matching_record_ids:
                continue

            evidence = EvidenceRecord(
                incident_id=incident.id,
                event_id=record.id,
                evidence_type="NETWORK_EVENT",
                source="SENTINEL_X_NETWORK_INGESTION",
                description=(
                    f"Network event from {event['source_ip']} "
                    f"to {event['destination_ip']}:"
                    f"{event['destination_port']}"
                ),
                raw_data=json.dumps(event),
            )

            evidence_records.append(evidence)

    # 7. Persist evidence and incidents.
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
        "correlated_incidents": correlated_incidents,
    }
