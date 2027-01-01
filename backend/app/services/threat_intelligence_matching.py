
from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.app.models.evidence import EvidenceRecord
from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.models.threat_intelligence import ThreatIndicatorRecord


def find_threat_intelligence_matches(
    db: Session,
    incident_id: int | None = None,
) -> list[dict]:
    """
    Match active IP threat indicators against stored telemetry.

    If incident_id is provided, only telemetry associated with
    that incident is considered.

    A match is an intelligence signal, not proof of compromise.
    """

    current_time = datetime.now(timezone.utc)

    statement = (
        select(ThreatIndicatorRecord, TelemetryEventRecord)
        .join(
            TelemetryEventRecord,
            or_(
                TelemetryEventRecord.source_ip
                == ThreatIndicatorRecord.indicator_value,
                TelemetryEventRecord.destination_ip
                == ThreatIndicatorRecord.indicator_value,
            ),
        )
        .where(
            ThreatIndicatorRecord.indicator_type == "IP",
            or_(
                ThreatIndicatorRecord.expires_at.is_(None),
                ThreatIndicatorRecord.expires_at > current_time,
            ),
        )
    )

    if incident_id is not None:
        statement = (
            statement
            .join(
                EvidenceRecord,
                EvidenceRecord.telemetry_event_id
                == TelemetryEventRecord.id,
            )
            .where(EvidenceRecord.incident_id == incident_id)
            .distinct()
        )

    statement = statement.order_by(TelemetryEventRecord.id)

    results = db.execute(statement).all()

    matches = []

    for indicator, event in results:
        matched_fields = []

        if event.source_ip == indicator.indicator_value:
            matched_fields.append("source_ip")

        if event.destination_ip == indicator.indicator_value:
            matched_fields.append("destination_ip")

        matches.append({
            "indicator_id": indicator.id,
            "indicator_type": indicator.indicator_type,
            "indicator_value": indicator.indicator_value,
            "source_name": indicator.source_name,
            "source_url": indicator.source_url,
            "confidence": indicator.confidence,
            "telemetry_event_id": event.id,
            "source_type": event.source_type,
            "source_vendor": event.source_vendor,
            "event_type": event.event_type,
            "event_timestamp": event.timestamp,
            "matched_fields": matched_fields,
            "assessment": "THREAT_INTELLIGENCE_MATCH",
            "warning": (
                "Indicator match is an intelligence signal, "
                "not proof of compromise."
            ),
        })

    return matches
