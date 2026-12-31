
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.models.threat_intelligence import ThreatIndicatorRecord
from backend.app.schemas.threat_intelligence import ThreatIndicatorCreate


def ingest_threat_indicator(
    indicator: ThreatIndicatorCreate,
    db: Session,
) -> dict:
    """Validate and persist a threat intelligence indicator."""

    existing = db.scalar(
        select(ThreatIndicatorRecord).where(
            ThreatIndicatorRecord.indicator_type
            == indicator.indicator_type,
            ThreatIndicatorRecord.indicator_value
            == indicator.indicator_value,
            ThreatIndicatorRecord.source_name
            == indicator.source_name,
        )
    )

    if existing is not None:
        return {
            "status": "duplicate",
            "indicator_id": existing.id,
            "indicator_type": existing.indicator_type,
            "indicator_value": existing.indicator_value,
            "source": existing.source_name,
        }

    record = ThreatIndicatorRecord(
        indicator_type=indicator.indicator_type,
        indicator_value=indicator.indicator_value,
        source_name=indicator.source_name,
        source_url=indicator.source_url,
        confidence=indicator.confidence,
        first_seen=indicator.first_seen,
        last_seen=indicator.last_seen,
        expires_at=indicator.expires_at,
        raw_data=json.dumps(
            indicator.model_dump(mode="json")
        ),
    )

    try:
        db.add(record)
        db.commit()
        db.refresh(record)

    except Exception:
        db.rollback()
        raise

    return {
        "status": "success",
        "indicator_id": record.id,
        "indicator_type": record.indicator_type,
        "indicator_value": record.indicator_value,
        "source": record.source_name,
    }
