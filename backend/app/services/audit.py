
import json
from typing import Any

from sqlalchemy.orm import Session

from backend.app.models.audit import AuditRecord


def record_audit_event(
    db: Session,
    incident_id: int,
    event_type: str,
    decision: str,
    details: dict[str, Any],
    actor: str = "SENTINEL_X_SYSTEM",
) -> AuditRecord:
    """
    Record an auditable system event.

    This function stores the record but does not commit.
    The caller controls the database transaction.
    """

    audit_entry = AuditRecord(
        incident_id=incident_id,
        event_type=event_type,
        actor=actor,
        decision=decision,
        details=json.dumps(details, default=str),
    )

    db.add(audit_entry)
    db.flush()

    return audit_entry
