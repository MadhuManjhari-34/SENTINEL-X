
import json
from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db, create_tables
from backend.app.schemas.events import (
    EventBatch,
    NetworkEvent,
    ZeekIngestionRequest,
    EvidenceAssociationRequest,
    NetworkEvidenceAssociationRequest,
    EndpointIngestionRequest,
)
from backend.app.services.endpoint_ingestion import (
    ingest_windows_endpoint_logs,
)

from backend.app.services.ingestion import analyse_network_events
from backend.app.services.orchestrator import orchestrate_investigation
from backend.app.services.audit import record_audit_event
from backend.app.services.zeek_ingestion import ingest_zeek_logs

from backend.app.models.incident import IncidentRecord
from backend.app.models.evidence import EvidenceRecord
from backend.app.models.events import NetworkEventRecord
from backend.app.models.audit import AuditRecord
from backend.app.models.telemetry import TelemetryEventRecord
from backend.app.models.threat_intelligence import ThreatIndicatorRecord

from backend.app.schemas.threat_intelligence import ThreatIndicatorCreate
from backend.app.services.threat_intelligence_ingestion import (
    ingest_threat_indicator,
)

from backend.app.services.threat_intelligence_matching import (
    find_threat_intelligence_matches,
)

from backend.app.services.threat_intelligence_matching import (
    find_threat_intelligence_matches,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_tables()
    yield


app = FastAPI(
    title="SENTINEL X",
    description="Governed Autonomous Cyber Defence Platform",
    version="0.4.0",
    lifespan=lifespan,
)

@app.get("/")
def root():
    return {
        "project": "SENTINEL X",
        "status": "operational",
        "message": "Cyber Defence API is running",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "SENTINEL X Backend",
    }


@app.post("/api/v1/events/analyse")
def analyse_single_event(
    event: NetworkEvent,
    db: Session = Depends(get_db),
):
    try:
        return analyse_network_events([event], db)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Event analysis failed",
        )


@app.post("/api/v1/events/batch/analyse")
def analyse_event_batch(
    batch: EventBatch,
    db: Session = Depends(get_db),
):
    try:
        return analyse_network_events(batch.events, db)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Batch event analysis failed",
        )


# Shared read-only investigation assessment.

def build_investigation(
    incident_id: int,
    db: Session,
):
    incident = db.get(IncidentRecord, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    evidence_rows = db.execute(
        select(
            EvidenceRecord,
            NetworkEventRecord,
            TelemetryEventRecord,
        )
        .outerjoin(
            NetworkEventRecord,
            EvidenceRecord.event_id == NetworkEventRecord.id,
        )
        .outerjoin(
            TelemetryEventRecord,
            EvidenceRecord.telemetry_event_id
            == TelemetryEventRecord.id,
        )
        .where(EvidenceRecord.incident_id == incident_id)
        .order_by(EvidenceRecord.id.asc())
    ).all()

    evidence_items = []

    for evidence, event, telemetry in evidence_rows:
        evidence_items.append({
            "evidence_id": evidence.id,
            "event_reference_id": evidence.event_id,
            "telemetry_reference_id": evidence.telemetry_event_id,
            "evidence_type": evidence.evidence_type,
            "source": evidence.source,
            "description": evidence.description,
            "collected_at": evidence.collected_at,

            "original_event": (
                {
                    "event_id": event.id,
                    "timestamp": event.timestamp,
                    "source_ip": event.source_ip,
                    "destination_ip": event.destination_ip,
                    "destination_port": event.destination_port,
                    "protocol": event.protocol,
                    "flags": event.flags,
                }
                if event else None
            ),

            "telemetry_event": (
                {
                    "telemetry_event_id": telemetry.id,
                    "timestamp": telemetry.timestamp,
                    "source_type": telemetry.source_type,
                    "source_vendor": telemetry.source_vendor,
                    "event_type": telemetry.event_type,
                    "source_ip": telemetry.source_ip,
                    "destination_ip": telemetry.destination_ip,
                    "destination_port": telemetry.destination_port,
                    "protocol": telemetry.protocol,
                    "normalised_data": telemetry.normalised_data,
                }
                if telemetry else None
            ),
        })

    incident_data = {
        "incident_id": incident.id,
        "incident_type": incident.incident_type,
        "severity": incident.severity,
        "source_ip": incident.source_ip,
        "destination_ip": incident.destination_ip,
        "destination_port": incident.destination_port,
        "description": incident.description,
        "status": incident.status,
        "detected_at": incident.detected_at,
    }

    # Retrieve threat intelligence matches for this incident only.
    threat_intelligence_matches = find_threat_intelligence_matches(
        db,
        incident_id=incident_id,
    )

    # Keep intelligence matches separate from independent evidence.
    orchestration_result = orchestrate_investigation(
        incident_data,
        evidence_items,
    )

    orchestration_result["threat_intelligence"] = {
        "match_count": len(threat_intelligence_matches),
        "matches": threat_intelligence_matches,
        "assessment_note": (
            "Threat intelligence matches are contextual signals, "
            "not independent proof of compromise."
        ),
    }

    return incident_data, evidence_items, orchestration_result



# POST: Execute investigation and record audit.
@app.post("/api/v1/incidents/{incident_id}/investigate")
def run_investigation(
    incident_id: int,
    db: Session = Depends(get_db),
):
    try:
        incident_data, evidence_items, orchestration_result = (
            build_investigation(incident_id, db)
        )

        audit_record = record_audit_event(
            db=db,
            incident_id=incident_id,
            event_type="INVESTIGATION_COMPLETED",
            decision=orchestration_result["overall_status"],
            details={
                "evidence_count": len(evidence_items),
                "assurance": orchestration_result[
                    "investigation_components"
                ]["assurance"],
                "challenge": orchestration_result[
                    "investigation_components"
                ]["challenge"],
                "policy_evaluation": orchestration_result[
                    "policy_evaluation"
                ],
                "human_review_required": orchestration_result[
                    "decision_summary"
                ]["human_review_required"],
                "execution_mode": "READ_ONLY",
                "response_action_authorized": False,
            },
        )

        db.commit()

        return {
            "incident": incident_data,
            "investigation": {
                "evidence_count": len(evidence_items),
                "evidence": evidence_items,
                "orchestration": orchestration_result,
                "audit": {
                    "audit_record_id": audit_record.id,
                    "event_type": "INVESTIGATION_COMPLETED",
                    "recorded": True,
                },
            },
        }

    except HTTPException:
        db.rollback()
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Investigation or audit recording failed",
        )


# GET: Retrieve investigation assessment without writing audit records.
@app.get("/api/v1/incidents/{incident_id}/investigation")
def get_investigation(
    incident_id: int,
    db: Session = Depends(get_db),
):
    incident_data, evidence_items, orchestration_result = (
        build_investigation(incident_id, db)
    )

    latest_audit = db.execute(
        select(AuditRecord)
        .where(
            AuditRecord.incident_id == incident_id,
            AuditRecord.event_type == "INVESTIGATION_COMPLETED",
        )
        .order_by(AuditRecord.created_at.desc())
    ).scalars().first()

    return {
        "incident": incident_data,
        "investigation": {
            "evidence_count": len(evidence_items),
            "evidence": evidence_items,
            "orchestration": orchestration_result,
            "audit": (
                {
                    "audit_record_id": latest_audit.id,
                    "event_type": latest_audit.event_type,
                    "recorded": True,
                }
                if latest_audit else None
            ),
        },
    }


# GET: Retrieve audit history.
@app.get("/api/v1/incidents/{incident_id}/audit")
def get_incident_audit_history(
    incident_id: int,
    db: Session = Depends(get_db),
):
    incident = db.get(IncidentRecord, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    audit_records = db.execute(
        select(AuditRecord)
        .where(AuditRecord.incident_id == incident_id)
        .order_by(
            AuditRecord.created_at.asc(),
            AuditRecord.id.asc(),
        )
    ).scalars().all()

    history = []

    for record in audit_records:
        history.append({
            "audit_record_id": record.id,
            "event_type": record.event_type,
            "actor": record.actor,
            "decision": record.decision,
            "details": json.loads(record.details),
            "created_at": record.created_at,
        })

    return {
        "incident_id": incident_id,
        "total_audit_records": len(history),
        "audit_history": history,
    }


@app.post("/api/v1/telemetry/zeek/ingest")
def ingest_zeek_telemetry(
    request: ZeekIngestionRequest,
    db: Session = Depends(get_db),
):
    file_name = request.file_name

    # Accept only a filename, not a directory path.
    if Path(file_name).name != file_name or not file_name.endswith(".jsonl"):
        raise HTTPException(
            status_code=400,
            detail="Only JSONL filenames inside the data directory are allowed.",
        )

    file_path = (DATA_DIR / file_name).resolve()

    # Prevent path traversal.
    if not file_path.is_relative_to(DATA_DIR.resolve()):
        raise HTTPException(
            status_code=400,
            detail="Invalid file path.",
        )

    if not file_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Zeek log file not found.",
        )

    try:
        result = ingest_zeek_logs(file_path, db)
        return {
            "status": "success",
            "message": "Zeek telemetry ingested successfully.",
            "result": result,
        }

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/v1/telemetry/endpoint/ingest")
def ingest_endpoint_telemetry(
    request: EndpointIngestionRequest,
    db: Session = Depends(get_db),
):
    file_name = request.file_name

    if (
        Path(file_name).name != file_name
        or not file_name.endswith(".jsonl")
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid endpoint log file name",
        )

    endpoint_data_dir = (DATA_DIR / file_name).resolve()

    if not endpoint_data_dir.is_relative_to(DATA_DIR.resolve()):
        raise HTTPException(
            status_code=400,
            detail="Invalid endpoint log file path",
        )

    if not endpoint_data_dir.is_file():
        raise HTTPException(
            status_code=404,
            detail="Endpoint log file not found",
        )

    try:
        result = ingest_windows_endpoint_logs(
            endpoint_data_dir,
            db,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Endpoint telemetry ingestion failed",
        ) from exc

    return {
        "status": "success",
        "result": result,
    }


@app.post("/api/v1/incidents/{incident_id}/evidence/telemetry")
def associate_telemetry_evidence(
    incident_id: int,
    request: EvidenceAssociationRequest,
    db: Session = Depends(get_db),
):
    incident = db.scalar(
        select(IncidentRecord).where(IncidentRecord.id == incident_id)
    )

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    telemetry = db.scalar(
        select(TelemetryEventRecord).where(
            TelemetryEventRecord.id == request.telemetry_event_id
        )
    )

    if telemetry is None:
        raise HTTPException(status_code=404, detail="Telemetry event not found")

    existing = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.incident_id == incident_id,
            EvidenceRecord.telemetry_event_id == telemetry.id,
        )
    )

    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="Telemetry event is already associated with this incident",
        )

    evidence = EvidenceRecord(
        incident_id=incident_id,
        telemetry_event_id=telemetry.id,
        evidence_type="NETWORK_TELEMETRY",
        source=telemetry.source_vendor,
        description=(
            f"{telemetry.source_vendor} {telemetry.event_type} "
            "telemetry associated with incident."
        ),
        raw_data=telemetry.raw_data,
    )

    try:
        db.add(evidence)
        db.commit()
        db.refresh(evidence)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to associate telemetry evidence",
        )

    return {
        "status": "success",
        "evidence_id": evidence.id,
        "incident_id": incident_id,
        "telemetry_event_id": telemetry.id,
        "source": telemetry.source_vendor,
        "event_type": telemetry.event_type,
    }

@app.post("/api/v1/threat-intelligence/indicators")
def create_threat_indicator(
    indicator: ThreatIndicatorCreate,
    db: Session = Depends(get_db),
):
    try:
        result = ingest_threat_indicator(indicator, db)
        return result

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Failed to ingest threat intelligence indicator",
        ) from exc


@app.get("/api/v1/threat-intelligence/indicators")
def get_threat_indicators(
    indicator_type: str | None = Query(
        default=None,
        pattern="^(IP|DOMAIN|URL|HASH)$",
    ),
    source_name: str | None = Query(
        default=None,
        min_length=1,
        max_length=100,
    ),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    statement = select(ThreatIndicatorRecord)

    if indicator_type:
        statement = statement.where(
            ThreatIndicatorRecord.indicator_type == indicator_type
        )

    if source_name:
        statement = statement.where(
            ThreatIndicatorRecord.source_name == source_name
        )

    statement = (
        statement
        .order_by(ThreatIndicatorRecord.id.desc())
        .limit(limit)
        .offset(offset)
    )

    records = db.scalars(statement).all()

    return {
        "count": len(records),
        "limit": limit,
        "offset": offset,
        "indicators": [
            {
                "indicator_id": record.id,
                "indicator_type": record.indicator_type,
                "indicator_value": record.indicator_value,
                "source_name": record.source_name,
                "source_url": record.source_url,
                "confidence": record.confidence,
                "first_seen": record.first_seen,
                "last_seen": record.last_seen,
                "expires_at": record.expires_at,
                "created_at": record.created_at,
            }
            for record in records
        ],
    }

@app.get("/api/v1/threat-intelligence/matches")
def get_threat_intelligence_matches(
    db: Session = Depends(get_db),
):
    matches = find_threat_intelligence_matches(db)

    return {
        "count": len(matches),
        "matches": matches,
    }

@app.post("/api/v1/incidents/{incident_id}/evidence/network")
def associate_network_evidence(
    incident_id: int,
    request: NetworkEvidenceAssociationRequest,
    db: Session = Depends(get_db),
):
    incident = db.get(IncidentRecord, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    event = db.get(NetworkEventRecord, request.event_id)

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Network event not found",
        )

    existing = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.incident_id == incident_id,
            EvidenceRecord.event_id == event.id,
        )
    )

    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="Network event is already associated with this incident",
        )

    evidence = EvidenceRecord(
        incident_id=incident_id,
        event_id=event.id,
        evidence_type="NETWORK_EVENT",
        source="SENTINEL_X_NETWORK_INGESTION",
        description=(
            f"Original network event: {event.protocol} traffic "
            f"from {event.source_ip} to {event.destination_ip}:"
            f"{event.destination_port}."
        ),
        raw_data=json.dumps({
            "timestamp": event.timestamp.isoformat(),
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "destination_port": event.destination_port,
            "protocol": event.protocol,
            "flags": event.flags,
        }),
    )

    try:
        db.add(evidence)
        db.commit()
        db.refresh(evidence)

    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to associate network evidence",
        ) from exc

    return {
        "status": "success",
        "evidence_id": evidence.id,
        "incident_id": incident_id,
        "event_id": event.id,
        "source": evidence.source,
        "event_type": evidence.evidence_type,
    }